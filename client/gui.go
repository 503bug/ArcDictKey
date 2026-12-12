package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GUI 模式：`arcdictkey.exe --gui` 在本机回环地址起一个本地 Web 界面，
// 浏览器打开即可用：拖放压缩包入队、多字典选择、实时进度、日志、
// 暂停/继续、断点续跑。只用 Go 标准库，不引入新依赖，不联网
// （仅监听 127.0.0.1），破解引擎复用 CLI 的 crackArchive /
// processArchive 逻辑，进度经 crack.go 的 progressSink 回推。
//
// 设计来源：整合方案第 3 节（批量/进度/拖放/日志思路借鉴，代码全部
// 自行重写）。其中任务调度（BatchScheduler）与断点续跑（progress.go，
// <包名>[progress].json）已在 CLI 接线中实现，本文件只补 GUI 层：
// HTTP 服务 + 任务队列 + 无交互式跑包流程。

//go:embed gui_frontend.html
var guiFrontendHTML string

// guiLogLine 是一条 GUI 日志。
type guiLogLine struct {
	Time string `json:"time"`
	Msg  string `json:"msg"`
}

// guiTask 是 GUI 任务表里的一行。
type guiTask struct {
	ID          int       `json:"id"`
	ArchivePath string    `json:"archivePath"`
	ArchiveName string    `json:"archiveName"`
	DictPath    string    `json:"dictPath"`
	DictName    string    `json:"dictName"`
	Status      string    `json:"status"` // queued | running | paused | stopped | done | notfound | fatal
	Tried       int       `json:"tried"`
	Total       int       `json:"total"`
	CurrentPass string    `json:"currentPass"`
	Found       string    `json:"found"`
	Speed       float64   `json:"speed"`
	StartedAt   time.Time `json:"-"`
	Message     string    `json:"message"`
}

// guiServer 是 GUI 的全部状态。
type guiServer struct {
	mu        sync.Mutex
	tasks     []*guiTask
	nextID    int
	logs      []guiLogLine
	sched     *BatchScheduler
	runnerOn  bool
	uploadDir string
	dictDir   string
	exeDir    string
}

func newGUIServer() *guiServer {
	exe, _ := os.Executable()
	exeDir := filepath.Dir(exe)
	s := &guiServer{
		sched:     &BatchScheduler{},
		uploadDir: filepath.Join(exeDir, "uploads"),
		dictDir:   filepath.Join(exeDir, "dicts"),
		exeDir:    exeDir,
	}
	_ = os.MkdirAll(s.uploadDir, 0o755)
	_ = os.MkdirAll(s.dictDir, 0o755)
	// GUI 里没有可读的终端输入：有进度文件时直接从断点继续，不停下来问用户。
	crackAutoResume = true
	// 进度回推：crackArchive 每试一个密码调一次，更新对应任务。
	progressSink = func(archivePath string, tried, total int, currentPass string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, t := range s.tasks {
			if t.ArchivePath == archivePath && t.Status == "running" {
				t.Tried = tried
				t.Total = total
				t.CurrentPass = currentPass
				if !t.StartedAt.IsZero() {
					if el := time.Since(t.StartedAt); el > 0 {
						t.Speed = float64(tried) / el.Seconds()
					}
				}
				break
			}
		}
	}
	return s
}

func (s *guiServer) guiLogf(format string, args ...any) {
	line := guiLogLine{Time: time.Now().Format("15:04:05"), Msg: fmt.Sprintf(format, args...)}
	s.mu.Lock()
	s.logs = append(s.logs, line)
	if len(s.logs) > 500 {
		s.logs = s.logs[len(s.logs)-500:]
	}
	s.mu.Unlock()
	fmt.Printf("[%s] %s\n", line.Time, line.Msg)
}

// addTask 入队一个压缩包；dictPath 为空表示默认 passwd.txt。
func (s *guiServer) addTask(archivePath, dictPath string) (*guiTask, error) {
	abs, err := filepath.Abs(archivePath)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(abs); err != nil {
		return nil, fmt.Errorf("文件不存在: %s", archivePath)
	}
	if getFileType(abs) == -1 {
		return nil, fmt.Errorf("不支持的压缩包格式: %s", filepath.Base(abs))
	}
	dictName := "默认字典"
	if dictPath != "" {
		dictName = filepath.Base(dictPath)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// 同一文件/同一分卷组不重复入队（已完成/失败的除外，可重新加）。
	abs = getFirstVolumePath(abs)
	for _, t := range s.tasks {
		if getFirstVolumePath(t.ArchivePath) == abs && (t.Status == "queued" || t.Status == "running" || t.Status == "paused") {
			return nil, fmt.Errorf("已在队列中: %s", filepath.Base(abs))
		}
	}
	s.nextID++
	t := &guiTask{ID: s.nextID, ArchivePath: abs, ArchiveName: filepath.Base(abs), DictPath: dictPath, DictName: dictName, Status: "queued"}
	s.tasks = append(s.tasks, t)
	return t, nil
}

// loadTaskPasswords 读任务字典：指定字典只读该文件；默认走 passwd.txt。
// 同时返回 dictMeta，供 crackArchive 的断点续跑（进度指纹）使用。
func (s *guiServer) loadTaskPasswords(t *guiTask) ([]string, string, *dictMeta, error) {
	if t.DictPath == "" {
		return getAllPasswords()
	}
	passwords, enc, converted, err := scanPasswords(t.DictPath)
	if err != nil {
		return nil, "", nil, err
	}
	if len(passwords) == 0 {
		return nil, "", nil, fmt.Errorf("字典为空: %s", t.DictPath)
	}
	seen := make(map[string]struct{})
	uniq := passwords[:0]
	for _, p := range passwords {
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		uniq = append(uniq, p)
	}
	meta := &dictMeta{
		sources: []dictSource{{path: t.DictPath, count: len(passwords), encoding: enc, converted: converted}},
		total:   len(uniq),
	}
	return uniq, fmt.Sprintf("字典：%s（%d 条）", filepath.Base(t.DictPath), len(uniq)), meta, nil
}

// runQueue 顺序跑队列里的 queued 任务；startAll 时拉起一个 goroutine。
func (s *guiServer) runQueue() {
	s.mu.Lock()
	if s.runnerOn {
		s.mu.Unlock()
		return
	}
	s.runnerOn = true
	s.mu.Unlock()

	go func() {
		defer func() {
			s.mu.Lock()
			s.runnerOn = false
			s.mu.Unlock()
		}()
		for {
			// 暂停时在任务间等待，不取下一个任务。
			for s.sched.IsPaused() {
				time.Sleep(500 * time.Millisecond)
			}
			s.mu.Lock()
			var next *guiTask
			for _, t := range s.tasks {
				if t.Status == "queued" {
					next = t
					break
				}
			}
			s.mu.Unlock()
			if next == nil {
				return
			}
			s.processTaskHeadless(next)
		}
	}()
}

// processTaskHeadless 是 processArchive 的无交互版：不向终端问密码，
// 不阻塞等输入；结果写任务行、日志与结果文件，断点续跑由 crackArchive 内部处理。
func (s *guiServer) processTaskHeadless(t *guiTask) {
	s.mu.Lock()
	t.Status = "running"
	t.StartedAt = time.Now()
	s.mu.Unlock()
	s.guiLogf("开始：%s（字典：%s）", t.ArchiveName, t.DictName)

	passwords, dictInfo, meta, err := s.loadTaskPasswords(t)
	if err != nil {
		s.failTask(t, "fatal", fmt.Sprintf("字典加载失败：%v", err))
		return
	}
	s.mu.Lock()
	t.Total = len(passwords)
	s.mu.Unlock()

	totalOriginal := len(passwords)
	out := processArchiveCore(t.ArchivePath, passwords, dictInfo, meta, processHooks{
		onFirstVolume: func(firstVolume string) {
			s.guiLogf("使用第一个分卷：%s", filepath.Base(firstVolume))
		},
		onCrackStart: func(archivePath string) {
			// 断点续跑由 crackArchive 内部处理（进度文件 + 指纹校验）；
			// 这里只提前记一条日志，实际跳过由 crackArchive 完成。
			if meta != nil {
				if done, ok := loadProgress(archivePath, meta.Fingerprint(), totalOriginal); ok {
					s.guiLogf("断点续跑：%s 已跳过 %d 个密码", t.ArchiveName, done)
				}
			}
		},
	})
	switch out.kind {
	case outcomeNoPassword:
		s.mu.Lock()
		t.Status = "done"
		s.mu.Unlock()
		s.guiLogf("完成：%s 本来就没有密码，已解压", t.ArchiveName)
	case outcomeFound:
		s.mu.Lock()
		t.Status = "done"
		t.Found = out.password
		t.Tried = totalOriginal
		s.mu.Unlock()
		if out.password == "" {
			s.guiLogf("完成：%s 无密码，已解压", t.ArchiveName)
		} else {
			s.guiLogf("完成：%s 密码是 %s", t.ArchiveName, out.password)
		}
	case outcomeInterrupted:
		// 用户点了停止按钮时任务行标成 stopped（可从断点恢复），
		// 与 Ctrl+C 中断的 paused 区分开。进度已由 crackArchive 保存。
		if runStopWasRequested() {
			s.mu.Lock()
			t.Status = "stopped"
			t.Message = "已停止，进度已保存，可恢复继续"
			s.mu.Unlock()
			s.guiLogf("已停止：%s 进度已保存，可从断点恢复", t.ArchiveName)
		} else {
			s.mu.Lock()
			t.Status = "paused"
			t.Message = "已中断，进度已保存"
			s.mu.Unlock()
			s.guiLogf("已中断：%s 进度已保存，可恢复继续", t.ArchiveName)
		}
	case outcomeLocked:
		// 另一个进程正在破解同一个包：原因已在加锁时打印到终端，
		// 这里只把任务标成失败（不写结果文件），删掉任务重加即可。
		s.failTask(t, "fatal", out.err.Error())
	case outcomeFatal:
		if out.precheck {
			s.guiLogf("检查未通过：%v", out.err)
		}
		s.failTask(t, "fatal", out.err.Error())
	case outcomeNotFound:
		s.mu.Lock()
		t.Status = "notfound"
		t.Message = "字典跑完未找到密码"
		s.mu.Unlock()
		writeResultFile(out.archivePath, dictInfo, resultNotFound, "", "", out.elapsed)
		s.guiLogf("未找到：%s 字典跑完，密码不在字典中", t.ArchiveName)
	}
}

func (s *guiServer) failTask(t *guiTask, status, msg string) {
	s.mu.Lock()
	t.Status = status
	t.Message = msg
	s.mu.Unlock()
	s.guiLogf("失败：%s %s", t.ArchiveName, msg)
}

// listDicts 列出可用字典：默认 passwd.txt + dicts/ 下的 .txt。
func (s *guiServer) listDicts() []map[string]string {
	out := []map[string]string{}
	for _, p := range []string{filepath.Join(s.exeDir, "passwd.txt"), filepath.Join(".", "passwd.txt")} {
		if st, err := os.Stat(p); err == nil && st.Size() > 0 {
			abs, _ := filepath.Abs(p)
			out = append(out, map[string]string{"path": abs, "name": "passwd.txt（默认）"})
			break
		}
	}
	entries, _ := os.ReadDir(s.dictDir)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".txt") {
			continue
		}
		out = append(out, map[string]string{"path": filepath.Join(s.dictDir, e.Name()), "name": e.Name()})
	}
	return out
}

// listResumable 扫描 uploads/ 与程序目录下的 <包名>[progress].json，
// 列出可恢复的任务（progress.go 的断点续跑文件，跟着压缩包走）。
func (s *guiServer) listResumable() []map[string]any {
	out := []map[string]any{}
	seen := make(map[string]struct{})
	for _, dir := range []string{s.uploadDir, s.exeDir, "."} {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), "[progress].json") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			var st progressState
			if err := json.Unmarshal(data, &st); err != nil {
				continue
			}
			if st.Archive == "" || st.Completed <= 0 {
				continue
			}
			if _, dup := seen[st.Archive]; dup {
				continue
			}
			seen[st.Archive] = struct{}{}
			if _, err := os.Stat(st.Archive); err != nil {
				continue
			}
			out = append(out, map[string]any{
				"archivePath": st.Archive, "archiveName": filepath.Base(st.Archive),
				"dictPath": "", "triedCount": st.Completed,
				"status": "paused", "updatedAt": st.Updated,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["updatedAt"].(string) > out[j]["updatedAt"].(string) })
	return out
}

// --- HTTP ---

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *guiServer) handleState(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	tasks := make([]guiTask, len(s.tasks))
	for i, t := range s.tasks {
		tasks[i] = *t
	}
	logs := make([]guiLogLine, len(s.logs))
	copy(logs, s.logs)
	paused := s.sched.IsPaused()
	s.mu.Unlock()
	writeJSON(w, map[string]any{
		"tasks": tasks, "logs": logs, "paused": paused,
		"dicts": s.listDicts(), "resumable": s.listResumable(),
	})
}

func (s *guiServer) handleAddTask(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ArchivePath string `json:"archivePath"`
		DictPath    string `json:"dictPath"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "请求解析失败"})
		return
	}
	t, err := s.addTask(strings.TrimSpace(req.ArchivePath), req.DictPath)
	if err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "id": t.ID})
}

func (s *guiServer) handleUpload(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(512 << 20); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "上传解析失败"})
		return
	}
	added, failed := 0, []string{}
	for _, fh := range r.MultipartForm.File["files"] {
		src, err := fh.Open()
		if err != nil {
			failed = append(failed, fh.Filename)
			continue
		}
		dstPath := filepath.Join(s.uploadDir, filepath.Base(fh.Filename))
		dstPath = uniquePath(dstPath)
		dst, err := os.Create(dstPath)
		if err != nil {
			src.Close()
			failed = append(failed, fh.Filename)
			continue
		}
		_, err = io.Copy(dst, src)
		dst.Close()
		src.Close()
		if err != nil {
			failed = append(failed, fh.Filename)
			continue
		}
		if _, err := s.addTask(dstPath, ""); err != nil {
			failed = append(failed, fh.Filename+"（"+err.Error()+"）")
			continue
		}
		added++
	}
	s.guiLogf("上传入队：%d 个文件，失败 %d 个", added, len(failed))
	writeJSON(w, map[string]any{"ok": true, "added": added, "failed": failed})
}

func (s *guiServer) handleUploadDict(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "上传解析失败"})
		return
	}
	fhs := r.MultipartForm.File["file"]
	if len(fhs) == 0 {
		writeJSON(w, map[string]any{"ok": false, "error": "没有文件"})
		return
	}
	fh := fhs[0]
	src, err := fh.Open()
	if err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "打开失败"})
		return
	}
	defer src.Close()
	dstPath := uniquePath(filepath.Join(s.dictDir, filepath.Base(fh.Filename)))
	dst, err := os.Create(dstPath)
	if err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "保存失败"})
		return
	}
	defer dst.Close()
	if _, err := io.Copy(dst, src); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "保存失败"})
		return
	}
	s.guiLogf("字典已上传：%s", filepath.Base(dstPath))
	writeJSON(w, map[string]any{"ok": true, "name": filepath.Base(dstPath), "path": dstPath})
}

func (s *guiServer) handleAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
		IDs    []int  `json:"ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "请求解析失败"})
		return
	}
	switch req.Action {
	case "start":
		s.guiLogf("开始全部任务")
		s.runQueue()
	case "pause":
		s.sched.Pause()
		s.guiLogf("已暂停（跑完当前密码后停住）")
		// 正在跑的任务行同步显示 paused
		s.mu.Lock()
		for _, t := range s.tasks {
			if t.Status == "running" {
				t.Status = "paused"
			}
		}
		s.mu.Unlock()
	case "resume":
		s.sched.Resume()
		s.guiLogf("已继续")
		s.mu.Lock()
		for _, t := range s.tasks {
			if t.Status == "paused" {
				t.Status = "running"
			}
		}
		s.mu.Unlock()
		s.runQueue()
	case "stop":
		// 停止正在跑的任务：取消本次破解（进度落盘，任务行标 stopped，
		// 可从断点恢复），队列继续跑下一个任务。
		// 暂停中点停止也一样生效（取消会唤醒被暂停门挡住的 worker）。
		if !isRunActive() {
			s.guiLogf("当前没有正在跑的任务")
			break
		}
		requestRunStop()
		// 清掉暂停门，否则下一个任务会被挡住。
		s.sched.Resume()
		s.guiLogf("已停止当前任务（进度已保存）")
	case "remove":
		s.mu.Lock()
		keep := s.tasks[:0]
		for _, t := range s.tasks {
			remove := false
			for _, id := range req.IDs {
				if t.ID == id && t.Status != "running" {
					remove = true
				}
			}
			if !remove {
				keep = append(keep, t)
			}
		}
		s.tasks = keep
		s.mu.Unlock()
	case "clearDone":
		s.mu.Lock()
		keep := s.tasks[:0]
		for _, t := range s.tasks {
			if t.Status == "done" || t.Status == "notfound" || t.Status == "fatal" || t.Status == "stopped" {
				continue
			}
			keep = append(keep, t)
		}
		s.tasks = keep
		s.mu.Unlock()
	case "restore":
		// ids 里传的是 resumable 索引以外的 archivePath 哈希——前端直接传 archivePath
		writeJSON(w, map[string]any{"ok": false, "error": "restore 请用 /api/restore"})
		return
	default:
		writeJSON(w, map[string]any{"ok": false, "error": "未知操作"})
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *guiServer) handleRestore(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ArchivePath string `json:"archivePath"`
		DictPath    string `json:"dictPath"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "请求解析失败"})
		return
	}
	t, err := s.addTask(req.ArchivePath, req.DictPath)
	if err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	s.guiLogf("已恢复任务：%s（断点续跑自动跳过已试密码）", t.ArchiveName)
	writeJSON(w, map[string]any{"ok": true, "id": t.ID})
}

// uniquePath 同名文件加 (1)、(2)……后缀，避免覆盖。
func uniquePath(p string) string {
	if _, err := os.Stat(p); os.IsNotExist(err) {
		return p
	}
	ext := filepath.Ext(p)
	base := strings.TrimSuffix(p, ext)
	for i := 1; ; i++ {
		q := fmt.Sprintf("%s (%d)%s", base, i, ext)
		if _, err := os.Stat(q); os.IsNotExist(err) {
			return q
		}
	}
}

// runGUI 启动本地 GUI 服务；port 为 0 时随机端口。
func runGUI(port int) {
	srv := newGUIServer()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(guiFrontendHTML))
	})
	mux.HandleFunc("/api/state", srv.handleState)
	mux.HandleFunc("/api/tasks", srv.handleAddTask)
	mux.HandleFunc("/api/upload", srv.handleUpload)
	mux.HandleFunc("/api/upload-dict", srv.handleUploadDict)
	mux.HandleFunc("/api/action", srv.handleAction)
	mux.HandleFunc("/api/restore", srv.handleRestore)

	addr := "127.0.0.1:" + strconv.Itoa(port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Printf("GUI 启动失败：%v\n", err)
		return
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	url := fmt.Sprintf("http://127.0.0.1:%d/", actualPort)
	fmt.Printf("\nArcDictKey 图形界面已启动：%s\n", url)
	fmt.Println("（仅本机可访问，关闭本窗口即停止服务）")
	srv.guiLogf("图形界面已启动：%s", url)
	openBrowser(url)
	if err := http.Serve(ln, localOnlyGuard(mux)); err != nil {
		fmt.Printf("GUI 服务退出：%v\n", err)
	}
}

// localOnlyGuard 拦截非本机来源的请求。服务只监听 127.0.0.1，但浏览器里
// 打开的恶意网页仍能向本机接口发请求（CSRF），恶意域名解析到 127.0.0.1
// 还能绕过同源限制读数据（DNS rebinding）。两道校验：
//   - Host 必须是回环地址，挡 DNS rebinding（此时 Host 是攻击者域名）；
//   - 带 Origin 的请求（浏览器 POST 必带）来源必须是回环地址，挡 CSRF。
//
// 无 Origin 的请求（curl 等本机工具）放行：本机进程本就能直接操作文件。
func localOnlyGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackHost(r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || !isLoopbackHost(u.Host) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// isLoopbackHost 判断 host[:port] 的主机部分是否为回环地址。
func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	// 打不开也不报错，用户直接复制上面打印的地址即可。
	_ = cmd.Start()
}
