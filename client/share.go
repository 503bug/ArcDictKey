//go:build share

package main

// 联网共享版：无内置字典，字典只在云端生长。
// - 字典与指纹表从 Cloudflare Worker 拉取，缓存到本地，离线用缓存
// - 解锁成功后自动上报 (文件指纹, 密码)，经云端审核合并进字典与指纹表
// - 解压前先查指纹表，命中直接试该密码
// 本文件仅在 -tags share 构建时编译，离线版不含任何联网代码。

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ShareEndpoint 云端接口地址，构建时 -ldflags "-X main.ShareEndpoint=https://..." 注入，
// 也可用环境变量 ARCDICTKEY_SHARE_ENDPOINT 覆盖。
const dictSourceName = "云端字典"

var ShareEndpoint = ""

func shareEndpoint() string {
	if v := strings.TrimSpace(os.Getenv("ARCDICTKEY_SHARE_ENDPOINT")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return strings.TrimRight(ShareEndpoint, "/")
}

// shareHTTP 用于字典流式下载：只限制连接与响应头，不设总超时，
// 大字典慢速网络下也不会被中途掐断。
var shareHTTP = &http.Client{Transport: &http.Transport{
	Proxy:                 http.ProxyFromEnvironment,
	DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
	TLSHandshakeTimeout:   10 * time.Second,
	ResponseHeaderTimeout: 15 * time.Second,
}}

// shareHTTPFast 用于 meta/指纹表/上报等小请求，保留总超时。
var shareHTTPFast = &http.Client{Timeout: 15 * time.Second}

type shareDelta struct {
	Key    string `json:"key"`
	Count  int    `json:"count"`
	Sha256 string `json:"sha256"`
}

type shareMeta struct {
	DictVersion int          `json:"dictVersion"`
	DictCount   int          `json:"dictCount"`
	DictSha256  string       `json:"dictSha256"`
	FpVersion   int          `json:"fpVersion"`
	FpCount     int          `json:"fpCount"`
	Deltas      []shareDelta `json:"deltas"`
	FpDeltas    []shareDelta `json:"fpDeltas"`
}

// fetchDeltaLines 拉取一个增量分片并解析（带本地缓存兜底、SHA256 校验）。
func fetchDeltaLines(d shareDelta) []string {
	gzData, found := fetchCloudFile(d.Key, 0)
	if !found {
		return nil
	}
	raw, ok := gunzip(gzData)
	if !ok {
		return nil
	}
	if d.Sha256 != "" {
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != d.Sha256 {
			return nil
		}
	}
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func shareCacheDir() string {
	dir := filepath.Join(os.TempDir(), "arcdictkey-share")
	_ = os.MkdirAll(dir, 0755)
	return dir
}

// fetchCloudFile 拉取云端文件并更新本地缓存；联网失败时回退缓存。
// metaVersion 为云端版本号，缓存版本不低于它时直接用缓存。
func fetchCloudFile(name string, metaVersion int) ([]byte, bool) {
	cachePath := filepath.Join(shareCacheDir(), name)
	verPath := cachePath + ".ver"
	cached, cacheErr := os.ReadFile(cachePath)
	if cacheErr == nil && metaVersion > 0 {
		if v, err := os.ReadFile(verPath); err == nil && strings.TrimSpace(string(v)) == fmt.Sprint(metaVersion) {
			return cached, true
		}
	}
	endpoint := shareEndpoint()
	if endpoint == "" {
		if cacheErr == nil {
			return cached, true
		}
		return nil, false
	}
	resp, err := shareHTTPFast.Get(endpoint + "/v1/" + name)
	if err != nil {
		if cacheErr == nil {
			return cached, true
		}
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if cacheErr == nil {
			return cached, true
		}
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil || len(data) == 0 {
		if cacheErr == nil {
			return cached, true
		}
		return nil, false
	}
	_ = os.WriteFile(cachePath, data, 0644)
	if metaVersion > 0 {
		_ = os.WriteFile(verPath, []byte(fmt.Sprint(metaVersion)), 0644)
	}
	return data, true
}

func fetchShareMeta() shareMeta {
	var meta shareMeta
	endpoint := shareEndpoint()
	if endpoint == "" {
		return meta
	}
	resp, err := shareHTTPFast.Get(endpoint + "/v1/meta")
	if err != nil {
		return meta
	}
	defer resp.Body.Close()
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&meta)
	return meta
}

func gunzip(data []byte) ([]byte, bool) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer gz.Close()
	out, err := io.ReadAll(io.LimitReader(gz, 256<<20))
	if err != nil {
		return nil, false
	}
	return out, true
}

// ---- 云端字典流式下载：边下边试，同时写入本地缓存 ----
// 首次运行不等整包下完：占位切片先行返回，下载线程逐行填充，
// 分发线程在 dictWaitFor 处等对应槽位就绪。下载完成后缓存完整，
// 之后走缓存路径，与整包下载无异。

type dictStream struct {
	mu     sync.Mutex
	cond   *sync.Cond
	slots  []string
	filled int
	done   bool
	failed bool
	offset int
}

var (
	activeStream   *dictStream
	streamModeFlag bool
)

func dictStreamMode() bool { return streamModeFlag }

func noteBuiltinOffset(offset int) {
	if activeStream != nil {
		activeStream.mu.Lock()
		activeStream.offset = offset
		activeStream.mu.Unlock()
	}
}

func dictFullyLoaded() bool {
	if activeStream == nil {
		return true
	}
	activeStream.mu.Lock()
	defer activeStream.mu.Unlock()
	return activeStream.done && !activeStream.failed
}

// dictValueAt 取合并字典 index 处的密码。流式模式下 passwords 切片是
// append 复制的占位副本，下载线程填的是 st.slots，必须从流里取值，
// 否则首批约 2000 条之后全是空字符串。
func dictValueAt(index int, fallback string) string {
	st := activeStream
	if st == nil {
		return fallback
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	idx := index - st.offset
	if idx < 0 || idx >= len(st.slots) {
		return fallback
	}
	if v := st.slots[idx]; v != "" {
		return v
	}
	return fallback
}

// dictWaitFor 等待合并字典中 index 槽位的密码就绪；流中断返回 false 跳过。
func dictWaitFor(index int) bool {
	st := activeStream
	if st == nil {
		return true
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	idx := index - st.offset
	if idx < 0 {
		return true
	}
	for st.filled <= idx && !st.done {
		st.cond.Wait()
	}
	return st.filled > idx
}

func startDictStream(meta shareMeta) []string {
	if activeStream != nil {
		return activeStream.slots
	}
	st := &dictStream{slots: make([]string, meta.DictCount)}
	st.cond = sync.NewCond(&st.mu)
	activeStream = st
	streamModeFlag = true
	go func() {
		fail := func() {
			st.mu.Lock()
			st.done, st.failed = true, true
			st.cond.Broadcast()
			st.mu.Unlock()
		}
		resp, err := shareHTTP.Get(shareEndpoint() + "/v1/dict.gz")
		if err != nil || resp.StatusCode != http.StatusOK {
			if err == nil {
				resp.Body.Close()
			}
			fail()
			return
		}
		defer resp.Body.Close()
		cacheTmp := filepath.Join(shareCacheDir(), "dict.gz.tmp")
		cacheFile, _ := os.Create(cacheTmp)
		var tee io.Reader = resp.Body
		if cacheFile != nil {
			tee = io.TeeReader(resp.Body, cacheFile)
		}
		gz, err := gzip.NewReader(tee)
		if err != nil {
			if cacheFile != nil {
				cacheFile.Close()
			}
			fail()
			return
		}
		hasher := sha256.New()
		scanner := bufio.NewScanner(io.TeeReader(gz, hasher))
		scanner.Buffer(make([]byte, 64<<10), 1<<20)
		n := 0
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			st.mu.Lock()
			if n < len(st.slots) {
				st.slots[n] = line
			}
			n++
			st.filled = n
			if n%2000 == 0 {
				st.cond.Broadcast()
			}
			st.mu.Unlock()
		}
		scanErr := scanner.Err()
		if scanErr == nil {
			for _, d := range meta.Deltas {
				for _, line := range fetchDeltaLines(d) {
					st.mu.Lock()
					if n < len(st.slots) {
						st.slots[n] = strings.TrimSpace(line)
					}
					n++
					st.filled = n
					st.mu.Unlock()
				}
			}
			st.mu.Lock()
			st.cond.Broadcast()
			st.mu.Unlock()
		}
		if cacheFile != nil {
			cacheFile.Close()
		}
		shaOK := meta.DictSha256 == "" ||
			hex.EncodeToString(hasher.Sum(nil)) == meta.DictSha256
		st.mu.Lock()
		st.done = true
		st.failed = scanErr != nil || !shaOK
		st.cond.Broadcast()
		st.mu.Unlock()
		if !st.failed {
			_ = os.Rename(cacheTmp, filepath.Join(shareCacheDir(), "dict.gz"))
			_ = os.WriteFile(filepath.Join(shareCacheDir(), "dict.gz.ver"),
				[]byte(fmt.Sprint(meta.DictVersion)), 0644)
		} else {
			_ = os.Remove(cacheTmp)
			fmt.Println("提示：云端字典下载中断或校验不一致，已下载部分仍可继续试。")
		}
	}()
	// 等首批密码就绪再返回，破解立即开始，剩余在后台继续下载
	st.mu.Lock()
	for st.filled < 2000 && !st.done {
		st.cond.Wait()
	}
	st.mu.Unlock()
	return st.slots
}

// loadBuiltinDict 共享版实现：字典来自云端，无内置字典。
// 缓存为最新版时直接解析缓存；否则流式下载边下边试。
func loadBuiltinDict() (passwords []string, rawBytes int, ok bool) {
	meta := fetchShareMeta()
	cachePath := filepath.Join(shareCacheDir(), "dict.gz")
	if meta.DictVersion > 0 {
		if v, err := os.ReadFile(cachePath + ".ver"); err == nil &&
			strings.TrimSpace(string(v)) == fmt.Sprint(meta.DictVersion) {
			if gzData, err := os.ReadFile(cachePath); err == nil {
				if raw, ok2 := gunzip(gzData); ok2 {
					passwords := parseDictLines(raw)
					for _, d := range meta.Deltas {
						passwords = append(passwords, fetchDeltaLines(d)...)
					}
					return passwords, len(gzData), true
				}
			}
		}
	}
	if shareEndpoint() != "" && meta.DictCount > 0 {
		slots := startDictStream(meta)
		return slots, 0, true
	}
	// 无网或云端不可达：用旧缓存兜底
	if gzData, err := os.ReadFile(cachePath); err == nil {
		if raw, ok2 := gunzip(gzData); ok2 {
			fmt.Println("提示：无法连接云端，使用本地缓存字典。")
			return parseDictLines(raw), len(gzData), true
		}
	}
	fmt.Println("提示：无法连接云端字典且无本地缓存，请联网后重试（或使用离线版）。")
	return nil, 0, false
}

func parseDictLines(raw []byte) []string {
	var passwords []string
	for _, line := range strings.Split(string(raw), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			passwords = append(passwords, s)
		}
	}
	return passwords
}

// archiveFingerprint 文件指纹：SHA256(文件大小小端64位 + 前1MB内容)。
func archiveFingerprint(archivePath string) (string, bool) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", false
	}
	h := sha256.New()
	var sizeBuf [8]byte
	binary.LittleEndian.PutUint64(sizeBuf[:], uint64(info.Size()))
	h.Write(sizeBuf[:])
	if _, err := io.CopyN(h, f, 1<<20); err != nil && err != io.EOF {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

var (
	fpTableOnce sync.Once
	fpTable     map[string]string
)

func loadFingerprintTable() map[string]string {
	fpTableOnce.Do(func() {
		fpTable = make(map[string]string)
		meta := fetchShareMeta()
		gzData, found := fetchCloudFile("fingerprints.gz", meta.FpVersion)
		if !found {
			return
		}
		raw, ok := gunzip(gzData)
		if !ok {
			return
		}
		for _, line := range strings.Split(string(raw), "\n") {
			fp, pw, found := strings.Cut(line, "\t")
			if found && fp != "" && pw != "" {
				fpTable[fp] = pw
			}
		}
		for _, d := range meta.FpDeltas {
			for _, line := range fetchDeltaLines(d) {
				fp, pw, found := strings.Cut(line, "\t")
				if found && fp != "" && pw != "" {
					fpTable[fp] = pw
				}
			}
		}
	})
	return fpTable
}

// shareLookupPassword 查指纹表，命中返回该文件已知密码。
func shareLookupPassword(archivePath string) string {
	fp, ok := archiveFingerprint(archivePath)
	if !ok {
		return ""
	}
	return loadFingerprintTable()[fp]
}

// shareReportAsync 解锁成功后上报 (指纹, 密码)，失败静默。
func shareReportAsync(archivePath, password string) {
	if password == "" || shareEndpoint() == "" {
		return
	}
	go func() {
		fp, ok := archiveFingerprint(archivePath)
		if !ok {
			return
		}
		body, _ := json.Marshal(map[string]string{"fp": fp, "pw": password})
		resp, err := shareHTTPFast.Post(shareEndpoint()+"/v1/report", "application/json", bytes.NewReader(body))
		if err == nil {
			resp.Body.Close()
		}
	}()
}
