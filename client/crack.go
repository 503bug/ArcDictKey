package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// format7zPasswordArg 拼出 7z 的密码参数。
// 这里不做引号/反斜杠转义：参数由 os/exec 按 Windows 命令行规则统一加引号，
// 再手动转义会被二次处理，导致含 " 或 \ 的密码全部失效。
func format7zPasswordArg(password string) string {
	return "-p" + password
}

// testOutcome 是一次密码测试的结论。
// 之所以不只返回 bool：7z 对「密码错误」和「包本身坏了/编码不支持」都返回非零退出码，
// 混在一起会让程序把「文件不全」说成「密码不对」，然后白跑整本字典。
type testOutcome int

const (
	testPassed        testOutcome = iota // 密码正确（或本来就没加密）
	testWrongPassword                    // 密码错误，可以继续试下一条
	testFatal                            // 压缩包无法读取，继续试没有意义
)

// archiveFatalError 表示压缩包本身有问题（截断、缺卷、编码不支持），与密码无关
type archiveFatalError struct {
	reason string
}

func (e *archiveFatalError) Error() string { return "压缩包无法读取: " + e.reason }

// fatalMarkers 是「与密码无关的失败」的输出特征。
// 只收录语义明确的说法，宁可漏判（当作密码错误继续试）也不误判中断整个任务。
var fatalMarkers = []string{
	"Unsupported Method",      // 用了本机 7z 不支持的编码
	"Cannot open the file as", // 文件根本不是这种格式（截断/损坏时也会出现）
	"Is not archive",          // 同上
}

/*
*
函数说明：测试密码
参数：
archivePath: 压缩文件路径
password: 密码
返回：测试结论；fatal 时附带原因
*/
// testPassword 用 7z 的 t 命令测试密码。
// 判据以进程退出码为准：成功返回 0，密码错误/数据损坏返回非 0。
// 不再使用「N 秒内没有出现错误字样就算成功」的超时启发式，
// 那种做法会在大文件或非英文输出环境下把错误密码误判为正确。
// ctx 被取消时会直接杀掉正在运行的 7z 进程，用于命中密码后立即收尾。
func testPassword(ctx context.Context, archivePath, password string) (testOutcome, string) {
	args := []string{
		"t",
		format7zPasswordArg(password),
		archivePath,
	}

	cmd := exec.CommandContext(ctx, getSevenZipPath(), args...)
	cmd.Env = append(os.Environ(), "LANG=C.UTF-8")

	output, err := cmd.CombinedOutput()
	if err == nil {
		return testPassed, ""
	}

	text := string(output)

	// 不是「进程跑完但退出码非零」，而是根本没跑起来（7z 缺失、无权限、被杀）
	if _, ok := err.(*exec.ExitError); !ok {
		if ctx.Err() != nil {
			return testWrongPassword, ""
		}
		return testFatal, "无法启动 7z 程序：" + err.Error()
	}

	// 退出码 1 表示「有警告但未失败」，此时再看输出里是否有成功标记
	if exitErr := err.(*exec.ExitError); exitErr.ExitCode() == 1 {
		if strings.Contains(text, "Everything is Ok") {
			return testPassed, ""
		}
		return testWrongPassword, ""
	}

	// 加密头 + 错误密码同样报「无法打开加密压缩包」，这属于密码错误
	if strings.Contains(text, "Wrong password") || strings.Contains(text, "Cannot open encrypted archive") {
		return testWrongPassword, ""
	}

	for _, marker := range fatalMarkers {
		if strings.Contains(text, marker) {
			return testFatal, marker
		}
	}

	// 其余情况（含 Data Error / CRC Failed）按密码错误处理：
	// 结构性问题已由开测前的完整性检查拦掉，这里再中断容易把正常包误伤
	return testWrongPassword, ""
}

// progressDisplayWidth 进度行固定显示宽度（列）。
// 超过这个宽度就截断，整行永远只占一行，不会因为长密码换行把界面顶下去。
// 取 79 而不是 80：写满整行时控制台会把光标移到下一行行首，
// 下一次 \r 就落到下一行，界面会慢慢往下跑，留 1 列余量避开这个坑。
const progressDisplayWidth = 79

// runeDisplayWidth 返回一个 rune 的显示宽度（列）。
// 非 ASCII 一律按 2 列算：宁可多算也不能少算——少算会让整行实际超过
// 79 列换行，下一行盖不住尾巴（行尾残留）；多算只是少显示几个字。
func runeDisplayWidth(r rune) int {
	if r < 0x80 {
		return 1
	}
	return 2
}

// displayWidth 计算字符串的显示宽度。
func displayWidth(s string) int {
	w := 0
	for _, r := range s {
		w += runeDisplayWidth(r)
	}
	return w
}

// truncateDisplay 按显示宽度截断字符串，超过 maxWidth 的部分丢掉。
func truncateDisplay(s string, maxWidth int) string {
	w := 0
	for i, r := range s {
		rw := runeDisplayWidth(r)
		if w+rw > maxWidth {
			return s[:i]
		}
		w += rw
	}
	return s
}

// cleanPass 把密码里的控制字符换成 ? 再显示：
// 密码可能含回车/换行/转义符，直接打印会把进度行打乱。
func cleanPass(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

// 函数说明：格式化进度显示，固定只占一行（截断 + 补空格盖掉上一行尾巴）。
// 显示已试数量、百分比与当前密码，不显示预计剩余时间。
func formatProgress(current, total int, currentPass string) string {
	percent := 0.0
	if total > 0 {
		percent = float64(current) * 100 / float64(total)
	}

	text := fmt.Sprintf("正在尝试密码... %d/%d （%.1f%%） [%s]", current, total, percent, cleanPass(currentPass))

	// 截断到固定宽度再补空格：整行永远只占一行，上一行的尾巴被空格盖掉。
	text = truncateDisplay(text, progressDisplayWidth)
	pad := progressDisplayWidth - displayWidth(text)
	return "\r" + text + strings.Repeat(" ", pad)
}

// speedOf 计算平均每秒尝试的密码数量
func speedOf(count int, elapsed time.Duration) float64 {
	if elapsed <= 0 {
		return 0
	}
	return float64(count) / elapsed.Seconds()
}

// maxCrackWorkers 并发测试密码的进程数上限。
// 每个密码都是一次独立的 7z 进程，收益来自多核并行解密；
// 超过 CPU 核心数只会在进程创建和磁盘读取上互相拖累，所以再按核心数截断。
const maxCrackWorkers = 8

// maxExplicitWorkers 用户显式指定并发数时允许的上限
const maxExplicitWorkers = 32

// envCrackWorkers 覆盖默认并发数，设为 1 即退回单线程
const envCrackWorkers = "ARCDICTKEY_WORKERS"

// crackWorkers 计算本次实际使用的并发数
func crackWorkers(total int) int {
	workers := runtime.NumCPU()
	if workers > maxCrackWorkers {
		workers = maxCrackWorkers
	}

	// 显式配置优先于默认值，避免「用户限制了并发」被默认逻辑悄悄放大
	if value := strings.TrimSpace(os.Getenv(envCrackWorkers)); value != "" {
		if n, err := strconv.Atoi(value); err == nil && n > 0 {
			workers = n
			if workers > maxExplicitWorkers {
				workers = maxExplicitWorkers
			}
		}
	}

	if workers > total {
		workers = total
	}
	if workers < 1 {
		workers = 1
	}
	return workers
}

// tryOnePassword 对单个密码做一次完整尝试：先首块快速判错，
// 确定不是的直接跳过；否则跑完整 7z 测试。
// 返回 hit（密码正确）、fatalReason（非空表示 7z 本身出了致命错误）。
// worker 主循环与自动调优探针共用，保证探针测的就是真实跑的路径。
func tryOnePassword(ctx context.Context, archivePath, password string) (hit bool, fatalReason string) {
	if isFastPathEligible(archivePath) {
		if v, _ := FastPasswordCheck(ctx, archivePath, password); v == FastMismatch {
			return false, ""
		}
	}
	outcome, reason := testPassword(ctx, archivePath, password)
	switch outcome {
	case testPassed:
		return true, ""
	case testFatal:
		return false, reason
	default:
		return false, ""
	}
}

// envAutoWorkers 关闭并发自动调优，设为 0 即只用 crackWorkers 的核数默认值
const envAutoWorkers = "ARCDICTKEY_AUTO_WORKERS"

// autoTuneProbeWindow 每个候选并发数实测的时长；
// 1 秒样本太少（每路只跑十几条），方差大，选出来的路数不稳定，取 2 秒。
const autoTuneProbeWindow = 2 * time.Second

// autoTuneMinEstimate 只有预估总耗时超过该值，才值得花几秒做调优探测
const autoTuneMinEstimate = 5 * time.Minute

// autoTuneWorkers 按实测吞吐自动选并发数：对 1、2、4、8…路各跑约 2 秒，
// 用真实试密码路径测速度，选最快的；吞吐在 3% 以内算打平，取更小的路数
// （省 CPU，不损失速度）。返回 (并发数, 探针恰好撞中的正确密码, 是否撞中)。
// 显式指定 ARCDICTKEY_WORKERS、关掉自动调优、活太小、探针测不出结果时直接用 base。
func autoTuneWorkers(ctx context.Context, archivePath string, remaining int, perPassword time.Duration, base int) (int, string, bool) {
	if base < 1 {
		base = 1
	}
	// 显式配置优先：用户指定了并发数就不自动改
	if value := strings.TrimSpace(os.Getenv(envCrackWorkers)); value != "" {
		if n, err := strconv.Atoi(value); err == nil && n > 0 {
			return base, "", false
		}
	}
	if os.Getenv(envAutoWorkers) == "0" {
		return base, "", false
	}
	// 活太小不值得探测：预估不到 5 分钟直接用核数
	if perPassword <= 0 || perPassword*time.Duration(remaining)/time.Duration(base) < autoTuneMinEstimate {
		return base, "", false
	}

	maxCandidate := runtime.NumCPU() * 2
	if maxCandidate > 16 {
		maxCandidate = 16
	}
	if maxCandidate < 1 {
		maxCandidate = 1
	}
	seen := map[int]bool{}
	var candidates []int
	for w := 1; w <= maxCandidate; w *= 2 {
		seen[w] = true
		candidates = append(candidates, w)
	}
	if !seen[base] && base <= maxCandidate {
		candidates = append(candidates, base)
	}
	var usable []int
	for _, w := range candidates {
		if w <= remaining {
			usable = append(usable, w)
		}
	}
	if len(usable) < 2 {
		return base, "", false
	}

	type probeResult struct {
		workers int
		rate    float64
	}
	var results []probeResult
	var best *probeResult
	for _, w := range usable {
		rate, hit, found := probeWorkers(ctx, archivePath, w)
		if found {
			return base, hit, true
		}
		if rate <= 0 {
			continue
		}
		results = append(results, probeResult{workers: w, rate: rate})
		if best == nil || rate > best.rate {
			best = &probeResult{workers: w, rate: rate}
		}
	}
	if best == nil {
		return base, "", false
	}
	// 选实测最快的；吞吐在 3% 以内算打平，取更小的路数（省 CPU，不损失速度）。
	// 之前是 90% 以内取最小，1 秒探针的方差就能让它误判成 2 路，
	// 打印出来还是“8 路最快、本次用 2 路”，ETA 直接翻几倍。
	pick := *best
	for _, r := range results {
		if r.workers < pick.workers && r.rate >= 0.97*best.rate {
			pick = r
		}
	}
	fmt.Printf("自动调优：实测 %d 路并发约 %.1f 密码/秒，本次用 %d 路。\n", pick.workers, pick.rate, pick.workers)
	return pick.workers, "", false
}

// probeWorkers 用 workers 路并发试密码约 1 秒，返回实测吞吐（密码/秒）。
// 探针密码是合成的错密码；万一撞中正确密码，返回 hit=true 并带回该密码，
// 调用方直接当找到处理，不用再跑整本字典。
func probeWorkers(ctx context.Context, archivePath string, workers int) (rate float64, hit string, found bool) {
	probeCtx, cancel := context.WithTimeout(ctx, autoTuneProbeWindow)
	defer cancel()

	var next, done int64
	var hitOnce sync.Once
	var hitPass string
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if probeCtx.Err() != nil {
					return
				}
				n := atomic.AddInt64(&next, 1)
				pw := fmt.Sprintf("arcdictkey-probe-%d-%d", workers, n-1)
				isHit, _ := tryOnePassword(probeCtx, archivePath, pw)
				if isHit {
					hitOnce.Do(func() { hitPass = pw })
					cancel()
					return
				}
				atomic.AddInt64(&done, 1)
			}
		}()
	}
	wg.Wait()
	if hitPass != "" {
		return 0, hitPass, true
	}
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 || done == 0 {
		return 0, "", false
	}
	return float64(done) / elapsed, "", false
}

// warnSlowArchive 在开测前给出耗时预警。
// 单条耗时直接用空密码测试实测，比按「包大小 ÷ 理论吞吐」估算更贴近真实机器；
// 只有连这个保守估计都超过 1 小时才提示，避免正常场景被无谓打扰。
func warnSlowArchive(perPassword time.Duration, total, workers int) {
	if total < 100 || perPassword <= 0 || workers < 1 {
		return
	}
	// 并发下总耗时按 worker 数折算，否则预警会比实际慢 N 倍
	estimated := perPassword * time.Duration(total) / time.Duration(workers)
	if estimated < time.Hour {
		return
	}
	fmt.Printf("\n提示：本包每测试一个密码约需 %s，%d 个密码按 %d 路并发。\n",
		formatCost(perPassword), total, workers)
	fmt.Println("可随时按 Ctrl+C 中断。")
}

// formatCost 显示单条测试的耗时，小于 1 秒时用毫秒，避免显示成「0秒」
func formatCost(d time.Duration) string {
	if d < time.Second {
		if ms := d.Milliseconds(); ms > 0 {
			return fmt.Sprintf("%d 毫秒", ms)
		}
		return "不到 1 毫秒"
	}
	return formatDuration(d)
}

// errInterrupted 表示用户按了 Ctrl+C，进度已保存
var errInterrupted = errors.New("已中断")

// progressSink 由 GUI 模式设置，接收每次进度更新；CLI 下为 nil，
// 原终端进度打印不受影响。
var progressSink func(archivePath string, tried, total int, currentPass string)

// crackAutoResume 由 GUI 模式设置：有进度文件时直接从断点继续，
// 不停下来问用户（GUI 里没有可读的终端输入）。
var crackAutoResume bool

// passwordJob 带序号，worker 用它记录自己正处理到第几条，
// 进度落盘时取所有 worker 的最小值作为「安全完成前缀」
type passwordJob struct {
	index int
	value string
}

// 函数说明：破解压缩文件
// 参数：
// archivePath: 压缩文件路径
// passwords: 密码列表
// meta: 字典信息（用于断点续跑，可为 nil）
// 返回：密码，错误信息
//
// 并发模型：固定数量的 worker 从 jobs 里取密码并发执行 7z t，
// 任一 worker 命中后取消 ctx（同时杀掉其余正在跑的 7z 进程）并立即返回。
// 并发数默认取 CPU 核心数；预估超过 5 分钟的大活会先按实测吞吐自动调优
// （1、2、4、8…路各跑约 1 秒选最快），显式指定 ARCDICTKEY_WORKERS 时不调优。
// 中途中断时把「所有 worker 都已越过」的那一段写入进度文件，下次接着跑。
func crackArchive(archivePath string, passwords []string, meta *dictMeta) (string, error) {
	startTime := time.Now() // 记录开始时间

	// 防双开：先加锁再干活；锁被别人持有时直接返回，不跑、不写进度。
	// 锁在函数返回时删除（defer），心跳先停再删锁，避免心跳刷新一个已删的文件。
	lockPath, err := acquireArchiveLock(archivePath)
	if err != nil {
		return "", err
	}
	if lockPath != "" {
		defer releaseArchiveLock(lockPath)
		stopHeartbeat := startLockHeartbeat(lockPath)
		defer stopHeartbeat()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// GUI 停止按钮用的停止通道（注册与注销）；触发的监听放在后面的
	// 信号处理旁，和 Ctrl+C 一起把 interrupted 置位再取消 ctx。
	stopCh := beginRunStop()
	defer endRunStop(stopCh)

	// 联网共享版：指纹表命中时先试已知密码（离线版为空操作）。
	if fpPassword := shareLookupPassword(archivePath); fpPassword != "" {
		if outcome, _ := testPassword(context.Background(), archivePath, fpPassword); outcome == testPassed {
			fmt.Println("\n指纹表命中，密码已找到。")
			return fpPassword, nil
		}
	}

	// 首先尝试空密码，同时用它实测单条密码的代价。
	// 这一步和下面的续跑询问都用默认信号处理：此时还没有进度可丢，
	// 让 Ctrl+C 直接结束进程，比挂在一个读不到输入的问句上更符合预期。
	emptyStart := time.Now()
	if outcome, reason := testPassword(context.Background(), archivePath, ""); outcome == testPassed {
		elapsed := time.Since(emptyStart)
		fmt.Printf("\n破解用时: %s\n", formatCost(elapsed))
		return "", nil
	} else if outcome == testFatal {
		return "", &archiveFatalError{reason: reason}
	}
	perPassword := time.Since(emptyStart)

	total := len(passwords)
	if total == 0 {
		return "", fmt.Errorf("未找到正确密码")
	}

	// 检查上次的进度
	fingerprint := ""
	startIndex := 0
	if meta != nil {
		fingerprint = meta.Fingerprint()
		if done, ok := loadProgress(archivePath, fingerprint, total); ok {
			fmt.Printf("\n检测到上次未完成的进度：已完成 %d/%d 条\n", done, total)
			if crackAutoResume {
				// GUI 模式：不问，直接从断点继续
				startIndex = done
				fmt.Printf("从第 %d 条继续...\n", startIndex+1)
				for i := 0; i < startIndex; i++ {
					passwords[i] = ""
				}
			} else {
				answer := strings.TrimSpace(readInput("直接回车继续，输入 n 重新开始: "))
				if answer == "n" || answer == "N" {
					clearProgress(archivePath)
				} else {
					startIndex = done
					fmt.Printf("从第 %d 条继续...\n", startIndex+1)
					// 已跳过的部分不会再被测试，及时释放它们占用的内存
					for i := 0; i < startIndex; i++ {
						passwords[i] = ""
					}
				}
			}
		}
	}

	// 从这里开始有进度可保存：Ctrl+C 改为先落盘再退出，而不是让进程直接消失
	var interrupted int32
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case <-sigCh:
			atomic.StoreInt32(&interrupted, 1)
			cancel()
		case <-ctx.Done():
		}
	}()

	// GUI 停止按钮：关闭停止通道时，和 Ctrl+C 一样先把 interrupted 置位
	// 再取消 ctx——只取消 ctx 不置位的话，完成逻辑会把这次取消当成
	// “字典跑完了”，进度不保存、任务行标成未找到。
	// 通道在运行开始前已注册，关得早也没关系：select 读到已关闭的通道会立刻触发。
	go func() {
		select {
		case <-stopCh:
			atomic.StoreInt32(&interrupted, 1)
			cancel()
		case <-ctx.Done():
		}
	}()

	remaining := total - startIndex
	baseWorkers := crackWorkers(remaining)

	// 先尝试 GPU 双引擎（hashcat）；提不出 hash 或 hashcat 不可用时回退 CPU。
	// 只交剩余密码，断点续跑已跳过的部分不再交给 GPU。
	if dictFullyLoaded() {
		if pass, err := crackArchiveDual(ctx, archivePath, passwords[startIndex:]); err == nil {
			fmt.Printf("\n破解用时: %s\n", formatCost(time.Since(startTime)))
			clearProgress(archivePath)
			return pass, nil
		}
	}

	// CPU 路径再按实测吞吐自动选并发数：核数只是上限参考，不是性能本身。
	// 耗时预警移到这里，用调优后的路数算才准。
	// 探针撞中正确密码时直接返回，后面不用再跑。
	workers, hitPass, hitOK := autoTuneWorkers(ctx, archivePath, remaining, perPassword, baseWorkers)
	if hitOK {
		fmt.Printf("\n破解用时: %s\n", formatCost(time.Since(startTime)))
		clearProgress(archivePath)
		return hitPass, nil
	}
	warnSlowArchive(perPassword, remaining, workers)

	var (
		tried   int64
		printMu sync.Mutex
		wg      sync.WaitGroup
	)
	positions := make([]int64, workers)
	for i := range positions {
		positions[i] = int64(startIndex)
	}

	found := make(chan string, 1)
	fatal := make(chan string, 1)
	jobs := make(chan passwordJob)

	// 分发任务；命中后停止继续投放。
	// 取走一条就把槽位置空，已试过的密码可以被回收，内存随进度下降。
	go func() {
		defer close(jobs)
		for i := startIndex; i < total; i++ {
			if !dictWaitFor(i) {
				continue // 云端字典流中断，该槽位无密码可试
			}
			select {
			case <-ctx.Done():
				return
			case jobs <- passwordJob{index: i, value: dictValueAt(i, passwords[i])}:
				passwords[i] = ""
			}
		}
	}()

	// 定期落盘进度
	if meta != nil {
		go func() {
			ticker := time.NewTicker(checkpointInterval)
			defer ticker.Stop()
			last := startIndex
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					safe := safeDone(positions, startIndex)
					if safe-last >= checkpointStride {
						if err := saveProgress(archivePath, fingerprint, total, safe); err == nil {
							last = safe
						}
					}
				}
			}
		}()
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for job := range jobs {
				if ctx.Err() != nil {
					return
				}
				// GUI 暂停门：暂停时 worker 在这里停住，恢复后继续
				waitIfPaused(ctx)
				atomic.StoreInt64(&positions[w], int64(job.index))

				// 单条密码尝试：首块快速判错 + 完整 7z 测试（与自动调优探针共用）
				hit, fatalReason := tryOnePassword(ctx, archivePath, job.value)
				if hit {
					select {
					case found <- job.value:
					default:
					}
					cancel()
					return
				}
				if fatalReason != "" {
					select {
					case fatal <- fatalReason:
					default:
					}
					cancel()
					return
				}

				if ctx.Err() != nil {
					return
				}

				// 进度行由多个 worker 共享，输出需要串行化
				n := int(atomic.AddInt64(&tried, 1)) + startIndex
				printMu.Lock()
				fmt.Print(formatProgress(n, total, job.value))
				printMu.Unlock()
				if progressSink != nil {
					progressSink(archivePath, n, total, job.value)
				}
			}
		}(w)
	}

	wg.Wait()
	elapsed := time.Since(startTime)

	// 用户中断：保存安全前缀后退出
	if atomic.LoadInt32(&interrupted) == 1 {
		if meta != nil {
			if safe := safeDone(positions, startIndex); safe > startIndex {
				if err := saveProgress(archivePath, fingerprint, total, safe); err != nil {
					fmt.Printf("\n进度保存失败：%v\n", err)
				} else {
					fmt.Printf("\n已中断，进度已保存（%d/%d），下次运行会询问是否继续。\n", safe, total)
				}
			} else {
				fmt.Println("\n已中断，本次没有新增完成的进度。")
			}
		}
		return "", errInterrupted
	}

	select {
	case reason := <-fatal:
		fmt.Println()
		clearProgress(archivePath)
		return "", &archiveFatalError{reason: reason}
	default:
	}

	select {
	case pass := <-found:
		// tried 只统计失败的次数，命中这一条要补上
		count := int(atomic.LoadInt64(&tried)) + 1
		fmt.Printf("\n破解用时: %s (平均 %.1f 密码/秒)\n", formatCost(elapsed), speedOf(count, elapsed))
		clearProgress(archivePath)
		return pass, nil
	default:
	}

	count := int(atomic.LoadInt64(&tried))
	fmt.Printf("\n破解用时: %s (平均 %.1f 密码/秒)\n", formatCost(elapsed), speedOf(count, elapsed))
	clearProgress(archivePath)
	return "", fmt.Errorf("未找到正确密码")
}

// safeDone 计算「所有 worker 都已越过」的条数。
// positions 里存的是各 worker 正在处理的序号，取最小值即可：
// 比它小的序号一定已经交出去并处理完了。
func safeDone(positions []int64, startIndex int) int {
	safe := int64(1) << 62
	for _, p := range positions {
		if p < safe {
			safe = p
		}
	}
	// 还没有 worker 领过任务时，进度不能退回到起点之前
	if safe == int64(1)<<62 || safe < int64(startIndex) {
		return startIndex
	}
	return int(safe)
}
