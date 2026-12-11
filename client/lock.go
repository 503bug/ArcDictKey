package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// errArchiveLocked 表示另一个进程正在破解同一个包，本次运行已停止。
var errArchiveLocked = errors.New("已有另一个进程正在破解此包")

// lockStaleAfter 锁文件超过这个时间没被刷新，就视为残留（持有进程已死），可接管。
// 持有锁的进程每分钟心跳刷新一次，所以活着的进程锁永远不会过期；
// 只有崩溃、断电、kill -9 这类来不及删锁的情况才会留下过期锁。
const lockStaleAfter = 30 * time.Minute

// lockHeartbeatInterval 锁心跳间隔：持有锁的进程每隔这么久刷新一次锁文件时间，
// 证明自己还活着（哪怕暂停中），避免被误判为残留。
const lockHeartbeatInterval = time.Minute

// envNoLock 跳过防双开锁定（确认自己在做什么时用）
const envNoLock = "ARCDICTKEY_NO_LOCK"

// acquireArchiveLock 为一次破解加锁：防止两个进程同时跑同一个包，
// 互相写坏断点进度文件（两个实例各写各的 checkpoint，最后一个写的人覆盖，
// 进度会倒退、已试过的密码会被重跑，甚至两边都以为自己在跑）。
// 返回锁文件路径（"" 表示未加锁，如用户跳过或锁文件建不出来）；
// 已持有锁时调用方负责在结束时删除。锁被别的进程持有且未过期时返回 errArchiveLocked。
func acquireArchiveLock(archivePath string) (string, error) {
	if os.Getenv(envNoLock) == "1" {
		return "", nil
	}
	lockPath := archivePath + ".lock"
	now := time.Now()
	content := fmt.Sprintf("pid=%d\nstarted=%s\n", os.Getpid(), now.Format(time.RFC3339))

	// O_EXCL 保证两个同时启动的进程只有一个能建锁。
	for attempt := 0; attempt < 3; attempt++ {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err == nil {
			// 写不进也比不跑强：锁建出来了但内容不全，别的进程读到 pid=0，
			// 仍会按“有人持有”处理，不会误闯进来。
			_, _ = f.WriteString(content)
			f.Close()
			return lockPath, nil
		}
		if !os.IsExist(err) {
			// 建不出来（目录只读等）：降级运行，只提示一次，不拦破解。
			fmt.Printf("提示：锁文件建不出来（%v），本次无双开保护。\n", err)
			return "", nil
		}

		// 锁已存在：读它，判断是别人活着的锁、残留锁，还是我们自己的。
		st, statErr := os.Stat(lockPath)
		if statErr != nil {
			// 刚还在，读 stat 却没了：对方恰好退出了，重试一次。
			continue
		}
		holderPID, holderSince := readLockFile(lockPath)
		if holderPID == os.Getpid() {
			// 同一进程里重入（批量模式同一包出现两次等）：刷新后继续。
			_ = os.WriteFile(lockPath, []byte(content), 0644)
			return lockPath, nil
		}
		if time.Since(st.ModTime()) > lockStaleAfter {
			fmt.Printf("提示：旧锁文件已过期（持有进程可能已退出），接管继续。\n")
			_ = os.WriteFile(lockPath, []byte(content), 0644)
			return lockPath, nil
		}
		if holderPID > 0 {
			fmt.Printf("\n已有另一个 ArcDictKey 进程正在破解此包（PID %d，开始于 %s），同时跑会互相写坏断点进度，已停止本次运行。\n", holderPID, holderSince)
		} else {
			fmt.Printf("\n已有另一个 ArcDictKey 进程正在破解此包（锁文件 %s），同时跑会互相写坏断点进度，已停止本次运行。\n", lockPath)
		}
		fmt.Printf("确认无其他进程在跑后，删除 %s 再试；或设置 %s=1 跳过锁定。\n", lockPath, envNoLock)
		return "", errArchiveLocked
	}
	// 锁文件一直在闪烁（对方反复启停）：降级运行，只提示一次。
	fmt.Printf("提示：锁文件状态不稳定，本次无双开保护。\n")
	return "", nil
}

// readLockFile 解析锁文件，返回（持有者 PID，开始时间字符串）。
// 解析失败时返回 (0, "")，调用方按“有人持有但身份不明”处理。
func readLockFile(lockPath string) (int, string) {
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return 0, ""
	}
	pid := 0
	since := ""
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "pid="); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				pid = n
			}
		}
		if v, ok := strings.CutPrefix(line, "started="); ok {
			since = strings.TrimSpace(v)
		}
	}
	return pid, since
}

// startLockHeartbeat 每隔一段时间刷新锁文件时间，证明持有进程还活着。
// 返回停止函数；调用方结束时必须调用（defer），否则 goroutine 泄漏。
func startLockHeartbeat(lockPath string) func() {
	if lockPath == "" {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(lockHeartbeatInterval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case now := <-t.C:
				_ = os.Chtimes(lockPath, now, now)
			}
		}
	}()
	return func() { close(done) }
}

// releaseArchiveLock 删除锁文件（进程正常结束时调用）。
func releaseArchiveLock(lockPath string) {
	if lockPath != "" {
		_ = os.Remove(lockPath)
	}
}
