package main

import (
	"context"
	"sync"
	"sync/atomic"
)

// BatchScheduler 只作 GUI 的暂停控制器：Pause/Resume 同步驱动 worker 暂停门，
// IsPaused 供 GUI 查询状态。任务列表在 guiServer 自有，CLI 批量直接遍历文件列表。
type BatchScheduler struct {
	Paused bool
	mu     sync.Mutex
}

func (s *BatchScheduler) Pause() {
	s.mu.Lock()
	s.Paused = true
	setWorkersPaused(true)
	s.mu.Unlock()
}

func (s *BatchScheduler) Resume() {
	s.mu.Lock()
	s.Paused = false
	setWorkersPaused(false)
	s.mu.Unlock()
}

func (s *BatchScheduler) IsPaused() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Paused
}

var (
	workersPaused bool
	workersMu     sync.Mutex
	resumeCh      = make(chan struct{})
)

func setWorkersPaused(paused bool) {
	workersMu.Lock()
	defer workersMu.Unlock()
	if paused == workersPaused {
		return
	}
	workersPaused = paused
	if paused {
		resumeCh = make(chan struct{})
	} else {
		close(resumeCh)
	}
}

func waitIfPaused(ctx context.Context) {
	workersMu.Lock()
	paused := workersPaused
	ch := resumeCh
	workersMu.Unlock()
	if !paused {
		return
	}
	select {
	case <-ch:
	case <-ctx.Done():
	}
}

// runStop 是当前正在跑的一次破解的停止通道：GUI 的“停止”按钮关闭它，
// crackArchive 收到后取消 ctx（等同 Ctrl+C）：worker 退出、hashcat 被杀、进度落盘。
// 同一进程里一次只跑一个破解（CLI 单次、GUI 顺序跑队），所以一个全局通道就够。
var (
	runStopMu  sync.Mutex
	runStopCh  chan struct{}
	stopWanted int32 // 本次运行是否由用户点了停止（与 Ctrl+C 区分，GUI 用它决定任务行状态）
)

// beginRunStop 注册本次运行的停止通道；crackArchive 入口调用，结束时用 endRunStop 注销。
// 同时清掉上一次运行留下的停止标记。
func beginRunStop() chan struct{} {
	runStopMu.Lock()
	defer runStopMu.Unlock()
	atomic.StoreInt32(&stopWanted, 0)
	runStopCh = make(chan struct{})
	return runStopCh
}

// endRunStop 注销本次运行的停止通道；crackArchive 返回时调用（defer）。
func endRunStop(ch chan struct{}) {
	runStopMu.Lock()
	defer runStopMu.Unlock()
	if runStopCh == ch {
		runStopCh = nil
	}
}

// requestRunStop 请求停止当前正在跑的破解（GUI 停止按钮用）。
// 没有任务在跑时什么都不做；多次点也只关一次通道，不会 panic。
func requestRunStop() {
	runStopMu.Lock()
	defer runStopMu.Unlock()
	if runStopCh != nil {
		atomic.StoreInt32(&stopWanted, 1)
		close(runStopCh)
		runStopCh = nil
	}
}

// isRunActive 表示当前是否有破解在跑。
func isRunActive() bool {
	runStopMu.Lock()
	defer runStopMu.Unlock()
	return runStopCh != nil
}

// runStopWasRequested 表示本次运行是否由用户点了停止（而非 Ctrl+C）。
func runStopWasRequested() bool {
	return atomic.LoadInt32(&stopWanted) == 1
}
