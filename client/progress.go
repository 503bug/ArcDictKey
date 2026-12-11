package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// 断点续跑。
//
// 大字典跑一个包可能要十几小时，中途关窗口、断电、按 Ctrl+C 都会让前面的工作全白费。
// 这里把「已完成到第几条」写到压缩包旁边的 <包名>[progress].json，
// 下次启动若压缩包与字典都没变，就询问是否接着跑。
//
// 记录的是「安全完成前缀」而不是「已提交条数」：并发下密码是乱序完成的，
// 只有所有 worker 都已越过的那一段才能保证测完，否则续跑会漏掉中间几条。

const (
	progressVersion = 1
	// checkpointStride 两次落盘之间至少新增的完成条数，避免每轮都写文件
	checkpointStride = 200
	// checkpointInterval 落盘检查间隔
	checkpointInterval = 2 * time.Second
)

// dictMeta 记录本次使用的字典，用于判断进度文件是否仍然适用
type dictMeta struct {
	sources []dictSource
	total   int
}

// Fingerprint 由字典文件路径、大小、修改时间与去重后条数算出。
// 任何一项变化都说明字典换了，旧进度不能再复用。
func (m *dictMeta) Fingerprint() string {
	if m == nil {
		return ""
	}

	h := sha256.New()
	fmt.Fprintf(h, "total=%d\n", m.total)
	for _, src := range m.sources {
		var size int64
		var mtime int64
		if info, err := os.Stat(src.path); err == nil {
			size = info.Size()
			mtime = info.ModTime().UnixNano()
		}
		fmt.Fprintf(h, "%s|%d|%d|%d\n", src.path, size, mtime, src.count)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// progressState 是 <包名>[progress].json 的内容
type progressState struct {
	Version     int    `json:"version"`
	Archive     string `json:"archive"`
	Fingerprint string `json:"dict_fingerprint"`
	Total       int    `json:"total"`
	Completed   int    `json:"completed"`
	Updated     string `json:"updated"`
}

// progressPath 进度文件与结果文件放在一起，跟着压缩包走
func progressPath(archivePath string) string {
	return archivePath + "[progress].json"
}

// loadProgress 读取可用进度；文件不存在、损坏或与当前字典/压缩包不匹配时返回 0,false
func loadProgress(archivePath, fingerprint string, total int) (int, bool) {
	data, err := os.ReadFile(progressPath(archivePath))
	if err != nil {
		return 0, false
	}

	var state progressState
	if err := json.Unmarshal(data, &state); err != nil {
		return 0, false
	}

	if state.Version != progressVersion ||
		state.Fingerprint != fingerprint ||
		state.Total != total ||
		state.Completed <= 0 ||
		state.Completed >= total {
		return 0, false
	}

	return state.Completed, true
}

// saveProgress 原子写入进度：先写临时文件再改名，避免中途断电留下半截 JSON
func saveProgress(archivePath, fingerprint string, total, completed int) error {
	state := progressState{
		Version:     progressVersion,
		Archive:     archivePath,
		Fingerprint: fingerprint,
		Total:       total,
		Completed:   completed,
		Updated:     time.Now().Format("2006-01-02 15:04:05"),
	}

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}

	path := progressPath(archivePath)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// clearProgress 任务正常结束（找到密码 / 字典跑完）后删除进度文件
func clearProgress(archivePath string) {
	_ = os.Remove(progressPath(archivePath))
}
