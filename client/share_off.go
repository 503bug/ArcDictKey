//go:build !share

package main

// 离线版：无联网共享，指纹查表与上报均为空操作。
// 共享版实现见 share.go（-tags share 构建）。

func shareLookupPassword(archivePath string) string { return "" }

func shareReportAsync(archivePath, password string) {}

func dictStreamMode() bool         { return false }
func dictFullyLoaded() bool        { return true }
func dictWaitFor(index int) bool   { return true }
func noteBuiltinOffset(offset int) {}

func dictValueAt(index int, fallback string) string { return fallback }
