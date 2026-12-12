//go:build !windows

package main

func keyPressed(vk uint32) bool { return false }
func getClipboardText() string  { return "" }

const (
	VK_CONTROL = 0x11
	VK_RBUTTON = 0x02
)

func preloadUser32() {}
