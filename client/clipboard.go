//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// Windows API：剪贴板与按键状态（用于右键粘贴）
var (
	user32           = syscall.NewLazyDLL("user32.dll")
	getAsyncKeyState = user32.NewProc("GetAsyncKeyState")
	openClipboard    = user32.NewProc("OpenClipboard")
	closeClipboard   = user32.NewProc("CloseClipboard")
	getClipboardData = user32.NewProc("GetClipboardData")
	globalLock       = user32.NewProc("GlobalLock")
	globalUnlock     = user32.NewProc("GlobalUnlock")
	globalSize       = user32.NewProc("GlobalSize")
	rtlMoveMemory    = user32.NewProc("RtlMoveMemory")
)

// Windows 虚拟键码与剪贴板格式
const (
	VK_CONTROL = 0x11
	VK_RBUTTON = 0x02
	// CF_UNICODETEXT 读取 UTF-16 文本，中文/Unicode 路径不会乱码。
	// 不能用 CF_TEXT(1)，它只返回 ANSI 文本。
	CF_UNICODETEXT = 13
)

// keyPressed 判断某个虚拟键当前是否处于按下状态
func keyPressed(vk uint32) bool {
	state, _, _ := getAsyncKeyState.Call(uintptr(vk))
	return state&0x8000 != 0
}

// 获取剪贴板内容
func getClipboardText() string {
	// 打开剪贴板
	ret, _, _ := openClipboard.Call(0)
	if ret == 0 {
		return ""
	}
	defer closeClipboard.Call()

	// 获取剪贴板数据（UTF-16）
	h, _, _ := getClipboardData.Call(uintptr(CF_UNICODETEXT))
	if h == 0 {
		return ""
	}

	// 获取数据大小（字节）
	size, _, _ := globalSize.Call(h)
	if size < 2 {
		return ""
	}

	// 锁定内存
	l, _, _ := globalLock.Call(h)
	if l == 0 {
		return ""
	}
	defer globalUnlock.Call(h)

	// 复制为 UTF-16 码元序列
	buf := make([]uint16, size/2)
	rtlMoveMemory.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		l,
		size,
	)

	// 以第一个 NUL 结尾
	for i, v := range buf {
		if v == 0 {
			return syscall.UTF16ToString(buf[:i])
		}
	}

	return syscall.UTF16ToString(buf)
}

func preloadUser32() {
	if err := user32.Load(); err != nil {
		panic("无法加载user32.dll: " + err.Error())
	}
}
