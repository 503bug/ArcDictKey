//go:build !windows

package main

import "errors"

// 非 Windows 仅用于本地测试构建，右键菜单不可用。
func installContext() error   { return errors.New("右键菜单仅支持 Windows") }
func uninstallContext() error { return errors.New("右键菜单仅支持 Windows") }
