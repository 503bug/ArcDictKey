package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// 添加调试开关
var debugMode bool = false

// VERSION 程序版本号。构建时通过 -ldflags "-X main.VERSION=vX.Y.Z" 注入，
// 直接 go build 未注入时为 "dev"（非正式构建标记）。
// 它决定界面显示与 7z 组件的释放目录(arcdictkey_<VERSION>)，故建议保持 vX.Y.Z 格式。
// 注意：-X 只能注入 var 不能注入 const，所以这里必须是 var。
var VERSION = "dev"

// 主函数
func main() {
	// 立即显示主界面
	clearScreen()

	// 查询arcdictkey.exe所在目录是否有passwd.txt文件，如果没有则创建
	exePath, err := os.Executable()
	if err != nil {
		fmt.Printf("获取程序路径失败: %v\n", err)
		return
	}
	passwdPath := filepath.Join(filepath.Dir(exePath), "passwd.txt")
	if _, err := os.Stat(passwdPath); os.IsNotExist(err) {
		f, err := os.OpenFile(passwdPath, os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			fmt.Printf("创建密码文件失败: %v\n", err)
		} else {
			f.Close()
		}
	}

	// 检查命令行参数
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--gui":
			// --gui [--port=N]：启动本地图形界面（本机回环，不联网）
			port := 0
			for _, a := range os.Args[2:] {
				if strings.HasPrefix(a, "--port=") {
					fmt.Sscanf(a, "--port=%d", &port)
				}
			}
			runGUI(port)
			return
		case "--install":
			runContextCommand(installContext)
			return
		case "--uninstall":
			runContextCommand(uninstallContext)
			return
		default:
			// 如果参数是文件路径，直接处理该文件；否则进入交互模式
			if runFileMode(os.Args[1:]) {
				return
			}
		}
	}

	// 交互模式
	runInteractive()
}

// runContextCommand 执行安装/卸载右键菜单并等待用户确认退出
func runContextCommand(fn func() error) {
	// 失败原因已在 install/uninstall 内部打印，这里只负责等待用户确认
	_ = fn()
	pause("\n按回车键退出...")
}

// runFileMode 处理命令行传入的文件路径，返回是否已处理完毕（需要退出）
func runFileMode(args []string) bool {
	// 路径含空格时可能被拆成多个参数，需合并
	filePath := strings.Join(args, " ")
	if _, err := os.Stat(filePath); err != nil {
		// 若合并后仍失败，尝试只用第一个参数（兼容正确传参的情况）
		filePath = args[0]
	}
	if _, err := os.Stat(filePath); err != nil {
		// 不是有效文件路径，交给交互模式
		return false
	}

	// 获取文件的绝对路径
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		fmt.Printf("无法获取文件的绝对路径: %v\n", err)
		return true
	}

	// 获取密码（从当前目录和程序所在目录查找）
	passwords, passwordsInfo, dictInfo := loadPasswordsOrDefault()

	// 处理文件
	if getFileType(absPath) != -1 {
		processArchive(absPath, passwords, passwordsInfo, dictInfo)
	} else {
		printUnsupported()
	}

	// 右键菜单模式下，按回车键退出
	pause("\n按回车键退出......")
	return true
}
