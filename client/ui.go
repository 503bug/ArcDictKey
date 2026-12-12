package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// clearScreen 清除屏幕内容并显示标题
func clearScreen() {
	switch runtime.GOOS {
	case "windows":
		cmd := exec.Command("cmd", "/c", "cls")
		cmd.Stdout = os.Stdout
		cmd.Run()
	default: // linux, darwin, etc
		fmt.Print("\033[H\033[2J") // ANSI 转义序列清屏
	}
	fmt.Printf("---------------------------------------------------------------------\n")
	fmt.Printf("欢迎使用 ArcDictKey 解压助手 %s\n", VERSION)
	fmt.Printf("---------------------------------------------------------------------\n")
	if debugMode {
		fmt.Println("debugMode: ", debugMode)
	}
}

// printMenu 打印有文件时的菜单
func printMenu() {
	fmt.Println("输入a: 解压所有压缩文件")
	fmt.Println("输入b: 返回上级目录")
	fmt.Println("输入i: 安装右键菜单")
	fmt.Println("输入u: 卸载右键菜单")
	fmt.Println("输入h: 帮助信息")
	fmt.Println("输入q: 退出程序")
}

// printEmptyMenu 打印空目录时的菜单
func printEmptyMenu() {
	fmt.Println("输入0: 退出程序")
	fmt.Println("输入b: 返回上级目录")
	fmt.Println("输入h: 帮助信息")
	fmt.Println("输入i: 安装右键菜单")
	fmt.Println("输入u: 卸载右键菜单")
}

// printHelp 打印帮助信息
func printHelp() {
	fmt.Println("\n帮助信息:")
	fmt.Println("----------------------------------")
	fmt.Println("设置密码文本")
	fmt.Println("在arcdictkey.exe所在目录新建passwd.txt文件，将解压密码写入文件，每行一个密码，密码文件名必须为passwd.txt")
	fmt.Println("----------------------------------")
	fmt.Println("使用方法")
	fmt.Println("1、(推荐)安装右键菜单,通过右键菜单解压文件.")
	fmt.Println("2、命令行模式: arcdictkey 文件路径,例如: arcdictkey .\\test.zip 或 arcdictkey d:\\test\\test.zip")
	fmt.Println("3、交互模式: 直接双击运行 arcdictkey.exe")
	fmt.Printf("-----------------------------------\n")
	fmt.Print("右键菜单安装/卸载方法一：\n")
	fmt.Print("1、右键arcdictkey.exe，选择以【管理员身份运行】\n")
	fmt.Print("2、安装：在交互模式下，输入i，回车，即可安装右键菜单\n")
	fmt.Print("3、卸载：在交互模式下，输入u，回车，即可卸载右键菜单\n")
	fmt.Print("右键菜单安装方法二：\n")
	fmt.Print("1、以管理员权限启动cmd\n")
	fmt.Print("2、安装：在cmd命令行窗口运行 arcdictkey.exe --install\n")
	fmt.Print("3、卸载：在cmd命令行窗口运行 arcdictkey.exe --uninstall\n")
}

// printUnsupported 打印不支持格式时的提示（列表由格式表生成，避免两处维护）
func printUnsupported() {
	fmt.Println("不支持的文件格式，仅支持以下格式：")

	types := make([]int, 0, len(formatTable))
	for t := range formatTable {
		types = append(types, t)
	}
	sort.Ints(types)

	for _, t := range types {
		spec := formatTable[t]
		if len(spec.exts) == 0 {
			fmt.Printf("- %s\n", spec.desc)
			continue
		}
		fmt.Printf("- %s (%s)\n", spec.desc, strings.Join(spec.exts, ", "))
	}
}

// loadPasswordsOrDefault 加载密码字典，失败时退回空列表（只尝试空密码）
func loadPasswordsOrDefault() ([]string, string, *dictMeta) {
	passwords, info, meta, err := getAllPasswords()
	if err != nil {
		fmt.Printf("\n提示：%v\n", err)
		fmt.Println("将尝试空密码，如果失败可以手动输入密码")
		return nil, "", nil
	}
	return passwords, info, meta
}

// handleMenuCommand 处理与文件选择无关的通用命令，返回是否已处理
func handleMenuCommand(choice string, currentDir *string) bool {
	switch choice {
	case "b", "B":
		if parent := filepath.Dir(*currentDir); parent != *currentDir {
			*currentDir = parent
			clearScreen()
		}
		return true
	case "i", "I":
		clearScreen()
		installContext()
		return true
	case "u", "U":
		clearScreen()
		uninstallContext()
		return true
	case "h", "H":
		clearScreen()
		printHelp()
		pause("")
		return true
	}
	return false
}

// resolveArchive 解析用户输入：序号、目录或文件路径。
// 返回待处理的文件路径；若只是切换目录或输入无效则返回 false。
func resolveArchive(choice string, files []string, currentDir *string) (string, bool) {
	// 尝试解析数字选择
	if num, err := strconv.Atoi(choice); err == nil && num > 0 && num <= len(files) {
		selected := files[num-1]
		fullPath := filepath.Join(*currentDir, strings.TrimSuffix(selected, "/"))

		if strings.HasSuffix(selected, "/") {
			// 如果选择的是目录，进入该目录，并且清除屏幕
			*currentDir = fullPath
			clearScreen()
			return "", false
		}
		return fullPath, true
	}

	// 如果不是数字，检查是否是目录或文件路径。
	// 相对路径按当前浏览目录解析，而不是进程启动目录。
	candidate := choice
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(*currentDir, candidate)
	}
	fileInfo, err := os.Stat(candidate)
	if err != nil {
		clearScreen()
		fmt.Printf("无效的路径: %s\n", choice)
		return "", false
	}
	if fileInfo.IsDir() {
		*currentDir = candidate
		clearScreen()
		return "", false
	}
	clearScreen()
	return candidate, true
}

// extractAll 依次处理当前目录下的所有压缩文件
func extractAll(currentDir string, files []string) {
	clearScreen()
	fmt.Println("\n开始处理所有压缩文件...")

	var compressFiles []string
	for _, file := range files {
		if !strings.HasSuffix(file, "/") {
			compressFiles = append(compressFiles, filepath.Join(currentDir, file))
		}
	}

	compressFiles = dedupeVolumes(compressFiles)
	if len(compressFiles) == 0 {
		fmt.Println("当前目录没有压缩文件")
		return
	}

	// 获取所有密码（字典加载与提示由 processArchive 统一输出）
	passwords, passwordsInfo, dictInfo := loadPasswordsOrDefault()

	// 处理每个压缩文件。
	// 破解过程会把已试过的密码置空以回收内存，这里为每个包复制一份切片（字符串本身共享），
	// 否则第一个包跑完全部落空后，后面的包拿到的会是一整份空密码。
	for i, file := range compressFiles {
		fmt.Printf("\n[%d/%d] 处理文件: %s\n", i+1, len(compressFiles), filepath.Base(file))
		processArchive(file, append([]string(nil), passwords...), passwordsInfo, dictInfo)
	}
}

// runInteractive 交互模式主循环：目录浏览、选文件破解、安装/卸载右键菜单等
func runInteractive() {
	currentDir := "."
	for {
		files := findCompressFiles(currentDir)
		fmt.Printf("\n当前目录: %s\n", currentDir)

		var choice string
		if len(files) > 0 {
			fmt.Println("\n发现以下文件和目录：")
			for i, file := range files {
				fmt.Printf("输入%d: %s\n", i+1, file)
			}
			printMenu()
			choice = readInputWithPaste("\n请选择 (输入序号或粘贴路径，右键直接粘贴): ")
		} else {
			fmt.Println("\n当前目录为空")
			printEmptyMenu()
			choice = readInputWithPaste("\n请输入选择项或输入路径(右键直接粘贴): ")
		}

		// 退出
		if choice == "0" || choice == "q" || choice == "Q" {
			fmt.Println("程序已退出")
			return
		}

		// 解压全部
		if choice == "a" || choice == "A" {
			if len(files) == 0 {
				fmt.Println("当前目录没有压缩文件")
				continue
			}
			extractAll(currentDir, files)
			pause("\n按回车键继续...")
			continue
		}

		// 通用命令（切换目录、右键菜单、帮助）
		if handleMenuCommand(choice, &currentDir) {
			continue
		}

		// 选择文件
		archivePath, ok := resolveArchive(choice, files, &currentDir)
		if !ok {
			continue
		}

		// 检查文件是否存在
		if _, err := os.Stat(archivePath); os.IsNotExist(err) {
			fmt.Println("压缩文件不存在")
			continue
		}

		// 检查文件类型
		if getFileType(archivePath) == -1 {
			printUnsupported()
			continue
		}

		// 获取所有密码
		passwords, passwordsInfo, dictInfo := loadPasswordsOrDefault()

		processArchive(archivePath, passwords, passwordsInfo, dictInfo)

		pause("\n按回车键继续...")
	}
}
