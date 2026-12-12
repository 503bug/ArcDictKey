package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// 函数说明：处理解压结果并输出
// 参数：
// archivePath: 压缩文件路径
// extractPath: 解压路径
// password: 密码（空串表示无需密码）
func handleExtract(archivePath, extractPath, password string) {
	if password == "" {
		fmt.Println("\n文件无密码")
	} else {
		fmt.Printf("\n找到正确密码: [%s]\n", password)
	}

	fmt.Println("正在解压文件...")
	if err := extractArchive(archivePath, password, extractPath); err != nil {
		fmt.Printf("解压失败: %v\n", err)
		return
	}

	fmt.Printf("\n解压成功！\n")
	fmt.Printf("文件已保存到: %s\n", formatPath(extractPath))
}

// 函数说明：解压函数
// 参数：
// archivePath: 压缩文件路径
// password: 密码
// extractPath: 解压路径
// 返回：错误信息
func extractArchive(archivePath, password, extractPath string) error {
	// 如果解压目录不存在，则创建解压目录
	if _, err := os.Stat(extractPath); os.IsNotExist(err) {
		if err := os.MkdirAll(extractPath, 0755); err != nil {
			return fmt.Errorf("创建解压目录失败: %v", err)
		}
	}

	args := []string{
		"x",
		"-y",
		format7zPasswordArg(password),
		fmt.Sprintf("-o%s", extractPath),
		archivePath,
	}

	cmd := exec.Command(getSevenZipPath(), args...)
	startTime := time.Now()

	// 启动进度显示，done 关闭后退出
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				fmt.Printf("\r解压中，请稍等... 已用时: %s", formatDuration(time.Since(startTime)))
			}
		}
	}()

	// 执行命令
	err := cmd.Run()

	// 停止进度显示
	close(done)
	fmt.Println()

	// 显示总用时
	fmt.Printf("\n解压完成，总用时: %s\n", formatDuration(time.Since(startTime)))

	if err != nil {
		return fmt.Errorf("解压失败: %v", err)
	}

	return nil
}

// 处理密码破解失败的情况：允许手动输入新密码
// 参数：
// archivePath: 压缩文件路径
// extractPath: 解压路径
// 返回：找到的密码与是否成功
func handleCrackFailed(archivePath, extractPath string) (string, bool) {
	fmt.Println("\n密码破解失败！")

	for {
		password := readInputWithPaste("请输入新的密码，右键直接粘贴(直接回车退出): ")
		if password == "" {
			return "", false
		}

		if outcome, _ := testPassword(context.Background(), archivePath, password); outcome == testPassed {
			shareReportAsync(archivePath, password)
			handleExtract(archivePath, extractPath, password)
			//保存密码到passwd.txt文件
			if err := savePasswordToFile(password); err != nil {
				fmt.Printf("保存密码失败: %v\n", err)
			} else {
				fmt.Printf("新密码【%s】已保存到passwd.txt文件。 \n", password)
			}
			return password, true
		}

		fmt.Println("\n密码错误！请重试或回车退出")
	}
}

//	函数说明：处理压缩文件
//
// 参数：
// archivePath: 压缩文件路径
// passwords: 密码列表
// passwordsInfo: 使用的密码文件信息
// 单包处理结果种类（processArchiveCore 返回，CLI/GUI 各自汇报）。
const (
	outcomeFound       = iota // 破解成功并已解压（password 为空表示包没加密）
	outcomeNoPassword         // 无密码格式，已直接解压
	outcomeInterrupted        // 中断，进度已保存
	outcomeLocked             // 另一个进程正在破解同一个包
	outcomeFatal              // 体检未通过或包本身损坏
	outcomeNotFound           // 字典跑完未找到
)

type processOutcome struct {
	kind        int
	archivePath string // 实际处理的路径（首卷）
	password    string
	err         error
	elapsed     time.Duration
	precheck    bool // fatal 是否来自开测前体检（汇报措辞不同）
}

// processHooks 是处理流程中途的汇报回调；nil 字段表示不汇报。
type processHooks struct {
	onFirstVolume func(firstVolume string)
	onNoPassword  func()
	onCrackStart  func(archivePath string)
}

// processArchiveCore 是 CLI 与 GUI 共用的单包处理流程：分卷定位 → 体检 →
// 无密码直解 → 破解。找到密码时直接解压并写结果文件；未找到时不写结果文件，
// 由调用方决定（CLI 还要问手动密码，GUI 直接标未找到）。
func processArchiveCore(archivePath string, passwords []string, dictInfo string, meta *dictMeta, hooks processHooks) processOutcome {
	// 获取第一个分卷
	if firstVolume := getFirstVolumePath(archivePath); firstVolume != archivePath {
		if hooks.onFirstVolume != nil {
			hooks.onFirstVolume(firstVolume)
		}
		archivePath = firstVolume
	}
	extractPath := getDefaultExtractPath(archivePath)

	// 开测前体检：缺卷/截断的包直接报错，不跑完整本字典再说「未找到」
	if err := precheckArchive(archivePath); err != nil {
		writeResultFile(archivePath, dictInfo, resultFatal, "", err.Error(), 0)
		return processOutcome{kind: outcomeFatal, archivePath: archivePath, err: err, precheck: true}
	}

	// 检查是否需要密码
	if !isPasswordRequired(getFileType(archivePath)) {
		if hooks.onNoPassword != nil {
			hooks.onNoPassword()
		}
		handleExtract(archivePath, extractPath, "")
		return processOutcome{kind: outcomeNoPassword, archivePath: archivePath}
	}

	if hooks.onCrackStart != nil {
		hooks.onCrackStart(archivePath)
	}
	start := time.Now()
	foundPassword, err := crackArchive(archivePath, passwords, meta)
	elapsed := time.Since(start)
	if err == nil {
		shareReportAsync(archivePath, foundPassword)
		handleExtract(archivePath, extractPath, foundPassword)
		kind := resultFound
		if foundPassword == "" {
			// 空密码直接通过：包其实没加密
			kind = resultUnencrypted
		}
		writeResultFile(archivePath, dictInfo, kind, foundPassword, "", elapsed)
		return processOutcome{kind: outcomeFound, archivePath: archivePath, password: foundPassword, elapsed: elapsed}
	}

	// 用户中断：进度已保存，不再写结果文件
	if errors.Is(err, errInterrupted) {
		return processOutcome{kind: outcomeInterrupted, archivePath: archivePath, elapsed: elapsed}
	}

	// 另一个进程正在破解同一个包：原因已在加锁时打印，不写结果文件，
	// 也不问手动密码（那是“字典跑完没找到”才问的），直接返回。
	if errors.Is(err, errArchiveLocked) {
		return processOutcome{kind: outcomeLocked, archivePath: archivePath, err: err, elapsed: elapsed}
	}

	// 压缩包本身读不出来（截断、编码不支持等），继续试密码没有意义
	var fatalErr *archiveFatalError
	if errors.As(err, &fatalErr) {
		writeResultFile(archivePath, dictInfo, resultFatal, "", fatalErr.Error(), elapsed)
		return processOutcome{kind: outcomeFatal, archivePath: archivePath, err: fatalErr, elapsed: elapsed}
	}

	return processOutcome{kind: outcomeNotFound, archivePath: archivePath, elapsed: elapsed}
}

func processArchive(archivePath string, passwords []string, passwordsInfo string, meta *dictMeta) {
	// 获取文件信息
	fileInfo, err := os.Stat(archivePath)
	if err != nil {
		fmt.Printf("无法获取文件信息: %v\n", err)
		return
	}

	fmt.Printf("正在处理文件: %s\n", formatPath(archivePath))
	fmt.Printf("文件大小: %s\n", formatFileSize(fileInfo.Size()))

	// 检查文件类型并显示
	fileType := getFileType(archivePath)
	fmt.Printf("文件类型: %s\n", getFileTypeDesc(fileType))

	out := processArchiveCore(archivePath, passwords, passwordsInfo, meta, processHooks{
		onFirstVolume: func(firstVolume string) {
			fmt.Printf("使用第一个分卷: %s\n", firstVolume)
		},
		onNoPassword: func() {
			fmt.Println("检测到无需密码的文件格式，直接解压...")
		},
		onCrackStart: func(string) {
			if len(passwords) > 0 {
				fmt.Println(passwordsInfo)
			}
			fmt.Println("\n开始尝试破解...")
		},
	})
	switch out.kind {
	case outcomeFatal:
		if out.precheck {
			fmt.Printf("\n检查未通过：%v\n", out.err)
		} else {
			fmt.Printf("\n%s\n", out.err)
		}
	case outcomeNotFound:
		if password, ok := handleCrackFailed(out.archivePath, getDefaultExtractPath(out.archivePath)); ok {
			writeResultFile(out.archivePath, passwordsInfo, resultFound, password, "", out.elapsed)
			return
		}
		writeResultFile(out.archivePath, passwordsInfo, resultNotFound, "", "", out.elapsed)
	}
}
