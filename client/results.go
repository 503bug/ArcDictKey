package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// 测试结果落盘。
//
// 长时间跑字典（73 万条可能十几小时）时，屏幕上的一句话关掉窗口就没了；
// 把结论写到压缩包旁边的 <包名>[results].txt，事后还能查是哪本字典、跑了多久。
// 结论文案按四态分开写：未加密 / 找到 / 未找到 / 无法读取——
// 未加密时密码是空串，若按「空即未找到」写会变成一句错误的结论。

type crackResultKind int

const (
	resultFound       crackResultKind = iota // 找到密码
	resultNotFound                           // 加密，字典跑完仍未找到
	resultUnencrypted                        // 本来就没有密码
	resultFatal                              // 压缩包无法读取，没测完
)

// envNoResults 关闭结果文件写入
const envNoResults = "ARCDICTKEY_NO_RESULTS"

// writeResultFile 把本次测试结论写到 <压缩包>[results].txt。
// 写失败只提示，不影响主流程。
func writeResultFile(archivePath, dictInfo string, kind crackResultKind, password, reason string, elapsed time.Duration) {
	if os.Getenv(envNoResults) == "1" {
		return
	}

	resultPath := archivePath + "[results].txt"

	var b strings.Builder
	b.WriteString("ArcDictKey 测试结果\n")
	b.WriteString(strings.Repeat("-", 40) + "\n")
	fmt.Fprintf(&b, "压缩包：%s\n", archivePath)
	fmt.Fprintf(&b, "测试时间：%s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "耗时：%s\n", formatDuration(elapsed))
	if strings.TrimSpace(dictInfo) != "" {
		b.WriteString("字典：\n")
		for _, line := range strings.Split(strings.TrimSpace(dictInfo), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			fmt.Fprintf(&b, "  %s\n", line)
		}
	}
	fmt.Fprintf(&b, "结果：%s\n", resultText(kind, password, reason))

	if err := os.WriteFile(resultPath, []byte(b.String()), 0644); err != nil {
		fmt.Printf("\n提示：结果文件写入失败：%v\n", err)
		return
	}
	fmt.Printf("测试结果已保存到: %s\n", formatPath(resultPath))
}

// resultText 生成结果行，四种状态互不混用
func resultText(kind crackResultKind, password, reason string) string {
	switch kind {
	case resultFound:
		return fmt.Sprintf("找到解压密码：%s", password)
	case resultUnencrypted:
		return "该压缩包未加密，无需密码"
	case resultFatal:
		return fmt.Sprintf("无法测试：%s", reason)
	default:
		return "未找到密码（字典中的密码已全部试完）"
	}
}
