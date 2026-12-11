package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// 开测前的完整性体检。
//
// 动机：分卷缺一卷、只下一半、文件被截断时，7z 对每个密码都报「数据错误」，
// 旧实现会跑完整本字典再宣布「未找到正确密码」，把「你的文件不全」说成「密码不对」，
// 用户随后只会去换更大的字典。这里在开测前做一次 7z l（只读文件头，秒级），
// 任何一路正向证据成立就直接报错，不浪费几十小时。
//
// 判据只认「声明的内容读不出来」这一条：反过来（尾部只丢了中央目录等）一律放行。

const precheckTimeout = 60 * time.Second

// envSkipPrecheck 关闭开测前的体检（排查误判时用）
const envSkipPrecheck = "ARCDICTKEY_SKIP_PRECHECK"

// precheckArchive 检查压缩包结构是否完整；返回 nil 表示可以开始测密。
func precheckArchive(archivePath string) error {
	if os.Getenv(envSkipPrecheck) == "1" {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), precheckTimeout)
	defer cancel()

	// -p 空密码：加密头的包若不传密码，7z 会阻塞在交互式输入上
	cmd := exec.CommandContext(ctx, getSevenZipPath(), "l", "-slt", "-p", archivePath)
	cmd.Env = append(os.Environ(), "LANG=C.UTF-8")

	var stderr bytes.Buffer
	cmd.Stdout = io.Discard // 文件列表可能有几万行，不需要
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err == nil {
		return nil
	}

	// 超时：不阻塞用户，交给正常流程去试（多花点时间总比误报强）
	if ctx.Err() != nil {
		return nil
	}

	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 2 {
		return nil
	}

	text := strings.ToLower(stderr.String())

	// 加密头 + 未给密码：无法在测密前验证结构，直接放行
	if strings.Contains(text, "cannot open encrypted archive") || strings.Contains(text, "wrong password") {
		return nil
	}

	if strings.Contains(text, "unexpected end of archive") ||
		strings.Contains(text, "cannot open the file as") ||
		strings.Contains(text, "headers error") {
		if hint := missingVolumeHint(archivePath); hint != "" {
			return fmt.Errorf("分卷不完整：%s。请补齐分卷后再试", hint)
		}
		return fmt.Errorf("压缩包不完整（文件被截断或缺少分卷），请重新下载后再试")
	}

	if strings.Contains(text, "unsupported method") {
		return fmt.Errorf("压缩包使用了本机 7z 不支持的编码方式，无法测试密码")
	}

	// 认不出的错误不拦：宁可多试一会儿，也不要误判正常压缩包
	return nil
}

// missingVolumeHint 扫描同目录的分卷集合，指出缺少的那一卷。
// 找不到缺口时返回空串（说明更可能是文件被截断而不是缺卷）。
func missingVolumeHint(archivePath string) string {
	dir := filepath.Dir(archivePath)
	base := filepath.Base(archivePath)
	lower := strings.ToLower(base)

	switch {
	case re7zPartN.MatchString(lower):
		idx := strings.LastIndex(lower, ".7z.")
		return numberedGap(dir, base[:idx]+".7z.", "", 1)
	case reZipPartN.MatchString(lower):
		idx := strings.LastIndex(lower, ".zip.")
		return numberedGap(dir, base[:idx]+".zip.", "", 1)
	case reTarPart.MatchString(lower):
		idx := strings.LastIndex(lower, ".tar.")
		return numberedGap(dir, base[:idx]+".tar.", "", 1)
	case rePartRar.MatchString(lower):
		idx := strings.LastIndex(lower, ".part")
		return rarPartGap(dir, base[:idx])
	case reR01.MatchString(lower):
		// 老式 RAR 分卷：主文件 .rar + .r00、.r01……，主文件缺了根本打不开
		stem := base[:len(base)-4]
		if _, err := os.Stat(filepath.Join(dir, stem+".rar")); err != nil {
			return "缺少 " + stem + ".rar"
		}
		return numberedGap(dir, stem+".r", "", 0)
	case reZ01.MatchString(lower):
		// ZIP 分卷：.z01、.z02…… + 末尾的 .zip
		stem := base[:len(base)-4]
		if _, err := os.Stat(filepath.Join(dir, stem+".zip")); err != nil {
			return "缺少 " + stem + ".zip"
		}
		return numberedGap(dir, stem+".z", "", 1)
	}

	return ""
}

// rarPartGap 处理 name.partN.rar 形式的分卷
func rarPartGap(dir, stem string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}

	prefix := strings.ToLower(stem) + ".part"
	max := 0
	width := 1
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".rar") {
			continue
		}
		digits := name[len(prefix) : len(name)-4]
		n, err := strconv.Atoi(digits)
		if err != nil {
			continue
		}
		if n > max {
			max = n
			width = len(digits)
		}
	}

	if max <= 1 {
		return ""
	}
	for n := 1; n < max; n++ {
		candidate := filepath.Join(dir, fmt.Sprintf("%s.part%0*d.rar", stem, width, n))
		if _, err := os.Stat(candidate); err != nil {
			return "缺少 " + filepath.Base(candidate)
		}
	}
	return ""
}

// numberedGap 在目录里找 prefix+数字+suffix 的连续编号缺口，返回第一个缺失的文件名
func numberedGap(dir, prefix, suffix string, start int) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}

	lowerPrefix := strings.ToLower(prefix)
	max := 0
	width := 1
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		if !strings.HasPrefix(name, lowerPrefix) || !strings.HasSuffix(name, strings.ToLower(suffix)) {
			continue
		}
		digits := name[len(lowerPrefix) : len(name)-len(suffix)]
		n, err := strconv.Atoi(digits)
		if err != nil {
			continue
		}
		if n > max {
			max = n
			width = len(digits)
		}
	}

	if max <= start {
		return ""
	}
	for n := start; n < max; n++ {
		candidate := filepath.Join(dir, fmt.Sprintf("%s%0*d%s", prefix, width, n, suffix))
		if _, err := os.Stat(candidate); err != nil {
			return "缺少 " + filepath.Base(candidate)
		}
	}
	return ""
}
