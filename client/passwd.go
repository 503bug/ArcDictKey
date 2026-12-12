package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// dictSource 记录一个实际被使用的密码文件及其原始密码条数
type dictSource struct {
	path      string
	count     int
	encoding  dictEncoding
	converted int
}

// scanPasswords 读取密码文件：识别编码（UTF-8 / GB18030 / UTF-16）后逐行取出
func scanPasswords(path string) ([]string, dictEncoding, int, error) {
	passwords, enc, converted, err := readDictionaryLines(path)
	if err != nil {
		return nil, enc, converted, fmt.Errorf("读取文件失败: %v", err)
	}
	return passwords, enc, converted, nil
}

// 函数说明：获取所有密码（按字典顺序去重，保持原始顺序）
func getAllPasswords() ([]string, string, *dictMeta, error) {
	// 获取可能的密码文件路径
	exePath, _ := os.Executable()
	exeDir := filepath.Dir(exePath)
	currentDir, _ := os.Getwd()

	// 按优先级顺序存储密码文件路径
	dictPaths := []string{
		filepath.Join(currentDir, "passwd.txt"), // 当前目录
		filepath.Join(exeDir, "passwd.txt"),     // 程序目录
	}

	seenPath := make(map[string]struct{})
	seenPass := make(map[string]struct{})
	var uniquePasswords []string
	var usedSources []dictSource

	// 读取所有密码文件，边读边去重（保持原始顺序，避免 map 遍历导致顺序随机）
	for _, path := range dictPaths {
		absPath, err := filepath.Abs(path)
		if err != nil {
			continue
		}
		if _, ok := seenPath[absPath]; ok {
			continue
		}
		seenPath[absPath] = struct{}{}

		passwords, enc, converted, err := scanPasswords(path)
		if err != nil || len(passwords) == 0 {
			continue
		}

		usedSources = append(usedSources, dictSource{
			path:      path,
			count:     len(passwords),
			encoding:  enc,
			converted: converted,
		})
		for _, password := range passwords {
			if _, ok := seenPass[password]; ok {
				continue
			}
			seenPass[password] = struct{}{}
			uniquePasswords = append(uniquePasswords, password)
		}
	}

	// 内置字典始终追加在外部字典之后（去重，外部优先）：用户放了自己的
	// passwd.txt 也不会顶掉内置字典，外部试完自动用内置兜底。
	builtin, rawBytes, ok := loadBuiltinDict()
	if ok {
		noteBuiltinOffset(len(uniquePasswords))
		if dictStreamMode() {
			// 共享版流式下载中：云端字典整段追加（占位槽位由下载线程填充），
			// 不与外部字典去重，重复条目至多多试一次。
			uniquePasswords = append(uniquePasswords, builtin...)
		}
		for _, password := range builtin {
			if dictStreamMode() {
				break
			}
			if _, dup := seenPass[password]; dup {
				continue
			}
			seenPass[password] = struct{}{}
			uniquePasswords = append(uniquePasswords, password)
		}
		// 来源路径带上嵌入字节数：换了内置字典后指纹随之变化，旧进度不误用
		srcPath := fmt.Sprintf("%s（%d 字节）", dictSourceName, rawBytes)
		if rawBytes == 0 {
			srcPath = dictSourceName + "（流式下载中）"
		}
		usedSources = append(usedSources, dictSource{
			path:     srcPath,
			count:    len(builtin),
			encoding: dictUTF8,
		})
	}
	if len(uniquePasswords) == 0 {
		return nil, "", nil, fmt.Errorf("未找到密码文件或密码为空")
	}

	// 生成使用的密码文件信息
	var info strings.Builder
	info.WriteString("使用的密码文件:\n")
	convertedTotal := 0
	for i, src := range usedSources {
		fmt.Fprintf(&info, "%d. %s (包含 %d 个密码，编码 %s)\n", i+1, src.path, src.count, src.encoding)
		convertedTotal += src.converted
	}
	fmt.Fprintf(&info, "\n去重后共 %d 个密码", len(uniquePasswords))
	if convertedTotal > 0 {
		fmt.Fprintf(&info, "\n其中 %d 行不是 UTF-8，已按 GB18030 解码", convertedTotal)
	}

	return uniquePasswords, info.String(), &dictMeta{sources: usedSources, total: len(uniquePasswords)}, nil
}

// 函数说明：保存密码到passwd.txt文件
// 参数：
// password: 密码
// 返回：错误信息
func savePasswordToFile(password string) error {
	// 获取程序路径
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("获取程序路径失败: %v", err)
	}

	// 构建密码文件路径
	passwdPath := filepath.Join(filepath.Dir(exePath), "passwd.txt")

	// 检查密码是否已存在
	content, err := os.ReadFile(passwdPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("读取密码文件失败: %v", err)
	}

	// 如果文件存在，检查密码是否已在文件中（按行精确匹配）
	if err == nil {
		// 将内容分割成行
		lines := strings.Split(string(content), "\n")
		for _, line := range lines {
			// 去除每行前后的空白字符
			trimmedLine := strings.TrimSpace(line)
			// 精确匹配整行
			if trimmedLine == password {
				return nil
			}
		}
	}

	// 以追加模式打开文件
	f, err := os.OpenFile(passwdPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("打开密码文件失败: %v", err)
	}
	defer f.Close()

	// 如果文件不为空且最后一个字符不是换行符，先写入换行符
	if len(content) > 0 && !strings.HasSuffix(string(content), "\n") {
		if _, err := f.WriteString("\n"); err != nil {
			return fmt.Errorf("写入换行符失败: %v", err)
		}
	}

	// 只追加新密码
	if _, err := f.WriteString(password + "\n"); err != nil {
		return fmt.Errorf("写入密码失败: %v", err)
	}

	return nil
}
