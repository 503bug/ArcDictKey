//go:build !share

package main

import (
	"bytes"
	"compress/gzip"
	"embed"
	"io"
	"strings"
	"unicode/utf8"
)

// 内置字典：当前目录与程序目录都没有 passwd.txt 时的兜底字典，
// 让单个 exe 也能直接开跑。字典文件放在 client/resources/dict/ 下，
// 编译时嵌入：优先读 passwd.txt.gz（gzip 压缩，大字典推荐），
// 没有则读 passwd.txt（明文，一行一个密码）。
// 替换字典只需换掉该目录下的文件后重新编译，无需改代码。

const dictSourceName = "内置字典"

//go:embed resources/dict
var builtinDictFS embed.FS

// loadBuiltinDict 读取并解析内置字典，返回去重前的密码列表与嵌入文件字节数。
// 没有可用字典文件或内容为空时返回 ok=false。
func loadBuiltinDict() (passwords []string, rawBytes int, ok bool) {
	raw, isGz, found := readBuiltinDictFile()
	if !found {
		return nil, 0, false
	}
	rawBytes = len(raw)

	if isGz {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, 0, false
		}
		defer gz.Close()
		raw, err = io.ReadAll(gz)
		if err != nil {
			return nil, 0, false
		}
	}

	text := strings.TrimPrefix(string(raw), "\ufeff")
	for _, line := range strings.Split(text, "\n") {
		// 与外部字典一致：非 UTF-8 行按 GB18030 解码，兼容 GBK 字典
		if !utf8.ValidString(line) {
			if fixed, decoded := decodeGB18030(line); decoded {
				line = fixed
			}
		}
		if line = strings.TrimSpace(line); line != "" {
			passwords = append(passwords, line)
		}
	}
	if len(passwords) == 0 {
		return nil, 0, false
	}
	return passwords, rawBytes, true
}

// readBuiltinDictFile 从嵌入目录取字典文件原始字节，.gz 优先。
func readBuiltinDictFile() (raw []byte, isGz bool, found bool) {
	if data, err := builtinDictFS.ReadFile("resources/dict/passwd.txt.gz"); err == nil {
		return data, true, true
	}
	if data, err := builtinDictFS.ReadFile("resources/dict/passwd.txt"); err == nil {
		return data, false, true
	}
	return nil, false, false
}
