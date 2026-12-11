package main

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// 密码字典的编码识别。
//
// 背景：Windows 记事本「另存为 ANSI」得到的字典是 GBK/GB18030，而程序原先按字节
// 原样读取，中文密码会整份变成乱码——密码明明在字典里，却一个也试不中。
// 这里按「BOM → 严格 UTF-8 校验 → GB18030」的顺序判定，并逐行兜底：
// 同一份字典里混着 UTF-8 与 GBK 时也不会整份作废。

type dictEncoding int

const (
	dictUTF8 dictEncoding = iota
	dictGB18030
	dictUTF16LE
	dictUTF16BE
)

func (e dictEncoding) String() string {
	switch e {
	case dictGB18030:
		return "GB18030"
	case dictUTF16LE:
		return "UTF-16LE"
	case dictUTF16BE:
		return "UTF-16BE"
	default:
		return "UTF-8"
	}
}

// dictSampleSize 编码判定只需看文件开头，密码字典可能有几百 MB
const dictSampleSize = 64 * 1024

// detectDictEncoding 读取文件开头判定编码。
// 判定失败（文件打不开）时返回 UTF-8，让后续读取去暴露真正的错误。
func detectDictEncoding(path string) dictEncoding {
	file, err := os.Open(path)
	if err != nil {
		return dictUTF8
	}
	defer file.Close()

	sample := make([]byte, dictSampleSize)
	n, err := io.ReadFull(file, sample)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return dictUTF8
	}
	sample = sample[:n]

	switch {
	case bytes.HasPrefix(sample, []byte{0xEF, 0xBB, 0xBF}):
		return dictUTF8
	case bytes.HasPrefix(sample, []byte{0xFF, 0xFE}):
		return dictUTF16LE
	case bytes.HasPrefix(sample, []byte{0xFE, 0xFF}):
		return dictUTF16BE
	}

	if isValidUTF8Sample(sample) {
		return dictUTF8
	}
	return dictGB18030
}

// isValidUTF8Sample 判断样本是否为合法 UTF-8。
// 样本末尾可能正好截断在多字节字符中间，那不算错误；
// 但中间出现非法字节就说明不是 UTF-8。
func isValidUTF8Sample(sample []byte) bool {
	for i := 0; i < len(sample); {
		r, size := utf8.DecodeRune(sample[i:])
		if r == utf8.RuneError && size == 1 {
			// 末尾被截断的多字节序列：首字节声明的长度超过样本剩余字节
			if need := utf8SequenceLen(sample[i]); need > len(sample)-i {
				return true
			}
			return false
		}
		i += size
	}
	return true
}

// utf8SequenceLen 返回 UTF-8 首字节对应的序列长度，非法首字节返回 0
func utf8SequenceLen(b byte) int {
	switch {
	case b < 0x80:
		return 1
	case b >= 0xF0 && b <= 0xF7:
		return 4
	case b >= 0xE0:
		return 3
	case b >= 0xC0:
		return 2
	default:
		return 0
	}
}

// readDictionaryLines 按识别出的编码读取密码字典，返回逐行内容与统计信息。
// 返回的 converted 是「按 GB18030 转码过的行数」，供界面提示用户。
func readDictionaryLines(path string) (lines []string, enc dictEncoding, converted int, err error) {
	enc = detectDictEncoding(path)

	file, err := os.Open(path)
	if err != nil {
		return nil, enc, 0, err
	}
	defer file.Close()

	// UTF-16 的换行符同样占两字节，按行扫描会切错，只能整份转码后再拆行
	if enc == dictUTF16LE || enc == dictUTF16BE {
		raw, readErr := io.ReadAll(file)
		if readErr != nil {
			return nil, enc, 0, readErr
		}

		order := unicode.LittleEndian
		if enc == dictUTF16BE {
			order = unicode.BigEndian
		}
		decoder := unicode.UTF16(order, unicode.UseBOM).NewDecoder()
		decoded, decodeErr := decoder.Bytes(raw)
		if decodeErr != nil {
			return nil, enc, 0, decodeErr
		}

		for _, line := range strings.Split(string(decoded), "\n") {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if line != "" {
				lines = append(lines, line)
			}
		}
		return lines, enc, 0, nil
	}

	scanner := bufio.NewScanner(file)
	const maxCapacity = 512 * 1024
	scanner.Buffer(make([]byte, maxCapacity), maxCapacity)

	first := true
	for scanner.Scan() {
		line := scanner.Text()
		if first {
			line = strings.TrimPrefix(line, "\ufeff")
			first = false
		}

		// 逐行兜底：GBK 字典里的纯 ASCII 行本身就是合法 UTF-8，
		// 只有中文行需要转码，因此不看文件级判定也能正确处理混合编码
		if !utf8.ValidString(line) {
			if fixed, ok := decodeGB18030(line); ok {
				line = fixed
				converted++
			}
		}

		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, enc, converted, err
	}
	return lines, enc, converted, nil
}

// decodeGB18030 把 GBK/GB18030 字节还原成 UTF-8；无法解码时返回 false
func decodeGB18030(s string) (string, bool) {
	decoder := simplifiedchinese.GB18030.NewDecoder()
	out, _, err := transform.Bytes(decoder, []byte(s))
	if err != nil {
		return s, false
	}
	return string(out), true
}
