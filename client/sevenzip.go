package main

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/ulikunitz/xz/lzma"
)

//go:embed resources/7z.exe
var sevenZipExe []byte

//go:embed resources/7z.dll
var sevenZipDll []byte

// ensureEmbeddedFile 释放内嵌文件。已存在时校验内容与内嵌字节一致，
// 不一致（被预置/篡改/损坏）则覆盖重写，防止临时目录里被预先放好的
// 假 7z.exe/7z.dll 被当作正版组件执行。
func ensureEmbeddedFile(path string, data []byte) error {
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, data) {
		return nil
	}
	return os.WriteFile(path, data, 0755)
}

// 获取 7z 临时目录（按版本号分子目录，更新后自动使用新版本 7z.exe/dll）
func get7zTempDir() string {
	return filepath.Join(os.TempDir(), "arcdictkey", "arcdictkey_"+VERSION)
}

// 获取7z.exe路径
func getSevenZipPath() string {
	return filepath.Join(get7zTempDir(), "7z.exe")
}

// cleanOld7zVersionDirs 清理旧版本目录，只保留当前版本和上一个版本
func cleanOld7zVersionDirs() {
	baseDir := filepath.Join(os.TempDir(), "arcdictkey")
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return
	}

	const prefix = "arcdictkey_"
	var dirNames []string

	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), prefix) {
			dirNames = append(dirNames, entry.Name())
		}
	}

	if len(dirNames) <= 2 {
		return
	}

	// 按版本号降序排序（新的在前）：compareVersions(a,b) < 0 表示 a 比 b 旧
	sort.Slice(dirNames, func(i, j int) bool {
		vi := strings.TrimPrefix(dirNames[i], prefix)
		vj := strings.TrimPrefix(dirNames[j], prefix)
		return compareVersions(vi, vj) < 0
	})

	// 保留前两个（当前和上一个），删除其余
	for i := 2; i < len(dirNames); i++ {
		os.RemoveAll(filepath.Join(baseDir, dirNames[i]))
	}
}

// init 释放内嵌的 7z 组件并预加载 user32.dll。
// 按版本号创建子目录，更新后新版本使用新目录，无需每次启动覆盖，不影响启动速度
func init() {
	base7zDir := filepath.Join(os.TempDir(), "arcdictkey")
	if err := os.MkdirAll(base7zDir, 0755); err != nil {
		panic(fmt.Sprintf("无法创建临时目录: %v", err))
	}

	tempDir := get7zTempDir()
	if err := os.MkdirAll(tempDir, 0755); err != nil {
		panic(fmt.Sprintf("无法创建临时目录: %v", err))
	}

	sevenZipPath := filepath.Join(tempDir, "7z.exe")
	dllPath := filepath.Join(tempDir, "7z.dll")

	// 释放必要文件（已存在且内容一致时跳过，不一致则覆盖）
	if err := ensureEmbeddedFile(sevenZipPath, sevenZipExe); err != nil {
		panic(fmt.Sprintf("无法释放7z.exe: %v", err))
	}

	if err := ensureEmbeddedFile(dllPath, sevenZipDll); err != nil {
		panic(fmt.Sprintf("无法释放7z.dll: %v", err))
	}

	// 清理旧版本目录，只保留当前版本和上一个版本
	cleanOld7zVersionDirs()

	// 预加载 DLL
	if err := user32.Load(); err != nil {
		panic(fmt.Sprintf("无法加载user32.dll: %v", err))
	}
}

// compareVersions 比较两个版本号字符串（可带 v 前缀）。
// 返回值：1 表示 b 更新，0 表示相同，-1 表示 b 更旧（a 更新）。
func compareVersions(a, b string) int {
	partsA := strings.Split(strings.TrimPrefix(a, "v"), ".")
	partsB := strings.Split(strings.TrimPrefix(b, "v"), ".")

	for i := 0; i < len(partsA) && i < len(partsB); i++ {
		nA, okA := parseVersionPart(partsA[i])
		nB, okB := parseVersionPart(partsB[i])

		if okA && okB {
			if nA < nB {
				return 1
			}
			if nA > nB {
				return -1
			}
		} else {
			if partsA[i] < partsB[i] {
				return 1
			}
			if partsA[i] > partsB[i] {
				return -1
			}
		}
	}

	if len(partsB) > len(partsA) {
		return 1
	}
	if len(partsB) < len(partsA) {
		return -1
	}
	return 0
}

// parseVersionPart 解析版本段为数字，支持 "1"、"10"、"0" 等
func parseVersionPart(s string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, false
	}
	return n, true
}

// ---------------------------------------------------------------------------
// 7z 文件头读取器（纯标准库实现）
// ---------------------------------------------------------------------------

// szReader 是 7z 头数据的顺序读取器。
type szReader struct {
	data []byte
	pos  int
}

// byte 读取一个字节。
func (r *szReader) byte() (byte, error) {
	if r.pos < 0 || r.pos >= len(r.data) {
		return 0, errors.New("7z: 读取字节时已到达数据末尾")
	}
	b := r.data[r.pos]
	r.pos++
	return b, nil
}

// bytes 读取 n 个字节。
func (r *szReader) bytes(n int) ([]byte, error) {
	if n < 0 {
		return nil, errors.New("7z: 读取长度不能为负数")
	}
	if r.pos < 0 || n > len(r.data)-r.pos {
		return nil, fmt.Errorf("7z: 读取 %d 字节时越界（剩余 %d 字节）", n, len(r.data)-r.pos)
	}
	b := r.data[r.pos : r.pos+n]
	r.pos += n
	return b, nil
}

// u32 读取小端 32 位整数。
func (r *szReader) u32() (uint32, error) {
	b, err := r.bytes(4)
	if err != nil {
		return 0, errors.New("7z: 读取 u32 失败: " + err.Error())
	}
	return binary.LittleEndian.Uint32(b), nil
}

// varint 读取 7z 变长整数。
func (r *szReader) varint() (uint64, error) {
	b, err := r.byte()
	if err != nil {
		return 0, errors.New("7z: 读取 varint 首字节失败: " + err.Error())
	}
	if b&0x80 == 0 {
		return uint64(b), nil
	}
	// 7z varint：首字节前导 1 的个数 = 后续字节数，首字节剩余低位是数值高位，
	// 后续字节按小端拼接。之前实现丢了首字节低位且按大端拼接，
	// 值 <128 时走单字节分支看不出来，40MB 包才暴露。
	n := 0
	mask := byte(0x80)
	for mask != 0 && b&mask != 0 {
		n++
		mask >>= 1
	}
	var low uint64
	if mask != 0 {
		low = uint64(b & (mask - 1))
	}
	var add uint64
	for i := 0; i < n; i++ {
		nb, err := r.byte()
		if err != nil {
			return 0, errors.New("7z: 读取 varint 数据字节失败: " + err.Error())
		}
		add |= uint64(nb) << (8 * uint(i))
	}
	return (low << (8 * uint(n))) | add, nil
}

// boolVector 读取 n 个布尔值。
func (r *szReader) boolVector(n int) ([]bool, error) {
	if n < 0 {
		return nil, errors.New("7z: 布尔向量长度不能为负数")
	}
	allDefined, err := r.byte()
	if err != nil {
		return nil, errors.New("7z: 读取布尔向量标记失败: " + err.Error())
	}
	res := make([]bool, n)
	if allDefined == 1 {
		for i := range res {
			res[i] = true
		}
		return res, nil
	}
	buf, err := r.bytes((n + 7) / 8)
	if err != nil {
		return nil, errors.New("7z: 读取布尔向量位图失败: " + err.Error())
	}
	for i := range res {
		res[i] = (buf[i/8]>>(uint(i)%8))&1 == 1
	}
	return res, nil
}

// szPackInfo 描述 PackInfo 段。
type szPackInfo struct {
	packPos   uint64
	packSizes []uint64
}

// parseSzPackInfo 解析 PackInfo 段。
func parseSzPackInfo(r *szReader) (szPackInfo, error) {
	var info szPackInfo

	packPos, err := r.varint()
	if err != nil {
		return info, errors.New("7z: 解析 PackPos 失败: " + err.Error())
	}
	info.packPos = packPos

	num, err := r.varint()
	if err != nil {
		return info, errors.New("7z: 解析 NumPackStreams 失败: " + err.Error())
	}
	if num > uint64(len(r.data)) {
		return info, fmt.Errorf("7z: NumPackStreams 异常: %d", num)
	}

	sizeID, err := r.byte()
	if err != nil {
		return info, errors.New("7z: 读取 Size 标记失败: " + err.Error())
	}
	if sizeID != 0x09 {
		return info, fmt.Errorf("7z: PackInfo 中 Size 标记错误: 0x%02x", sizeID)
	}

	info.packSizes = make([]uint64, num)
	for i := range info.packSizes {
		v, err := r.varint()
		if err != nil {
			return info, fmt.Errorf("7z: 解析第 %d 个 PackSize 失败: %v", i, err)
		}
		info.packSizes[i] = v
	}

	// 可选的 CRC 段在结束标记之前：0x0a + 布尔向量 + 已定义流的 4 字节 CRC。
	if r.pos < len(r.data) && r.data[r.pos] == 0x0a {
		r.pos++
		defined, err := r.boolVector(int(num))
		if err != nil {
			return info, errors.New("7z: 解析 PackInfo CRC 布尔向量失败: " + err.Error())
		}
		for i, ok := range defined {
			if !ok {
				continue
			}
			if _, err := r.bytes(4); err != nil {
				return info, fmt.Errorf("7z: 跳过第 %d 个流的 CRC 失败: %v", i, err)
			}
		}
	}

	crcID, err := r.byte()
	if err != nil {
		return info, errors.New("7z: 读取 PackInfo 结束标记失败: " + err.Error())
	}
	if crcID != 0x00 {
		return info, fmt.Errorf("7z: PackInfo 结束标记错误: 0x%02x", crcID)
	}

	return info, nil
}

// szSigHeader 描述 7z 签名头中的 NextHeader 位置。
type szSigHeader struct {
	nextOffset uint64
	nextSize   uint64
}

// parseSzSigHeader 解析文件签名头并返回 NextHeader 数据。
func parseSzSigHeader(path string) (szSigHeader, []byte, error) {
	var h szSigHeader

	data, err := os.ReadFile(path)
	if err != nil {
		return h, nil, errors.New("7z: 读取文件失败: " + err.Error())
	}
	if len(data) < 32 {
		return h, nil, fmt.Errorf("7z: 文件头不足 32 字节: %d", len(data))
	}
	magic := []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}
	for i, m := range magic {
		if data[i] != m {
			return h, nil, errors.New("7z: 文件签名不匹配，不是 7z 文件")
		}
	}

	h.nextOffset = binary.LittleEndian.Uint64(data[12:20])
	h.nextSize = binary.LittleEndian.Uint64(data[20:28])

	if h.nextOffset > uint64(len(data)-32) {
		return h, nil, fmt.Errorf("7z: NextHeader 偏移越界: %d", h.nextOffset)
	}
	start := uint64(32) + h.nextOffset
	if h.nextSize > uint64(len(data))-start {
		return h, nil, fmt.Errorf("7z: NextHeader 长度越界: %d", h.nextSize)
	}

	next := data[start : start+h.nextSize]
	return h, next, nil
}

// szCoder 描述 7z 文件夹中的一个编码器。
type szCoder struct {
	id    []byte
	props []byte
}

// szFolder 描述一个 7z 文件夹。
type szFolder struct {
	coders []szCoder
}

// szUnpackInfo 描述 UnpackInfo 段。
type szUnpackInfo struct {
	folders     []szFolder
	unpackSizes []uint64
}

// parseSzUnpackInfo 解析 UnpackInfo 段。
func parseSzUnpackInfo(r *szReader) (szUnpackInfo, error) {
	var info szUnpackInfo

	tag, err := r.byte()
	if err != nil {
		return info, errors.New("7z: 读取 UnpackInfo 标记失败: " + err.Error())
	}
	if tag != 0x0b {
		return info, fmt.Errorf("7z: UnpackInfo 标记错误: 0x%02x", tag)
	}

	numFolders, err := r.varint()
	if err != nil {
		return info, errors.New("7z: 读取 NumFolders 失败: " + err.Error())
	}
	if numFolders > uint64(len(r.data)) {
		return info, fmt.Errorf("7z: NumFolders 异常: %d", numFolders)
	}

	external, err := r.byte()
	if err != nil {
		return info, errors.New("7z: 读取 External 标记失败: " + err.Error())
	}
	if external != 0 {
		return info, fmt.Errorf("7z: 不支持 External 文件夹数据: %d", external)
	}

	info.folders = make([]szFolder, int(numFolders))
	totalOut := 0
	for i := range info.folders {
		numCoders, err := r.varint()
		if err != nil {
			return info, fmt.Errorf("7z: 读取第 %d 个文件夹的 NumCoders 失败: %v", i, err)
		}
		if numCoders > uint64(len(r.data)) {
			return info, fmt.Errorf("7z: 第 %d 个文件夹 NumCoders 异常: %d", i, numCoders)
		}

		folder := szFolder{coders: make([]szCoder, int(numCoders))}
		sumIn, sumOut := 0, 0
		for j := range folder.coders {
			main, err := r.byte()
			if err != nil {
				return info, fmt.Errorf("7z: 读取第 %d 个 coder 主字节失败: %v", j, err)
			}
			idSize := int(main & 0x0f)
			id, err := r.bytes(idSize)
			if err != nil {
				return info, fmt.Errorf("7z: 读取第 %d 个 coder ID 失败: %v", j, err)
			}

			numIn, numOut := 1, 1
			if main&0x10 != 0 {
				nIn, err := r.varint()
				if err != nil {
					return info, fmt.Errorf("7z: 读取第 %d 个 coder 输入流数量失败: %v", j, err)
				}
				nOut, err := r.varint()
				if err != nil {
					return info, fmt.Errorf("7z: 读取第 %d 个 coder 输出流数量失败: %v", j, err)
				}
				if nIn > uint64(len(r.data)) || nOut > uint64(len(r.data)) {
					return info, fmt.Errorf("7z: 第 %d 个 coder 流数量异常: %d, %d", j, nIn, nOut)
				}
				numIn, numOut = int(nIn), int(nOut)
			}
			sumIn += numIn
			sumOut += numOut

			var props []byte
			if main&0x20 != 0 {
				propsSize, err := r.varint()
				if err != nil {
					return info, fmt.Errorf("7z: 读取第 %d 个 coder 属性长度失败: %v", j, err)
				}
				if propsSize > uint64(len(r.data)) {
					return info, fmt.Errorf("7z: 第 %d 个 coder 属性长度异常: %d", j, propsSize)
				}
				props, err = r.bytes(int(propsSize))
				if err != nil {
					return info, fmt.Errorf("7z: 读取第 %d 个 coder 属性失败: %v", j, err)
				}
			}

			folder.coders[j] = szCoder{
				id:    append([]byte(nil), id...),
				props: append([]byte(nil), props...),
			}
		}
		info.folders[i] = folder

		if sumIn != 1 || sumOut != 1 {
			numBindPairs := sumOut - 1
			if numBindPairs < 0 {
				return info, fmt.Errorf("7z: 第 %d 个文件夹输出流数量异常: %d", i, sumOut)
			}
			for j := 0; j < numBindPairs; j++ {
				if _, err := r.varint(); err != nil {
					return info, fmt.Errorf("7z: 读取第 %d 个绑定对的输入流失败: %v", j, err)
				}
				if _, err := r.varint(); err != nil {
					return info, fmt.Errorf("7z: 读取第 %d 个绑定对的输出流失败: %v", j, err)
				}
			}

			sumPacked := sumIn - numBindPairs
			if sumPacked < 0 {
				return info, fmt.Errorf("7z: 第 %d 个文件夹打包流数量异常: %d", i, sumPacked)
			}
			if sumPacked != 1 {
				for j := 0; j < sumPacked; j++ {
					if _, err := r.varint(); err != nil {
						return info, fmt.Errorf("7z: 读取第 %d 个打包流索引失败: %v", j, err)
					}
				}
			}
		}
		totalOut += sumOut
	}

	tag, err = r.byte()
	if err != nil {
		return info, errors.New("7z: 读取 unpackSizes 标记失败: " + err.Error())
	}
	if tag != 0x0c {
		return info, fmt.Errorf("7z: unpackSizes 标记错误: 0x%02x", tag)
	}

	if totalOut > len(r.data) {
		return info, fmt.Errorf("7z: unpackSizes 数量异常: %d", totalOut)
	}
	info.unpackSizes = make([]uint64, totalOut)
	for i := range info.unpackSizes {
		size, err := r.varint()
		if err != nil {
			return info, fmt.Errorf("7z: 解析第 %d 个 unpackSize 失败: %v", i, err)
		}
		info.unpackSizes[i] = size
	}

	for {
		id, err := r.byte()
		if err != nil {
			return info, errors.New("7z: 读取 UnpackInfo 属性 ID 失败: " + err.Error())
		}
		switch id {
		case 0x00:
			return info, nil
		case 0x0a:
			defined, err := r.boolVector(len(info.unpackSizes))
			if err != nil {
				return info, errors.New("7z: 解析 unpackSizes CRC 布尔向量失败: " + err.Error())
			}
			for i, ok := range defined {
				if !ok {
					continue
				}
				if _, err := r.bytes(4); err != nil {
					return info, fmt.Errorf("7z: 跳过第 %d 个 unpackSize 的 CRC 失败: %v", i, err)
				}
			}
		default:
			return info, fmt.Errorf("7z: 不支持的 UnpackInfo 属性 ID: 0x%02x", id)
		}
	}
}

// parseSzFilesCRC 解析 FilesInfo 中的 CRC 属性，返回第一个已定义的 CRC。
func parseSzFilesCRC(r *szReader, numFiles uint64) (uint32, bool, error) {
	if numFiles > uint64(len(r.data)) {
		return 0, false, fmt.Errorf("7z: NumFiles 异常: %d", numFiles)
	}

	for {
		id, err := r.varint()
		if err != nil {
			return 0, false, errors.New("7z: 读取 FilesInfo 属性 ID 失败: " + err.Error())
		}
		if id == 0 {
			return 0, false, nil
		}

		size, err := r.varint()
		if err != nil {
			return 0, false, errors.New("7z: 读取 FilesInfo 属性大小失败: " + err.Error())
		}
		if size > uint64(len(r.data)-r.pos) {
			return 0, false, fmt.Errorf("7z: FilesInfo 属性数据越界: %d", size)
		}
		if _, err := r.bytes(int(size)); err != nil {
			return 0, false, errors.New("7z: 跳过 FilesInfo 属性数据失败: " + err.Error())
		}
	}
}

// szCoderType 将压缩编码器 ID 映射为 hashcat 的 7z 类型值。
func szCoderType(id []byte) int {
	s := string(id)
	switch {
	case len(id) == 1 && id[0] == 0x21:
		return 2 // LZMA2
	case s == "\x03\x01\x01":
		return 1 // LZMA1
	case s == "\x03\x04\x01":
		return 3 // PPMD
	case s == "\x04\x02\x02":
		return 6 // BZIP2
	case s == "\x04\x01\x08":
		return 7 // DEFLATE
	default:
		return 0
	}
}

// extract7zHash 从 7z 文件中提取 hashcat 可识别的哈希。
func extract7zHash(archivePath string) (string, int, error) {
	hash, err := extract7zHashRaw(archivePath)
	if err != nil {
		return "", 0, err7zNotImplemented
	}
	return hash, 11600, nil
}

// decodeSzEncodedHeader 解码 7z 编码头（kEncodedHeader 0x17）。
// 编码头后跟 StreamsInfo（PackInfo + UnpackInfo），头部数据经压缩后存放在
// 文件偏移 32+packPos 处。仅支持 LZMA1 与 Copy 编码；含 AES 或其他编码器时
// 返回 err7zNotImplemented，由调用方回退 CPU。
func decodeSzEncodedHeader(archivePath string, next []byte) ([]byte, error) {
	r := &szReader{data: next[1:]}
	id, err := r.byte()
	if err != nil || id != 0x06 {
		return nil, errors.New("7z: 编码头缺少 PackInfo")
	}
	packInfo, err := parseSzPackInfo(r)
	if err != nil {
		return nil, err
	}
	id, err = r.byte()
	if err != nil || id != 0x07 {
		return nil, errors.New("7z: 编码头缺少 UnpackInfo")
	}
	unpackInfo, err := parseSzUnpackInfo(r)
	if err != nil {
		return nil, err
	}
	if len(packInfo.packSizes) == 0 || len(unpackInfo.unpackSizes) == 0 || len(unpackInfo.folders) == 0 {
		return nil, errors.New("7z: 编码头 StreamsInfo 不完整")
	}
	packedLen := packInfo.packSizes[0]
	unpackedLen := unpackInfo.unpackSizes[0]
	if packedLen > 1<<26 || unpackedLen > 1<<26 {
		return nil, errors.New("7z: 编码头数据过大")
	}
	archive, err := os.ReadFile(archivePath)
	if err != nil {
		return nil, errors.New("7z: 读取归档文件失败: " + err.Error())
	}
	dataOff := uint64(32) + packInfo.packPos
	if dataOff > uint64(len(archive)) || packedLen > uint64(len(archive))-dataOff {
		return nil, errors.New("7z: 编码头打包数据偏移越界")
	}
	packed := archive[dataOff : dataOff+packedLen]

	folder := unpackInfo.folders[0]
	if len(folder.coders) == 0 {
		return append([]byte(nil), packed...), nil
	}
	coder := folder.coders[0]
	coderID := string(coder.id)
	if coderID == "\x06\xf1\x07\x01" {
		return nil, err7zNotImplemented
	}
	if len(coder.id) == 0 || (len(coder.id) == 1 && coder.id[0] == 0x00) {
		return append([]byte(nil), packed...), nil
	}
	if coderID != "\x03\x01\x01" && coderID != "\x21" {
		return nil, err7zNotImplemented
	}
	if coderID == "\x03\x01\x01" {
		if len(coder.props) != 5 {
			return nil, errors.New("7z: LZMA1 编码头属性长度异常")
		}
		var buf bytes.Buffer
		buf.Write(coder.props)
		var sz [8]byte
		binary.LittleEndian.PutUint64(sz[:], unpackedLen)
		buf.Write(sz[:])
		buf.Write(packed)
		lr, err := lzma.NewReader(&buf)
		if err != nil {
			return nil, errors.New("7z: LZMA1 编码头解码失败: " + err.Error())
		}
		decoded, err := io.ReadAll(lr)
		if err != nil {
			return nil, errors.New("7z: LZMA1 编码头解码失败: " + err.Error())
		}
		if uint64(len(decoded)) != unpackedLen {
			return nil, errors.New("7z: LZMA1 编码头解出长度不符")
		}
		return decoded, nil
	}
	// LZMA2：props 为 1 字节字典大小指示；packed 数据本身就是 LZMA2 块序列。
	if len(coder.props) != 1 {
		return nil, errors.New("7z: LZMA2 编码头属性长度异常")
	}
	pb := coder.props[0]
	if pb > 40 {
		return nil, errors.New("7z: LZMA2 编码头字典属性异常")
	}
	dictSize := (2 | (int(pb) & 1)) << (int(pb)/2 + 11)
	lr, err := lzma.Reader2Config{DictCap: dictSize}.NewReader2(bytes.NewReader(packed))
	if err != nil {
		return nil, errors.New("7z: LZMA2 编码头解码失败: " + err.Error())
	}
	decoded, err := io.ReadAll(lr)
	if err != nil {
		return nil, errors.New("7z: LZMA2 编码头解码失败: " + err.Error())
	}
	if uint64(len(decoded)) != unpackedLen {
		return nil, errors.New("7z: LZMA2 编码头解出长度不符")
	}
	return decoded, nil
}

// parseSzSubStreams 解析 SubStreamsInfo，返回第一个已定义的 CRC。
// 处理 0x0d（每文件夹子流数）、0x09（子流大小）、0x0a（CRC），0x00 结束。
// 子流总数默认每文件夹 1 个；出现 0x0d 时以其各文件夹子流数之和为准。
func parseSzSubStreams(r *szReader, numFolders int) (uint32, uint64, bool, error) {
	var firstCRC uint32
	var firstSize uint64
	found := false
	numSubStreams := numFolders
	if numSubStreams == 0 {
		numSubStreams = 1
	}
	firstFolderCount := 1
	for {
		subID, err := r.byte()
		if err != nil {
			return 0, 0, false, errors.New("7z: 读取 SubStreamsInfo 属性失败: " + err.Error())
		}
		switch subID {
		case 0x00:
			return firstCRC, firstSize, found, nil
		case 0x0d:
			total := 0
			for i := 0; i < numFolders; i++ {
				n, err := r.varint()
				if err != nil {
					return 0, 0, false, fmt.Errorf("7z: 读取第 %d 个文件夹子流数失败: %v", i, err)
				}
				if i == 0 {
					firstFolderCount = int(n)
				}
				total += int(n)
			}
			if total > 0 {
				numSubStreams = total
			}
		case 0x09:
			// 每文件夹最后一个子流的大小不存（由文件夹总大小推导），只读 total-numFolders 个。
			for i := 0; i < numSubStreams-numFolders; i++ {
				v, err := r.varint()
				if err != nil {
					return 0, 0, false, fmt.Errorf("7z: 读取第 %d 个子流大小失败: %v", i, err)
				}
				// 首个文件夹有多个子流时，第一个列出的大小就是首个子流的大小。
				if i == 0 && firstFolderCount > 1 {
					firstSize = v
				}
			}
		case 0x0a:
			defined, err := r.boolVector(numSubStreams)
			if err != nil {
				return 0, 0, false, errors.New("7z: 解析 SubStreamsInfo CRC 布尔向量失败: " + err.Error())
			}
			allDefined := true
			for _, ok := range defined {
				if !ok {
					allDefined = false
					break
				}
			}
			for i, ok := range defined {
				if !ok {
					continue
				}
				crc, err := r.u32()
				if err != nil {
					return 0, 0, false, fmt.Errorf("7z: 读取 SubStreamsInfo CRC 失败: %v", err)
				}
				if allDefined && i == 0 {
					firstCRC = crc
					found = true
				}
			}
		default:
			return 0, 0, false, fmt.Errorf("7z: 不支持的 SubStreamsInfo 属性 ID: 0x%02x", subID)
		}
	}
}

// szArchiveInfo 是 7z 归档解析出的提 hash / 快速校验共用信息。
type szArchiveInfo struct {
	packPos      uint64 // 打包数据在文件中的偏移（不含 32 字节签名头）
	packedLen    uint64 // 加密打包数据长度
	unpackedLen  uint64 // AES 解密后的流长度（unpackSizes[0]）
	folderTotal  uint64 // 文件夹明文总大小（unpackSizes 末个）
	typeVal     int    // 压缩类型：0=Copy，1=LZMA1，2=LZMA2，3=PPMD，6=BZIP2，7=DEFLATE
	power        int    // AES 密钥派生轮数指数（2^power 次）
	salt         []byte
	iv           []byte
	firstCRC     uint32 // 首个子流（首个文件）的 CRC32
	firstSubSize uint64 // 首个子流的明文大小（0 表示未知）
	compProps    []byte // 压缩编码器属性（type!=0 时）
}

// parseSzArchiveInfo 解析 7z 归档头，返回提 hash 与快速校验共用的信息。
func parseSzArchiveInfo(archivePath string) (*szArchiveInfo, error) {
	_, next, err := parseSzSigHeader(archivePath)
	if err != nil {
		return nil, err
	}
	if len(next) == 0 {
		return nil, errors.New("7z: NextHeader 为空")
	}
	if next[0] == 0x17 {
		next, err = decodeSzEncodedHeader(archivePath, next)
		if err != nil {
			return nil, err
		}
	}

	r := &szReader{data: next}
	var packInfo szPackInfo
	var unpackInfo szUnpackInfo
	var firstCRC uint32
	var firstSubSize uint64

	for {
		id, err := r.byte()
		if err != nil {
			return nil, errors.New("7z: 读取顶层属性 ID 失败: " + err.Error())
		}

		switch id {
		case 0x00:
			goto headerDone
		case 0x06:
			packInfo, err = parseSzPackInfo(r)
			if err != nil {
				return nil, err
			}
		case 0x07:
			unpackInfo, err = parseSzUnpackInfo(r)
			if err != nil {
				return nil, err
			}
		case 0x05:
			numFiles, err := r.varint()
			if err != nil {
				return nil, errors.New("7z: 读取 NumFiles 失败: " + err.Error())
			}
			_, _, err = parseSzFilesCRC(r, numFiles)
			if err != nil {
				return nil, err
			}
		case 0x08:
			crc, firstSize, ok, err := parseSzSubStreams(r, len(unpackInfo.folders))
			if err != nil {
				return nil, err
			}
			if ok {
				firstCRC = crc
			}
			if firstSize > 0 {
				firstSubSize = firstSize
			}
		case 0x04:
			for {
				childID, err := r.byte()
				if err != nil {
					return nil, errors.New("7z: 读取 MainStreamsInfo 属性 ID 失败: " + err.Error())
				}
				if childID == 0x00 {
					break
				}
				switch childID {
				case 0x06:
					packInfo, err = parseSzPackInfo(r)
					if err != nil {
						return nil, err
					}
				case 0x07:
					unpackInfo, err = parseSzUnpackInfo(r)
					if err != nil {
						return nil, err
					}
				case 0x08:
					crc, firstSize, ok, err := parseSzSubStreams(r, len(unpackInfo.folders))
					if err != nil {
						return nil, err
					}
					if ok {
						firstCRC = crc
					}
					if firstSize > 0 {
						firstSubSize = firstSize
					}
				default:
					return nil, fmt.Errorf("7z: 不支持的 MainStreamsInfo 属性 ID: 0x%02x", childID)
				}
			}
		case 0x01:
			continue
		case 0x02, 0x03:
			return nil, fmt.Errorf("7z: 不支持的头属性 ID: 0x%02x", id)
		default:
			return nil, fmt.Errorf("7z: 未知的头属性 ID: 0x%02x", id)
		}
	}

headerDone:
	if firstCRC == 0 {
		return nil, errors.New("7z: 未找到有效的 SubStreamsInfo CRC")
	}
	var (
		typeVal   int
		compProps []byte
		aesProps  []byte
		foundAES  bool
	)
	for _, folder := range unpackInfo.folders {
		aesIdx := -1
		for i, coder := range folder.coders {
			if string(coder.id) == "\x06\xf1\x07\x01" {
				aesIdx = i
				break
			}
		}
		if aesIdx < 0 {
			continue
		}
		if aesIdx+1 >= len(folder.coders) {
			typeVal = 0
			compProps = nil
		} else {
			comp := folder.coders[aesIdx+1]
			if len(comp.id) == 0 || (len(comp.id) == 1 && comp.id[0] == 0x00) {
				typeVal = 0
				compProps = nil
			} else {
				typeVal = szCoderType(comp.id)
				compProps = comp.props
			}
		}
		aesProps = folder.coders[aesIdx].props
		foundAES = true
		break
	}
	if !foundAES {
		return nil, errors.New("7z: 未找到 AES 编码器")
	}
	if len(aesProps) == 0 {
		return nil, errors.New("7z: AES 属性为空")
	}

	b := aesProps[0]
	power := int(b & 0x3f)
	var salt []byte
	saltLen := 0
	ivLen := 16
	iv := make([]byte, 16)
	if b&0xc0 != 0 {
		if len(aesProps) < 2 {
			return nil, errors.New("7z: AES 属性长度不足")
		}
		saltLen = int((b >> 7) & 1)
		ivLen = int((b >> 6) & 1)
		s := aesProps[1]
		saltLen += int(s >> 4)
		ivLen += int(s & 0x0f)
		if len(aesProps) < 2+saltLen+ivLen {
			return nil, errors.New("7z: AES 属性长度不足")
		}
		salt = aesProps[2 : 2+saltLen]
		iv = aesProps[2+saltLen : 2+saltLen+ivLen]
	}

	if len(packInfo.packSizes) == 0 {
		return nil, errors.New("7z: 缺少 PackSize")
	}
	if len(unpackInfo.unpackSizes) == 0 {
		return nil, errors.New("7z: 缺少 unpackSize")
	}
	return &szArchiveInfo{
		packPos:      packInfo.packPos,
		packedLen:    packInfo.packSizes[0],
		unpackedLen:  unpackInfo.unpackSizes[0],
		folderTotal:  unpackInfo.unpackSizes[len(unpackInfo.unpackSizes)-1],
		typeVal:     typeVal,
		power:        power,
		salt:         salt,
		iv:           iv,
		firstCRC:     firstCRC,
		firstSubSize: firstSubSize,
		compProps:    compProps,
	}, nil
}

// extract7zHashRaw 提取 7z 归档的 hashcat hash（mode 11600）。
func extract7zHashRaw(archivePath string) (string, error) {
	info, err := cachedSzArchiveInfo(archivePath)
	if err != nil {
		return "", err
	}
	if info.packedLen > 1<<20 {
		return "", fmt.Errorf("7z: 打包数据过大: %d", info.packedLen)
	}
	archive, err := os.ReadFile(archivePath)
	if err != nil {
		return "", errors.New("7z: 读取归档文件失败: " + err.Error())
	}
	dataOff := uint64(32) + info.packPos
	if dataOff > uint64(len(archive)) || info.packedLen > uint64(len(archive))-dataOff {
		return "", errors.New("7z: 打包数据偏移越界")
	}
	packed := archive[dataOff : dataOff+info.packedLen]
	hash := fmt.Sprintf("$7z$%d$%d$%d$%s$%d$%s$%d$%d$%d$%s",
		info.typeVal, info.power, len(info.salt), hex.EncodeToString(info.salt), len(info.iv), hex.EncodeToString(info.iv),
		info.firstCRC, info.packedLen, info.unpackedLen, hex.EncodeToString(packed))
	if info.typeVal != 0 {
		// crcLen 是首个子流（首个文件）的明文大小，不是文件夹总大小。
		crcLen := info.firstSubSize
		if crcLen == 0 {
			crcLen = info.folderTotal
		}
		attrs := hex.EncodeToString(info.compProps)
		if len(info.compProps) == 0 {
			attrs = "00"
		}
		hash += fmt.Sprintf("$%d$%s", crcLen, attrs)
	}
	return hash, nil
}
