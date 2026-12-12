package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf16"
)

// RAR4（RAR 3.x）加密信息提取与快速密码校验。
//
// 哈希 mode 12500（-hp 加密头）：$RAR3$*0*<salt 8B hex>*<加密结束头 hex>，
// 盐 + 密文取文件末尾 24 字节（分卷为 40 字节：盐 + 32 字节）。
// 校验：解密后前 7 字节必为结束头已知明文 c4 3d 7b 00 40 07 00。
// 依据：hashcat module_12500.c 与 tools/rar32hashcat.py（MIT），
// 密钥派生对照 lclevy/unarcrypto 的 Rar3.keyDerivation（rarfile s2k），
// 代码为独立实现。
//
// 哈希 mode 23700（非 -hp Store）/23800（非 -hp 压缩）：
//   $RAR3$*1*<salt 8B hex>*<FILE_CRC 4B 原始字节 hex>*<pack 十进制>*<unpack 十进制>*1*<packed 数据 hex>*<method 两位 hex>
// method 0x30（Store）→ 23700；0x31-0x35（压缩）→ 23800。
// 格式与 hashcat 官方工具 tools/rar32hashcat.py 逐字一致（salt、FILE_CRC、packed
// 数据均为文件内原始字节直接 hex 编码，不换序、不取反）。
// 限制（hashcat 解析器）：pack ≤ 327528（数据 token 上限 655056 hex 字符，
// 官方工具写的是 327680，但超过 327528 的行会被 tokenizer 拒掉）、
// unpack ≤ 655360、pack 为 16 的倍数；solid 包跳过（首个文件之后的数据流
// 依赖前一文件字典，提 hash 会报假阴性）。
//
// 快速校验两条路：
//   -hp：解密末 16 字节比对结束头明文（即 12500 的核验本身）。
//   Store 文件：末块零填充校验 + ≤32MB 全量解密 CRC32 校验（与 7z Copy 同构）。
//   压缩文件无首块确定性校验（需完整 RAR 解压），回退完整验证。
//
// KDF（RAR3 自定义 SHA-1）：seed = UTF-16LE(密码) + salt(8B)；
// 16×16384 轮，每轮追加 seed + 3 字节小端计数器；每外层首轮取
// 当前摘要第 19 字节作 IV 的 1 字节；key = 最终摘要前 16 字节按
// 4 字节字大端→小端换序；AES-128-CBC。

// rar4EndHeaderMagic 是 RAR4 结束块头的已知明文：CRC16(2) + 类型 0x7b +
// 标志 0x4000 + 大小 0x0007。
var rar4EndHeaderMagic = []byte{0xc4, 0x3d, 0x7b, 0x00, 0x40, 0x07, 0x00}

// rar4Info 是从 RAR4 块里取到的加密参数。
type rar4Info struct {
	hp bool // -hp 加密头
	// hp 时：salt 与 crypt 来自文件末尾。
	salt  [8]byte
	crypt []byte // 16 或 32 字节
	// 非 hp 的首个加密文件：
	packSize   uint64
	unpackSize uint64
	fileCRC    uint32
	method     byte
	dataOff    int64
	isStore    bool
	solid      bool // solid 包：首个文件之后的数据流依赖前一文件字典
}

// rar4KDF 按 RAR3 算法从密码与盐派生 AES-128 key 与 IV。
func rar4KDF(password string, salt []byte) (key, iv []byte) {
	pw16 := utf16.Encode([]rune(password))
	seed := make([]byte, 0, len(pw16)*2+len(salt))
	for _, u := range pw16 {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], u)
		seed = append(seed, b[:]...)
	}
	seed = append(seed, salt...)

	h := sha1.New()
	iv = make([]byte, 16)
	buf := make([]byte, len(seed)+3)
	copy(buf, seed)
	for i := 0; i < 16; i++ {
		for j := 0; j < 0x4000; j++ {
			var cnt [4]byte
			binary.LittleEndian.PutUint32(cnt[:], uint32(i*0x4000+j))
			copy(buf[len(seed):], cnt[:3])
			h.Write(buf)
			if j == 0 {
				iv[i] = h.Sum(nil)[19]
			}
		}
	}
	d := h.Sum(nil)
	key = make([]byte, 16)
	for w := 0; w < 4; w++ {
		v := binary.BigEndian.Uint32(d[w*4:])
		binary.LittleEndian.PutUint32(key[w*4:], v)
	}
	return key, iv
}

func rar4AESDecrypt(key, iv, data []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	dec := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(dec, data)
	return dec
}

// parseRar4 扫 RAR4 块：-hp 返回档案尾信息；否则返回首个加密文件的信息。
// 无加密内容时返回 (nil, nil)。
func parseRar4(archivePath string) (*rar4Info, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 7)
	if _, err := io.ReadFull(f, sig); err != nil {
		return nil, err
	}
	if !bytes.Equal(sig, rar4Signature) {
		return nil, errors.New("rar4: 非 RAR4 签名")
	}

	off := int64(7)
	for off+7 <= st.Size() {
		hdr := make([]byte, 7)
		if _, err := f.ReadAt(hdr, off); err != nil {
			return nil, err
		}
		headType := hdr[2]
		headFlags := binary.LittleEndian.Uint16(hdr[3:5])
		headSize := int64(binary.LittleEndian.Uint16(hdr[5:7]))
		if headSize < 7 {
			return nil, errors.New("rar4: 块头大小异常")
		}
		addSize := int64(0)
		if headFlags&0x8000 != 0 {
			b := make([]byte, 4)
			if _, err := f.ReadAt(b, off+7); err != nil {
				return nil, err
			}
			addSize = int64(binary.LittleEndian.Uint32(b))
		}
		blockLen := headSize + addSize

		switch headType {
		case 0x73: // 主头
			if headFlags&0x0080 != 0 { // -hp
				info := &rar4Info{hp: true}
				tailLen := 16
				if headFlags&0x0001 != 0 { // 分卷：结束头 20 字节，加密后 32
					tailLen = 32
				}
				tail := make([]byte, 8+tailLen)
				if _, err := f.ReadAt(tail, st.Size()-int64(len(tail))); err != nil {
					return nil, err
				}
				copy(info.salt[:], tail[:8])
				info.crypt = tail[8:]
				return info, nil
			}
		case 0x74: // 文件头
			if headFlags&0x0004 == 0 { // 未加密，继续找
				break
			}
			if headSize < 32 || (headFlags&0x0100 != 0 && headSize < 40) {
				break // 文件头截断/畸形，跳过避免越界
			}
			body := make([]byte, headSize)
			if _, err := f.ReadAt(body, off); err != nil {
				return nil, err
			}
			info := &rar4Info{}
			info.packSize = uint64(binary.LittleEndian.Uint32(body[7:11]))
			info.unpackSize = uint64(binary.LittleEndian.Uint32(body[11:15]))
			info.fileCRC = binary.LittleEndian.Uint32(body[16:20])
			info.method = body[25]
			nameSize := int(binary.LittleEndian.Uint16(body[26:28]))
			pos := 32
			if headFlags&0x0100 != 0 { // HIGH_PACK/UNP_SIZE
				info.packSize += uint64(binary.LittleEndian.Uint32(body[pos:pos+4])) << 32
				info.unpackSize += uint64(binary.LittleEndian.Uint32(body[pos+4:pos+8])) << 32
				pos += 8
			}
			pos += nameSize
			// RAR4 头内顺序：文件名 → 盐（8B）→ 扩展时间。
			// 盐紧跟文件名，扩展时间在盐之后，不影响盐的位置。
			if headFlags&0x0400 == 0 {
				break // 加密却无盐，跳过
			}
			if pos+8 > int(headSize) {
				break
			}
			copy(info.salt[:], body[pos:pos+8])
			info.dataOff = off + headSize
			info.isStore = info.method == 0x30
			info.solid = headFlags&0x0010 != 0
			return info, nil
		case 0x7b: // 结束头
			return nil, nil
		}
		off += blockLen
	}
	return nil, nil
}

// maxRar4HashPackSize 是 23700/23800 提 hash 时 packed 数据的上限。
// hashcat 的数据 token 上限为 655056 hex 字符，即 packed 数据 ≤ 327528 字节
// （且须为 16 的倍数）；超过它提 hash 也会被 hashcat 拒掉，不如直接回退 CPU。
const maxRar4HashPackSize = 327528

// maxRar4HashUnpackSize 是 23700/23800 提 hash 时 unpack 数据的上限（hashcat 解析器规定）。
const maxRar4HashUnpackSize = 655360

// extractRar4Hash 提取 RAR4 档案的 hashcat 哈希：
//
//	-hp → mode 12500（加密结束头）；
//	非 -hp Store → mode 23700；非 -hp 压缩 → mode 23800。
//
// 23700/23800 的 hash 带整段 packed 数据，大包、solid 包、无盐或 method 不在
// 0x30-0x35 范围内的包提不出来，回退 CPU。
func extractRar4Hash(archivePath string) (hashLine string, mode int, err error) {
	info, err := cachedRar4Info(archivePath)
	if err != nil || info == nil {
		return "", 0, errRar4NotImplemented
	}
	if info.hp {
		hashLine = fmt.Sprintf("$RAR3$*0*%s*%s",
			hex.EncodeToString(info.salt[:]),
			hex.EncodeToString(info.crypt))
		return hashLine, 12500, nil
	}
	// solid 包的首个文件之后数据流依赖前一文件字典，官方工具同样跳过整个 solid 包。
	if info.solid {
		return "", 0, errRar4NotImplemented
	}
	if info.packSize == 0 || info.packSize%16 != 0 || info.packSize > maxRar4HashPackSize ||
		info.unpackSize == 0 || info.unpackSize > maxRar4HashUnpackSize {
		return "", 0, errRar4NotImplemented
	}
	if info.method == 0x30 {
		// 23700 要求 unpack ≤ pack（Store 的打包数据就是原文加填充）。
		if info.unpackSize > info.packSize {
			return "", 0, errRar4NotImplemented
		}
		mode = 23700
	} else if info.method >= 0x31 && info.method <= 0x35 {
		mode = 23800
	} else {
		return "", 0, errRar4NotImplemented
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return "", 0, errRar4NotImplemented
	}
	defer f.Close()
	packed := make([]byte, info.packSize)
	if _, err := f.ReadAt(packed, info.dataOff); err != nil {
		return "", 0, errRar4NotImplemented
	}
	// FILE_CRC 按文件头里的原始 4 字节 hex 编码（小端序原样），与官方工具一致。
	var crcBytes [4]byte
	binary.LittleEndian.PutUint32(crcBytes[:], info.fileCRC)
	hashLine = fmt.Sprintf("$RAR3$*1*%s*%s*%d*%d*1*%s*%02x",
		hex.EncodeToString(info.salt[:]),
		hex.EncodeToString(crcBytes[:]),
		info.packSize,
		info.unpackSize,
		hex.EncodeToString(packed),
		info.method)
	return hashLine, mode, nil
}

// fastCheckRar4 对 RAR4 做快速密码校验：
//
//	-hp：解密末块比对结束头已知明文；
//	Store：末块零填充 + ≤32MB 全量解密 CRC32；
//	压缩文件回退。
func fastCheckRar4(archivePath, password string) (FastVerdict, error) {
	info, err := cachedRar4Info(archivePath)
	if err != nil || info == nil {
		return FastUncertain, nil
	}
	if info.hp {
		key, iv := rar4KDF(password, info.salt[:])
		dec := rar4AESDecrypt(key, iv, info.crypt)
		if len(dec) < 7 {
			return FastUncertain, nil
		}
		if bytes.Equal(dec[:7], rar4EndHeaderMagic) {
			return FastMatch, nil
		}
		return FastMismatch, nil
	}
	if !info.isStore {
		return FastUncertain, nil
	}
	if info.packSize == 0 || info.packSize%16 != 0 || info.unpackSize == 0 {
		return FastUncertain, nil
	}
	return fastCheckStoreAES(archivePath, info.dataOff,
		info.packSize, info.unpackSize, info.unpackSize, info.fileCRC,
		func() ([]byte, []byte) {
			return rar4KDF(password, info.salt[:])
		}), nil
}

// fastCheckRar 按签名分发 RAR5/RAR4 快速校验。
func fastCheckRar(archivePath, password string) (FastVerdict, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return FastUncertain, nil
	}
	defer f.Close()
	sig := make([]byte, 8)
	n, _ := io.ReadFull(f, sig)
	if n >= 8 && bytes.Equal(sig[:8], rar5Signature) {
		return fastCheckRar5(archivePath, password)
	}
	if n >= 7 && bytes.Equal(sig[:7], rar4Signature) {
		return fastCheckRar4(archivePath, password)
	}
	return FastUncertain, nil
}
