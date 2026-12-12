package main

import (
	"archive/zip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"hash/crc32"
	"io"
	"os"
	"sync"
	"time"
	"unicode/utf16"
)

// FastVerdict 表示首块快速判错的结果。
type FastVerdict int

const (
	// FastMatch 表示首块解密结果与明文校验一致，密码很可能正确。
	FastMatch FastVerdict = iota
	// FastMismatch 表示首块解密失败，密码一定错误。
	FastMismatch
	// FastUncertain 表示无法判断，需要回退到完整 7z 路径验证。
	FastUncertain
)

// isFastPathEligible 判断该压缩包是否可走首块快速判错路径。
// 环境变量 ARCDICTKEY_FASTCHECK=0 时强制关闭；按文件内容（魔数）识别，仅支持 zip/7z/rar。
func isFastPathEligible(archivePath string) bool {
	if os.Getenv("ARCDICTKEY_FASTCHECK") == "0" {
		return false
	}

	switch cachedArchiveKind(archivePath) {
	case kindZip, kind7z, kindRar:
		return true
	default:
		return false
	}
}

// zipCryptoKeys 是传统 ZipCrypto 的三字密钥状态。
type zipCryptoKeys [3]uint32

func (k *zipCryptoKeys) updateByte(b byte) {
	k[0] = crc32.IEEETable[byte(k[0])^b] ^ (k[0] >> 8)
	k[1] = (k[1]+(k[0]&0xff))*134775813 + 1
	k[2] = crc32.IEEETable[byte(k[2])^byte(k[1]>>24)] ^ (k[2] >> 8)
}

func (k *zipCryptoKeys) decryptByte() byte {
	temp := k[2] | 2
	return byte(((temp * (temp ^ 1)) >> 8) & 0xff)
}

func (k *zipCryptoKeys) decrypt(b byte) byte {
	p := b ^ k.decryptByte()
	k.updateByte(p)
	return p
}

// zipCryptoCheckHeader 用密码解密 12 字节加密头并校验最后一个字节。
func zipCryptoCheckHeader(password string, header []byte, crc uint32, flags uint16, modTime uint16) bool {
	if len(header) != 12 {
		return false
	}

	k := zipCryptoKeys{0x12345678, 0x23456789, 0x34567890}
	for i := 0; i < len(password); i++ {
		k.updateByte(password[i])
	}

	var last byte
	for _, c := range header {
		last = k.decrypt(c)
	}

	expected := byte(crc >> 24)
	if flags&0x08 != 0 {
		expected = byte(modTime >> 8)
	}
	return last == expected
}

// FastPasswordCheck 对候选密码进行首块快速判错。
// zip 的 ZipCrypto 加密用 12 字节加密头校验；7z 的 Copy 压缩用 AES 末块
// 零填充校验 + 小包全量解密 CRC 校验；其他格式仍返回 FastUncertain，
// 由调用方回退完整 7z 验证。按文件内容（魔数）分发，不看扩展名。
func FastPasswordCheck(ctx context.Context, archivePath, password string) (FastVerdict, error) {
	switch cachedArchiveKind(archivePath) {
	case kindZip:
		return fastCheckZip(archivePath, password)
	case kind7z:
		return fastCheck7zCopy(archivePath, password)
	case kindRar:
		return fastCheckRar(archivePath, password)
	default:
		return FastUncertain, nil
	}
}

// zipFastInfo 是 ZIP 快速校验所需的解析结果，解析一次后缓存，
// 避免每试一个密码就重新打开压缩包读中央目录。
type zipFastInfo struct {
	zcOK      bool     // ZipCrypto 加密头是否可用
	zcHeader  [12]byte // ZipCrypto 12 字节加密头
	zcCRC     uint32
	zcFlags   uint16
	zcModTime uint16
	aes       *zipAESInfo // WinZip AES 条目信息，无则为 nil
}

var zipFastInfoCache archiveInfoCache[*zipFastInfo]

// parseZipFastInfo 扫描条目并提取快速校验所需数据：
// 第一个 ZipCrypto 条目的加密头、第一个 AES 条目的 salt/校验值。
func parseZipFastInfo(archivePath string) (*zipFastInfo, error) {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return nil, err
	}
	defer r.Close()

	var zcTarget, aesTarget *zip.File
	for _, f := range r.File {
		if f.Flags&0x01 == 0 {
			continue
		}
		if f.Method == 99 {
			if aesTarget == nil {
				aesTarget = f
			}
		} else if zcTarget == nil {
			zcTarget = f
		}
	}

	info := &zipFastInfo{}
	if zcTarget != nil && zcTarget.UncompressedSize64 > 0 && zcTarget.CompressedSize64 > 0 {
		if offset, err := zcTarget.DataOffset(); err == nil {
			if fh, err := os.Open(archivePath); err == nil {
				n, rerr := fh.ReadAt(info.zcHeader[:], offset)
				fh.Close()
				if n == 12 && (rerr == nil || rerr == io.EOF) {
					info.zcOK = true
					info.zcCRC = zcTarget.CRC32
					info.zcFlags = zcTarget.Flags
					info.zcModTime = zcTarget.ModifiedTime
				}
			}
		}
	}
	if aesTarget != nil {
		if aesInfo, err := parseZipAESEntry(archivePath, aesTarget); err == nil {
			info.aes = aesInfo
		}
	}
	return info, nil
}

// fastCheckZip 对 ZIP 做快速密码校验：有 ZipCrypto 条目用 12 字节加密头校验，
// 只有 WinZip AES 条目时用 PBKDF2 派生的 2 字节校验值比对。
// 解析结果按文件指纹缓存（见 archiveInfoCache），每条密码只做校验本身。
func fastCheckZip(archivePath, password string) (FastVerdict, error) {
	info, err := zipFastInfoCache.get(archivePath, parseZipFastInfo)
	if err != nil || info == nil {
		return FastUncertain, nil
	}

	if info.zcOK {
		// 非 ASCII 密码因字节编码不确定，直接回退。
		for i := 0; i < len(password); i++ {
			if password[i] >= 0x80 {
				return FastUncertain, nil
			}
		}
		if zipCryptoCheckHeader(password, info.zcHeader[:], info.zcCRC, info.zcFlags, info.zcModTime) {
			return FastMatch, nil
		}
		return FastMismatch, nil
	}

	if info.aes != nil {
		// PBKDF2-HMAC-SHA1（1000 轮）派生 2*keyLen+2 字节，末 2 字节与校验值比对。
		// 误判概率 1/65536，命中后仍走完整 7z 验证确认。密码按 UTF-8 字节参与派生
		// （WinZip AES 规范），无编码歧义，不需要 ZipCrypto 的 ASCII 守卫。
		_, keyLen := zipAESParams(info.aes.strength)
		dk := pbkdf2([]byte(password), info.aes.salt, 1000, 2*keyLen+2, sha1.New)
		if dk[2*keyLen] == info.aes.verify[0] && dk[2*keyLen+1] == info.aes.verify[1] {
			return FastMatch, nil
		}
		return FastMismatch, nil
	}

	return FastUncertain, nil
}

// archiveInfoCache 按（路径，大小，修改时间）缓存压缩包解析结果。
// 快速校验每个密码都会解析一次包头，包头在一次运行里是不变的，反复解析纯属浪费。
// 文件被替换（大小或修改时间变化）时自动失效重解析。
type archiveInfoCache[T any] struct {
	mu sync.Mutex
	m  map[string]archiveInfoCacheEntry[T]
}

type archiveInfoCacheEntry[T any] struct {
	size    int64
	modtime time.Time
	info    T
	err     error
}

func (c *archiveInfoCache[T]) get(archivePath string, parse func(string) (T, error)) (T, error) {
	fi, err := os.Stat(archivePath)
	if err != nil {
		return parse(archivePath)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[archivePath]; ok && e.size == fi.Size() && e.modtime.Equal(fi.ModTime()) {
		return e.info, e.err
	}
	info, err := parse(archivePath)
	if c.m == nil {
		c.m = map[string]archiveInfoCacheEntry[T]{}
	}
	c.m[archivePath] = archiveInfoCacheEntry[T]{size: fi.Size(), modtime: fi.ModTime(), info: info, err: err}
	return info, err
}

var szInfoCache archiveInfoCache[*szArchiveInfo]
var rar4InfoCache archiveInfoCache[*rar4Info]

func cachedSzArchiveInfo(archivePath string) (*szArchiveInfo, error) {
	return szInfoCache.get(archivePath, parseSzArchiveInfo)
}

func cachedRar4Info(archivePath string) (*rar4Info, error) {
	return rar4InfoCache.get(archivePath, parseRar4)
}

// fastBufPool 复用全量解密的大缓冲：每个密码都分配几 MB 又马上丢掉，GC 会被拖垮。
// 池子只留 8MB 以内的缓冲，更大的用完即弃，避免常驻几百 MB。
var fastBufPool = sync.Pool{New: func() any { b := make([]byte, 0, 1<<20); return &b }}

func getFastBuf(n int) []byte {
	if bp, ok := fastBufPool.Get().(*[]byte); ok {
		if cap(*bp) >= n {
			return (*bp)[:n]
		}
		*bp = (*bp)[:0]
		fastBufPool.Put(bp)
	}
	return make([]byte, n)
}

func putFastBuf(b []byte) {
	if cap(b) > 0 && cap(b) <= 8<<20 {
		b = b[:0]
		fastBufPool.Put(&b)
	}
}

// maxFastFullDecrypt 是 Store/Copy 全量解密校验的打包数据上限；
// 超过它全量解密比直接跑一次 7z 测试还慢（无 AES-NI 的机器上解密 32MB 要几百毫秒，
// 而 7z 测试约 50ms），只做末块填充校验，其余回退完整 7z 验证。
const maxFastFullDecrypt = 1 << 20

// derive7zKey 按 7z AES 密钥派生算法计算密钥：对 salt + UTF-16LE(密码) +
// 8 字节小端计数器（0..2^power-1）串联后做一次 SHA256。
// power 过大时返回 nil（派生代价不可接受，调用方回退）。
func derive7zKey(password string, salt []byte, power int) []byte {
	if power < 0 || power > 24 {
		return nil
	}
	pw16 := utf16.Encode([]rune(password))
	pwBytes := make([]byte, len(pw16)*2)
	for i, u := range pw16 {
		binary.LittleEndian.PutUint16(pwBytes[i*2:], u)
	}
	prefix := make([]byte, 0, len(salt)+len(pwBytes))
	prefix = append(prefix, salt...)
	prefix = append(prefix, pwBytes...)

	h := sha256.New()
	const chunkSize = 1 << 16
	buf := make([]byte, 0, chunkSize)
	total := uint64(1) << uint(power)
	var counter uint64
	for counter < total {
		buf = buf[:0]
		for len(buf)+len(prefix)+8 <= chunkSize && counter < total {
			buf = append(buf, prefix...)
			var cb [8]byte
			binary.LittleEndian.PutUint64(cb[:], counter)
			buf = append(buf, cb[:]...)
			counter++
		}
		h.Write(buf)
	}
	return h.Sum(nil)
}

// fastCheck7zCopy 对 7z Copy（type 0）压缩包做快速密码校验。
// 第一层：只解密最后一个 AES 块，7z 用零填充，填充字节非零则密码一定错误。
// 第二层（打包数据 ≤1MB）：全量解密并用首个文件的 CRC32 校验。
func fastCheck7zCopy(archivePath, password string) (FastVerdict, error) {
	info, err := cachedSzArchiveInfo(archivePath)
	if err != nil {
		return FastUncertain, nil
	}
	if info.typeVal != 0 {
		return FastUncertain, nil
	}
	if info.packedLen == 0 || info.packedLen%16 != 0 {
		return FastUncertain, nil
	}
	firstSize := info.firstSubSize
	if firstSize == 0 {
		firstSize = info.unpackedLen
	}
	return fastCheckStoreAES(archivePath, int64(32)+int64(info.packPos),
		info.packedLen, info.unpackedLen, firstSize, info.firstCRC,
		func() ([]byte, []byte) {
			return derive7zKey(password, info.salt, info.power), info.iv
		}), nil
}

// fastCheckStoreAES 是 7z Copy 与 RAR4 Store 共用的两层快速校验：
// 第一层末块零填充，第二层小包全量解密 + CRC32。
// derive 在确需校验时才调用（大包无填充可验时直接回退，不付密钥派生开销），
// 返回 nil key 表示派生不支持。crcLen 是参与 CRC 的明文长度（首文件大小）。
func fastCheckStoreAES(archivePath string, dataOff int64, packSize, unpackSize, crcLen uint64, wantCRC uint32, derive func() (key, iv []byte)) FastVerdict {
	padLen := int(packSize - unpackSize)
	// 大包且无填充可验时：第一层派不上用场（padLen=0 时不做填充校验），
	// 第二层全量解密又比直接跑 7z 测试还慢，不如在派生密钥前直接回退，
	// 让 7z 测试决定（约 50ms/条，远快于全量解密几百毫秒）。
	if packSize > maxFastFullDecrypt && (padLen < 1 || padLen > 15) {
		return FastUncertain
	}

	key, iv := derive()
	if key == nil {
		return FastUncertain
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return FastUncertain
	}
	fh, err := os.Open(archivePath)
	if err != nil {
		return FastUncertain
	}
	defer fh.Close()

	// 第一层：末块零填充校验。
	if padLen >= 1 && padLen <= 15 {
		// CBC 解密末块需要前一块密文作 IV；只有一块时用头 IV。
		var prev []byte
		if packSize >= 32 {
			prev = make([]byte, 16)
			if _, err := fh.ReadAt(prev, dataOff+int64(packSize)-32); err != nil {
				return FastUncertain
			}
		} else {
			prev = iv
		}
		last := make([]byte, 16)
		if _, err := fh.ReadAt(last, dataOff+int64(packSize)-16); err != nil {
			return FastUncertain
		}
		dec := make([]byte, 16)
		cipher.NewCBCDecrypter(block, prev).CryptBlocks(dec, last)
		for _, b := range dec[16-padLen:] {
			if b != 0 {
				return FastMismatch
			}
		}
	}

	// 第二层：小包全量解密 + CRC32 校验。
	if packSize > maxFastFullDecrypt {
		return FastUncertain
	}
	packed := getFastBuf(int(packSize))
	defer putFastBuf(packed)
	if _, err := fh.ReadAt(packed, dataOff); err != nil {
		return FastUncertain
	}
	dec := getFastBuf(int(packSize))
	defer putFastBuf(dec)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(dec, packed)
	if crcLen == 0 || crcLen > uint64(len(dec)) {
		return FastUncertain
	}
	if crc32.ChecksumIEEE(dec[:crcLen]) == wantCRC {
		return FastMatch
	}
	return FastMismatch
}
