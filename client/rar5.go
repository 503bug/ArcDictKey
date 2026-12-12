package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
)

// RAR5 加密信息提取与快速密码校验。
//
// 依据：RAR 5.0 格式（rarlab / unrar 源码逻辑，另见 lclevy/unarcrypto 仅作
// 算法对照，代码为独立实现）。
// 哈希格式：$rar5$16$<salt 16B hex>$<kdfCount>$<iv 16B hex>$8$<check 前 8B hex>$，
// hashcat mode 13000。已用 rar 7.00 造的真包 + hashcat 6.2.6 实测解出 test123。
//
// 密码校验机制（UnRAR cryp5.cpp）：
//   v2 = PBKDF2-HMAC-SHA256(UTF-8密码, salt, 2^kdfCount + 32, dkLen=32)
//   pwcheck[8] = v2 32 字节按字节异或折叠；
//   check1：pwcheck == checkValue[0:8]；
//   check2：SHA256(pwcheck)[0:4] == checkValue[8:12]。
// RAR5 密码是 UTF-8 字节，不做 UTF-16LE 转换，也无需 ASCII 守卫。

var (
	rar5Signature         = []byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00}
	rar4Signature         = []byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00}
	errRar4NotImplemented = errors.New("rar4 hash extraction not implemented, fallback to CPU")
)

// rar5EncInfo 是从 RAR5 块里取到的加密参数。
type rar5EncInfo struct {
	kdfCount   int
	salt       [16]byte
	iv         [16]byte
	checkValue [12]byte
	hasCheck   bool
	// fromArchiveHeader 为真表示来自档案加密头（type 4，-hp 加密头），
	// 该头本身不带 IV，iv 全零。
	fromArchiveHeader bool
}

// rar5Reader 在文件上按偏移顺序读 RAR5 块。
type rar5Reader struct {
	f   *os.File
	off int64
}

func (r *rar5Reader) readBytes(n int) ([]byte, error) {
	if n < 0 {
		return nil, errors.New("rar5: 负长度")
	}
	buf := make([]byte, n)
	if _, err := r.f.ReadAt(buf, r.off); err != nil {
		return nil, err
	}
	r.off += int64(n)
	return buf, nil
}

// rar5Vint 读 RAR5 的变长整数：LEB128，每字节低 7 位小端拼接，
// 最高位 0x80 为继续标志。注意与 7z 的 varint 格式不同。
func (r *rar5Reader) rar5Vint() (uint64, int, error) {
	var v uint64
	n := 0
	for {
		b, err := r.readBytes(1)
		if err != nil {
			return 0, 0, err
		}
		v |= uint64(b[0]&0x7f) << (7 * uint(n))
		n++
		if b[0]&0x80 == 0 {
			return v, n, nil
		}
		if n > 10 {
			return 0, 0, errors.New("rar5: vint 过长")
		}
	}
}

func (r *rar5Reader) readByte() (byte, error) {
	b, err := r.readBytes(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

// parseRar5EncInfo 顺序扫 RAR5 块，返回首个带密码校验值的加密记录。
// 未加密或无校验值时返回 (nil, nil)，调用方回退。
func parseRar5EncInfo(archivePath string) (*rar5EncInfo, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	sig := make([]byte, 8)
	if _, err := io.ReadFull(f, sig); err != nil {
		return nil, err
	}
	if !bytes.Equal(sig, rar5Signature) {
		return nil, errors.New("rar5: 非 RAR5 签名")
	}

	r := &rar5Reader{f: f, off: 8}
	for {
		blockStart := r.off
		if _, err := r.readBytes(4); err != nil { // 头 CRC32
			if err == io.EOF {
				return nil, nil
			}
			return nil, err
		}
		headerSize, headerSizeLen, err := r.rar5Vint()
		if err != nil {
			return nil, err
		}
		headerEnd := blockStart + 4 + int64(headerSizeLen) + int64(headerSize)
		headerType, _, err := r.rar5Vint()
		if err != nil {
			return nil, err
		}
		headerFlags, _, err := r.rar5Vint()
		if err != nil {
			return nil, err
		}
		var dataSize uint64
		if headerFlags&0x0001 != 0 { // extra area 存在
			if _, _, err := r.rar5Vint(); err != nil { // extraSize
				return nil, err
			}
		}
		if headerFlags&0x0002 != 0 { // data area 存在
			dataSize, _, err = r.rar5Vint()
			if err != nil {
				return nil, err
			}
		}

		switch headerType {
		case 4: // 档案加密头：后续块头全部加密，只能用它本身
			info, err := r.parseRar5EncryptionRecord(false)
			if err != nil {
				return nil, err
			}
			if info != nil {
				info.fromArchiveHeader = true
				return info, nil
			}
			return nil, nil
		case 2: // 文件头
			info, err := r.parseRar5FileHeader(headerEnd)
			if err != nil {
				return nil, err
			}
			if info != nil {
				return info, nil
			}
		case 5: // 结束头
			return nil, nil
		}
		// 跳到下一块：头结束 + 数据区。
		r.off = headerEnd + int64(dataSize)
		if st, serr := f.Stat(); serr == nil && r.off >= st.Size() {
			return nil, nil
		}
	}
}

// parseRar5EncryptionRecord 读加密记录体：version vint、flags vint、
// kdfCount 1 字节、salt 16、[iv 16]、[check 12]。无校验值时返回 nil。
func (r *rar5Reader) parseRar5EncryptionRecord(readIV bool) (*rar5EncInfo, error) {
	if _, _, err := r.rar5Vint(); err != nil { // version
		return nil, err
	}
	flags, _, err := r.rar5Vint()
	if err != nil {
		return nil, err
	}
	kdf, err := r.readByte()
	if err != nil {
		return nil, err
	}
	info := &rar5EncInfo{kdfCount: int(kdf)}
	salt, err := r.readBytes(16)
	if err != nil {
		return nil, err
	}
	copy(info.salt[:], salt)
	if readIV {
		iv, err := r.readBytes(16)
		if err != nil {
			return nil, err
		}
		copy(info.iv[:], iv)
	}
	if flags&0x0001 != 0 {
		chk, err := r.readBytes(12)
		if err != nil {
			return nil, err
		}
		copy(info.checkValue[:], chk)
		info.hasCheck = true
	}
	if !info.hasCheck {
		return nil, nil
	}
	return info, nil
}

// parseRar5FileHeader 解析文件头体并扫 extra 区找加密记录（type 0x01）。
// headerEnd 为本块头的末尾偏移，extra 区即体解析后到 headerEnd 之间。
func (r *rar5Reader) parseRar5FileHeader(headerEnd int64) (*rar5EncInfo, error) {
	fileFlags, _, err := r.rar5Vint()
	if err != nil {
		return nil, err
	}
	if _, _, err := r.rar5Vint(); err != nil { // unpackedSize
		return nil, err
	}
	if _, _, err := r.rar5Vint(); err != nil { // attributes
		return nil, err
	}
	if fileFlags&0x0002 != 0 { // mtime
		if _, err := r.readBytes(4); err != nil {
			return nil, err
		}
	}
	if fileFlags&0x0004 != 0 { // dataCRC
		if _, err := r.readBytes(4); err != nil {
			return nil, err
		}
	}
	if _, _, err := r.rar5Vint(); err != nil { // comprInfo
		return nil, err
	}
	if _, _, err := r.rar5Vint(); err != nil { // hostOS
		return nil, err
	}
	nameLen, _, err := r.rar5Vint()
	if err != nil {
		return nil, err
	}
	if nameLen > uint64(headerEnd-r.off) {
		return nil, errors.New("rar5: 文件名长度超过头部剩余")
	}
	if _, err := r.readBytes(int(nameLen)); err != nil {
		return nil, err
	}
	// extra 区：每条记录为 [recSize vint][recType vint][数据]，
	// recSize 含 recType vint 与数据，不含 recSize 自身。
	for r.off < headerEnd {
		recSize, recSizeLen, err := r.rar5Vint()
		if err != nil {
			return nil, err
		}
		recStart := r.off - int64(recSizeLen)
		recType, recTypeLen, err := r.rar5Vint()
		if err != nil {
			return nil, err
		}
		dataLen := int(recSize) - recTypeLen
		if dataLen < 0 {
			return nil, errors.New("rar5: extra 记录长度异常")
		}
		if recType == 0x01 { // 文件加密记录
			info, err := r.parseRar5EncryptionRecord(true)
			if err != nil {
				return nil, err
			}
			if info != nil {
				return info, nil
			}
			// 无校验值：跳过本记录继续找。
			r.off = recStart + int64(recSizeLen) + int64(recSize)
			continue
		}
		// 其他记录直接跳过。
		r.off = recStart + int64(recSizeLen) + int64(recSize)
	}
	return nil, nil
}

// pbkdf2 是 PBKDF2 的最小实现（标准库 HMAC），h 决定 PRF（SHA1/SHA256），
// 避免为 RAR5 / WinZip AES 单独引入 x/crypto。
func pbkdf2(password, salt []byte, iter, dkLen int, h func() hash.Hash) []byte {
	var dk []byte
	var block uint32 = 1
	for len(dk) < dkLen {
		mac := hmac.New(h, password)
		mac.Write(salt)
		var ctr [4]byte
		binary.BigEndian.PutUint32(ctr[:], block)
		mac.Write(ctr[:])
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac = hmac.New(h, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
		block++
	}
	return dk[:dkLen]
}

// rar5PasswordCheck 用 PBKDF2 折叠校验值验密码；两项（折叠值 + SHA256 尾）
// 都对才算通过，错密码误判概率可忽略。
func rar5PasswordCheck(password string, info *rar5EncInfo) bool {
	if info == nil || !info.hasCheck {
		return false
	}
	v2 := pbkdf2([]byte(password), info.salt[:], (1<<uint(info.kdfCount))+32, 32, sha256.New)
	var pwcheck [8]byte
	for i := 0; i < 32; i++ {
		pwcheck[i%8] ^= v2[i]
	}
	if !bytes.Equal(pwcheck[:], info.checkValue[:8]) {
		return false
	}
	sum := sha256.Sum256(pwcheck[:])
	return bytes.Equal(sum[:4], info.checkValue[8:12])
}

var rar5InfoCache archiveInfoCache[*rar5EncInfo]

func cachedRar5EncInfo(archivePath string) (*rar5EncInfo, error) {
	return rar5InfoCache.get(archivePath, parseRar5EncInfo)
}

// extractRar5Hash 提取 RAR5 的 hashcat 哈希（mode 13000）。
// 优先取首个带校验值的文件加密记录；-hp 档案取档案加密头（iv 全零）。
func extractRar5Hash(archivePath string) (hashLine string, mode int, err error) {
	info, err := cachedRar5EncInfo(archivePath)
	if err != nil || info == nil || !info.hasCheck {
		return "", 0, errRar5NotImplemented
	}
	hashLine = fmt.Sprintf("$rar5$16$%s$%d$%s$8$%s",
		hex.EncodeToString(info.salt[:]),
		info.kdfCount,
		hex.EncodeToString(info.iv[:]),
		hex.EncodeToString(info.checkValue[:8]))
	return hashLine, 13000, nil
}

// fastCheckRar5 用 RAR5 自带的密码校验值快速验密码：
// PBKDF2 本身就是验密成本（默认 2^15 次，约十几毫秒），无需拉起外部进程。
// 解析失败、无校验值或 kdfCount 过大时回退完整验证。
func fastCheckRar5(archivePath, password string) (FastVerdict, error) {
	info, err := cachedRar5EncInfo(archivePath)
	if err != nil || info == nil || !info.hasCheck {
		return FastUncertain, nil
	}
	if info.kdfCount < 0 || info.kdfCount > 24 {
		return FastUncertain, nil
	}
	if rar5PasswordCheck(password, info) {
		return FastMatch, nil
	}
	return FastMismatch, nil
}

// extractRarHash 按签名分发 .rar：RAR5 提 hash，RAR4 暂未实现回退 CPU。
func extractRarHash(archivePath string) (hashLine string, mode int, err error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", 0, errRar5NotImplemented
	}
	defer f.Close()
	sig := make([]byte, 8)
	n, _ := io.ReadFull(f, sig)
	if n >= 7 && bytes.Equal(sig[:7], rar4Signature) {
		return extractRar4Hash(archivePath)
	}
	if n >= 8 && bytes.Equal(sig[:8], rar5Signature) {
		return extractRar5Hash(archivePath)
	}
	return "", 0, errRar5NotImplemented
}
