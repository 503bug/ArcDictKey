package main

import (
	"archive/zip"
	"encoding/binary"
	"os"
)

// WinZip AES（method 99）条目解析，hash 提取与快速校验共用。
//
// 条目数据布局：salt（8/12/16 字节）+ 密码校验值（2 字节）+ 密文 +
// 认证码（10 字节 HMAC-SHA1 截断）。密钥由 PBKDF2-HMAC-SHA1
// （1000 轮）派生 2*keyLen+2 字节：加密密钥、MAC 密钥、校验值。
// 强度在 extra 字段 0x9901 里：版本(2) + "AE"(2) + 强度(1) + 实际压缩方式(2)，
// 强度 1/2/3 对应 AES-128/192/256。

// zipAESParams 按强度返回 salt 长度与密钥长度；强度非法返回 0, 0。
func zipAESParams(strength int) (saltLen, keyLen int) {
	switch strength {
	case 1:
		return 8, 16
	case 2:
		return 12, 24
	case 3:
		return 16, 32
	}
	return 0, 0
}

// zipEntryAESStrength 从条目 extra 字段 0x9901 读 AES 强度（1/2/3）。
func zipEntryAESStrength(f *zip.File) (int, bool) {
	extra := f.Extra
	for len(extra) >= 4 {
		tag := binary.LittleEndian.Uint16(extra[0:2])
		size := int(binary.LittleEndian.Uint16(extra[2:4]))
		extra = extra[4:]
		if size > len(extra) {
			return 0, false
		}
		if tag == 0x9901 {
			if size < 7 {
				return 0, false
			}
			strength := int(extra[4])
			if _, keyLen := zipAESParams(strength); keyLen == 0 {
				return 0, false
			}
			return strength, true
		}
		extra = extra[size:]
	}
	return 0, false
}

// zipAESInfo 是 AES 条目的解析结果：salt、校验值、密文位置与认证码。
type zipAESInfo struct {
	strength int
	salt     []byte
	verify   []byte
	ctOff    int64 // 密文在文件中的偏移
	ctLen    int64 // 密文长度（不含 salt/校验值/认证码）
	auth     []byte
}

// parseZipAESEntry 解析 AES 条目的 salt/校验值/认证码与密文位置，不读密文本身。
func parseZipAESEntry(archivePath string, f *zip.File) (*zipAESInfo, error) {
	strength, ok := zipEntryAESStrength(f)
	if !ok {
		return nil, errZipNotImplemented
	}
	saltLen, _ := zipAESParams(strength)
	overhead := int64(saltLen + 2 + 10)
	if f.CompressedSize64 < uint64(overhead) {
		return nil, errZipNotImplemented
	}
	offset, err := f.DataOffset()
	if err != nil {
		return nil, errZipNotImplemented
	}
	fh, err := os.Open(archivePath)
	if err != nil {
		return nil, errZipNotImplemented
	}
	defer fh.Close()

	head := make([]byte, saltLen+2)
	if _, err := fh.ReadAt(head, offset); err != nil {
		return nil, errZipNotImplemented
	}
	auth := make([]byte, 10)
	authOff := offset + int64(f.CompressedSize64) - 10
	if _, err := fh.ReadAt(auth, authOff); err != nil {
		return nil, errZipNotImplemented
	}
	return &zipAESInfo{
		strength: strength,
		salt:     head[:saltLen],
		verify:   head[saltLen:],
		ctOff:    offset + int64(saltLen) + 2,
		ctLen:    int64(f.CompressedSize64) - overhead,
		auth:     auth,
	}, nil
}
