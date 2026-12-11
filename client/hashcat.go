package main

import (
	"archive/zip"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
)

func hashcatDetect() (path string, ok bool) {
	candidates := []string{
		os.Getenv("ARCDICTKEY_HASHCAT_PATH"),
		"hashcat.exe",
		`C:\hashcat\hashcat.exe`,
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		var statErr error
		if p == "hashcat.exe" {
			p, statErr = exec.LookPath(p)
			if statErr != nil {
				continue
			}
		} else if _, statErr = os.Stat(p); statErr != nil {
			continue
		}
		cmd := exec.Command(p, "--version")
		if err := cmd.Run(); err == nil {
			return p, true
		}
	}
	return "", false
}

var (
	errZipNotImplemented  = errors.New("zip hash extraction not implemented, fallback to CPU")
	err7zNotImplemented   = errors.New("7z hash extraction not implemented, fallback to CPU")
	errRar5NotImplemented = errors.New("rar5 hash extraction not implemented, fallback to CPU")
	errUnsupportedArchive = errors.New("unsupported archive type for hash extraction")
)

// extractZipHash 提取 ZIP 加密哈希：优先最小的 ZipCrypto 条目（pkzip2，
// GPU 校验便宜得多），没有合适的再用最小的 WinZip AES 条目（$zip2$）。
func extractZipHash(archivePath string) (hashLine string, mode int, err error) {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return "", 0, errZipNotImplemented
	}
	defer r.Close()

	var zcTarget, aesTarget *zip.File
	for _, f := range r.File {
		if f.Flags&0x01 == 0 {
			continue
		}
		switch {
		case f.Method == 99:
			if aesTarget == nil || f.CompressedSize64 < aesTarget.CompressedSize64 {
				aesTarget = f
			}
		case f.Method == zip.Store || f.Method == zip.Deflate:
			if f.UncompressedSize64 == 0 {
				continue
			}
			if zcTarget == nil || f.CompressedSize64 < zcTarget.CompressedSize64 {
				zcTarget = f
			}
		}
	}

	// hashcat 17200/17210 内核单条目压缩数据上限 320KB，超了整行被拒；
	// 选最小条目就是为了尽量落在上限内。
	if zcTarget != nil && zcTarget.CompressedSize64 > 12 && zcTarget.CompressedSize64 <= 320<<10 {
		return extractPkzip2Hash(archivePath, zcTarget)
	}
	if aesTarget != nil {
		return extractZip2Hash(archivePath, aesTarget)
	}
	return "", 0, errZipNotImplemented
}

// extractPkzip2Hash 提取单个 ZipCrypto 条目的 pkzip2 哈希。
// 格式：$pkzip2$C*B*[DT*MT{CL*UL*CR*OF*OX}*CT*DL*CS*DA]*$/pkzip2$
func extractPkzip2Hash(archivePath string, target *zip.File) (hashLine string, mode int, err error) {
	compression := 8
	if target.Method == zip.Store {
		compression = 0
	}

	offset, err := target.DataOffset()
	if err != nil {
		return "", 0, errZipNotImplemented
	}

	data := make([]byte, int(target.CompressedSize64))
	fh, err := os.Open(archivePath)
	if err != nil {
		return "", 0, errZipNotImplemented
	}
	defer fh.Close()
	if _, err := fh.ReadAt(data, offset); err != nil {
		return "", 0, errZipNotImplemented
	}

	mode = 17200
	if compression == 0 {
		mode = 17210
	}
	hashLine = fmt.Sprintf("$pkzip2$1*1*2*0*%x*%x*%x*0*%x*%x*%x*%04x*%04x*%s*$/pkzip2$",
		target.CompressedSize64, target.UncompressedSize64, target.CRC32,
		offset, compression, len(data),
		uint16(target.CRC32>>16), target.ModifiedTime,
		hex.EncodeToString(data))
	return hashLine, mode, nil
}

// extractZip2Hash 提取单个 WinZip AES 条目的 $zip2$ 哈希（hashcat mode 13600）。
// 格式：$zip2$*0*<强度>*0*<salt>*<校验值>*<密文长>*<密文>*<认证码>*$/zip2$（均为十六进制）
// hashcat 13600 的密文上限约 8MB，超了回退 CPU 快速校验。
func extractZip2Hash(archivePath string, target *zip.File) (hashLine string, mode int, err error) {
	info, err := parseZipAESEntry(archivePath, target)
	if err != nil {
		return "", 0, err
	}
	if info.ctLen > 8<<20 {
		return "", 0, errZipNotImplemented
	}
	ct := make([]byte, info.ctLen)
	if info.ctLen > 0 {
		fh, err := os.Open(archivePath)
		if err != nil {
			return "", 0, errZipNotImplemented
		}
		defer fh.Close()
		if _, err := fh.ReadAt(ct, info.ctOff); err != nil {
			return "", 0, errZipNotImplemented
		}
	}
	hashLine = fmt.Sprintf("$zip2$*0*%x*0*%s*%s*%x*%s*%s*$/zip2$",
		info.strength,
		hex.EncodeToString(info.salt),
		hex.EncodeToString(info.verify),
		info.ctLen,
		hex.EncodeToString(ct),
		hex.EncodeToString(info.auth))
	return hashLine, 13600, nil
}

func extractHashForHashcat(archivePath string) (hashLine string, mode int, err error) {
	switch cachedArchiveKind(archivePath) {
	case kindZip:
		return extractZipHash(archivePath)
	case kind7z:
		return extract7zHash(archivePath)
	case kindRar:
		return extractRarHash(archivePath)
	default:
		return "", 0, errUnsupportedArchive
	}
}
