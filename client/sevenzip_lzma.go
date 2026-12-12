//go:build !386

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	"github.com/ulikunitz/xz/lzma"
)

// decodeSzLZMAHeader 解码 LZMA1/LZMA2 编码的 7z NextHeader。
func decodeSzLZMAHeader(coderID string, props, packed []byte, unpackedLen uint64) ([]byte, error) {
	coder := szCoder{props: props}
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
