//go:build 386

package main

// 32 位下 ulikunitz/xz 无法编译（1<<31 溢出），编码头回退完整验证。
func decodeSzLZMAHeader(coderID string, props, packed []byte, unpackedLen uint64) ([]byte, error) {
	return nil, err7zNotImplemented
}
