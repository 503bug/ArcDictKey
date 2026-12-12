package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDedupeVolumes(t *testing.T) {
	in := []string{"a.part2.rar", "a.part1.rar", "b.7z.002", "b.7z.001", "c.zip"}
	got := dedupeVolumes(append([]string(nil), in...))
	if len(got) != 3 {
		t.Fatalf("want 3, got %v", got)
	}
}

func TestRar4TruncatedHeaderNoPanic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.rar")
	// RAR4 签名 + 主头 + headSize=7 的加密文件头（畸形）
	data := []byte{0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00}
	data = append(data, 0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0) // 主头
	data = append(data, 0, 0, 0x74, 0x04, 0, 7, 0)                   // 文件头 headSize=7
	if err := os.WriteFile(p, data, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := parseRar4(p); err != nil {
		t.Logf("err ok: %v", err)
	}
}

func TestSzVarint(t *testing.T) {
	r := &szReader{data: []byte{0x80, 0x2a}} // 1 字节后续: 值 = 0x2a
	v, err := r.varint()
	if err != nil || v != 0x2a {
		t.Fatalf("varint=%d err=%v", v, err)
	}
}

func TestBoolVectorCap(t *testing.T) {
	r := &szReader{data: []byte{0}}
	if _, err := r.boolVector(1 << 30); err == nil {
		t.Fatal("want error for huge boolVector")
	}
}

func TestParseSzSigHeaderTruncated(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.7z")
	if err := os.WriteFile(p, []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4}, 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseSzSigHeader(p); err == nil {
		t.Fatal("want error")
	}
}
