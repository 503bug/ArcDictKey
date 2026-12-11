package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func crackWithHashcat(ctx context.Context, archivePath, dictPath, hashcatPath string) (string, error) {
	hashLine, mode, err := extractHashForHashcat(archivePath)
	if err != nil || hashLine == "" {
		return "", errors.New("extract hash failed")
	}

	hashFile, err := os.CreateTemp("", "arcdictkey-hashcat-*.hash")
	if err != nil {
		return "", err
	}
	defer os.Remove(hashFile.Name())
	if _, err := hashFile.WriteString(hashLine); err != nil {
		hashFile.Close()
		return "", err
	}
	hashFile.Close()

	outFile, err := os.CreateTemp("", "arcdictkey-hashcat-*.out")
	if err != nil {
		return "", err
	}
	outPath := outFile.Name()
	outFile.Close()
	defer os.Remove(outPath)

	args := []string{"-m", strconv.Itoa(mode), "-a", "0", hashFile.Name(), dictPath, "--potfile-disable", "--outfile", outPath}
	cmd := exec.CommandContext(ctx, hashcatPath, args...)
	if err := cmd.Run(); err != nil {
		return "", err
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return "", errors.New("no password found")
	}
	line := lines[0]
	password := line
	if strings.HasPrefix(line, hashLine+":") {
		password = line[len(hashLine)+1:]
	} else if idx := strings.LastIndex(line, ":"); idx >= 0 && idx < len(line)-1 {
		password = line[idx+1:]
	}
	if outcome, _ := testPassword(ctx, archivePath, password); outcome != testPassed {
		return "", errors.New("hashcat hit failed 7z verification")
	}
	return password, nil
}

func crackArchiveDual(ctx context.Context, archivePath string, passwords []string) (string, error) {
	if os.Getenv("ARCDICTKEY_FORCE_CPU") == "1" {
		return "", errors.New("force cpu, use crackArchive")
	}
	hashcatPath, ok := hashcatDetect()
	if !ok {
		return "", errors.New("fallback to CPU, use crackArchive")
	}
	if _, _, err := extractHashForHashcat(archivePath); err != nil {
		return "", errors.New("fallback to CPU, use crackArchive")
	}

	wordlist, err := os.CreateTemp("", "arcdictkey-wordlist-*.txt")
	if err != nil {
		return "", err
	}
	defer os.Remove(wordlist.Name())
	w := bufio.NewWriter(wordlist)
	for _, p := range passwords {
		w.WriteString(p)
		w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		wordlist.Close()
		return "", err
	}
	wordlist.Close()

	return crackWithHashcat(ctx, archivePath, wordlist.Name(), hashcatPath)
}
