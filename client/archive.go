package main

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/h2non/filetype"
)

// 预编译正则表达式，避免重复编译
var (
	re7zPartN  = regexp.MustCompile(`\.7z\.\d+$`)
	reTarPart  = regexp.MustCompile(`\.tar\.\d+$`)
	reZipPartN = regexp.MustCompile(`\.zip\.\d+$`)
	reZ01      = regexp.MustCompile(`\.z\d{2}$`)
	rePartRar  = regexp.MustCompile(`\.part\d+\.rar$`)
	reR01      = regexp.MustCompile(`\.r\d{2}$`)
	rePartList = []*regexp.Regexp{reZipPartN, reZ01, rePartRar, reR01, re7zPartN, reTarPart}
)

// 支持的文件类型
const (
	TYPE_ZIP      = iota // .zip
	TYPE_RAR             // .rar
	TYPE_7Z              // .7z
	TYPE_ZIP_PART        // .zip.001, .z01 等分卷
	TYPE_RAR_PART        // .part1.rar, .r01 等分卷
	TYPE_7Z_PART         // .7z.001 等分卷
	TYPE_GZ              // .gz, .tar.gz, .tgz
	TYPE_BZ2             // .bz2, .tar.bz2, .tbz2
	TYPE_TAR             // .tar
	TYPE_TAR_PART        // .tar.001, .tar.002 等分卷
	TYPE_XZ              // .xz, .tar.xz, .txz
	TYPE_CAB             // .cab
	TYPE_ISO             // .iso
	TYPE_ARJ             // .arj
	TYPE_LZH             // .lzh, .lha
	TYPE_WIM             // .wim, .swm (分段 WIM)
)

// formatSpec 描述一种压缩格式：显示名、是否需要密码、常见扩展名。
// 所有格式相关逻辑都查这张表，新增格式只需要在这里加一行。
type formatSpec struct {
	desc         string
	needPassword bool
	exts         []string
}

var formatTable = map[int]formatSpec{
	TYPE_ZIP:      {"ZIP 压缩文件", true, []string{".zip"}},
	TYPE_RAR:      {"RAR 压缩文件", true, []string{".rar"}},
	TYPE_7Z:       {"7Z 压缩文件", true, []string{".7z"}},
	TYPE_ZIP_PART: {"ZIP 分卷压缩文件", true, nil},
	TYPE_RAR_PART: {"RAR 分卷压缩文件", true, nil},
	TYPE_7Z_PART:  {"7Z 分卷压缩文件", true, nil},
	TYPE_GZ:       {"GZIP 压缩文件", false, []string{".gz", ".tgz", ".tar.gz"}},
	TYPE_BZ2:      {"BZIP2 压缩文件", false, []string{".bz2", ".tbz2", ".tar.bz2"}},
	TYPE_TAR:      {"TAR 归档文件", false, []string{".tar"}},
	TYPE_TAR_PART: {"TAR 分卷归档文件", false, nil},
	TYPE_XZ:       {"XZ 压缩文件", false, []string{".xz", ".txz", ".tar.xz"}},
	TYPE_CAB:      {"CAB 压缩文件", false, []string{".cab"}},
	TYPE_ISO:      {"ISO 镜像文件", false, []string{".iso"}},
	TYPE_ARJ:      {"ARJ 压缩文件", true, []string{".arj"}},
	TYPE_LZH:      {"LZH 压缩文件", true, []string{".lzh", ".lha"}},
	TYPE_WIM:      {"WIM 映像文件", false, []string{".wim", ".swm"}},
}

// compressExtensions 由格式表派生，供目录扫描使用，避免扩展名清单写两份
var compressExtensions = func() []string {
	var exts []string
	for _, spec := range formatTable {
		exts = append(exts, spec.exts...)
	}
	return exts
}()

// 函数说明：获取文件类型
// 参数：
// path: 文件路径
// 返回：文件类型
func getFileType(path string) int {
	// 1. 首先检查分卷格式（通过文件名）
	baseName := strings.ToLower(filepath.Base(path))

	if re7zPartN.MatchString(baseName) {
		return TYPE_7Z_PART
	}
	if reZipPartN.MatchString(baseName) || reZ01.MatchString(baseName) {
		return TYPE_ZIP_PART
	}
	if rePartRar.MatchString(baseName) || reR01.MatchString(baseName) {
		return TYPE_RAR_PART
	}
	if reTarPart.MatchString(baseName) {
		return TYPE_TAR_PART
	}

	// 2. 读取文件头（只读取前 8KB）
	file, err := os.Open(path)
	if err != nil {
		return -1
	}
	defer file.Close()

	// 只读取文件头部分
	header := make([]byte, 8192)
	n, err := file.Read(header)
	if err != nil && err != io.EOF {
		return -1
	}
	header = header[:n]

	// 使用 filetype 库检测文件类型
	kind, err := filetype.Match(header)
	if err == nil && kind != filetype.Unknown {
		switch kind.MIME.Value {
		case "application/zip":
			return TYPE_ZIP
		case "application/x-rar-compressed", "application/vnd.rar":
			return TYPE_RAR
		case "application/x-7z-compressed":
			return TYPE_7Z
		case "application/gzip":
			return TYPE_GZ
		case "application/x-bzip2":
			return TYPE_BZ2
		case "application/x-tar":
			return TYPE_TAR
		case "application/x-xz":
			return TYPE_XZ
		case "application/vnd.ms-cab-compressed":
			return TYPE_CAB
		case "application/x-iso9660-image":
			return TYPE_ISO
		}
	}

	// 3. 文件头检测失败时，回退到扩展名（查格式表）
	ext := strings.ToLower(filepath.Ext(path))
	for fileType, spec := range formatTable {
		for _, e := range spec.exts {
			if ext == e || strings.HasSuffix(baseName, e) {
				return fileType
			}
		}
	}

	return -1
}

// archiveKind 是按文件内容（魔数）识别的压缩包种类，供提 hash 与快速校验分发。
// 与 getFileType 不同：分卷类型归到本体（.part1.rar 按 .rar 处理），未知类型为 kindOther。
// 用内容而不用扩展名分发：包改了扩展名、或根本没有扩展名，快速校验与 GPU 提 hash 仍然有效。
type archiveKind int

const (
	kindOther archiveKind = iota
	kindZip
	kind7z
	kindRar
)

var archiveKindCache archiveInfoCache[archiveKind]

// cachedArchiveKind 返回按文件内容识别的压缩包种类，一次运行里只读一次文件头，
// 之后按路径/大小/修改时间缓存（文件被替换时自动失效）。
func cachedArchiveKind(archivePath string) archiveKind {
	kind, _ := archiveKindCache.get(archivePath, func(p string) (archiveKind, error) {
		switch getFileType(p) {
		case TYPE_ZIP, TYPE_ZIP_PART:
			return kindZip, nil
		case TYPE_7Z, TYPE_7Z_PART:
			return kind7z, nil
		case TYPE_RAR, TYPE_RAR_PART:
			return kindRar, nil
		default:
			return kindOther, nil
		}
	})
	return kind
}

// 函数说明：判断是否需要密码
// 参数：
// fileType: 文件类型
// 返回：是否需要密码
func isPasswordRequired(fileType int) bool {
	if spec, ok := formatTable[fileType]; ok {
		return spec.needPassword
	}
	return true // 未知格式默认需要密码
}

// 函数说明：获取文件类型描述
// 参数：
// fileType: 文件类型
// 返回：文件类型描述
func getFileTypeDesc(fileType int) string {
	if spec, ok := formatTable[fileType]; ok {
		return spec.desc
	}
	return "未知文件类型"
}

// 函数说明：获取第一个分卷的路径
// 参数：
// archivePath: 压缩文件路径
// 返回：第一个分卷的路径（非分卷时原样返回）
func getFirstVolumePath(archivePath string) string {
	baseName := strings.ToLower(filepath.Base(archivePath))
	baseDir := filepath.Dir(archivePath)

	// 7Z 分卷 (.7z.001, .7z.002, ...)
	if idx := strings.LastIndex(baseName, ".7z."); idx != -1 && re7zPartN.MatchString(baseName) {
		return filepath.Join(baseDir, baseName[:idx]+".7z.001")
	}

	// TAR 分卷 (.tar.001, .tar.002, ...)
	if idx := strings.LastIndex(baseName, ".tar."); idx != -1 && reTarPart.MatchString(baseName) {
		return filepath.Join(baseDir, baseName[:idx]+".tar.001")
	}

	// ZIP 分卷格式1 (.zip.001, .zip.002, ...)
	if idx := strings.LastIndex(baseName, ".zip."); idx != -1 && reZipPartN.MatchString(baseName) {
		firstPart := filepath.Join(baseDir, baseName[:idx]+".zip.001")
		if _, err := os.Stat(firstPart); err == nil {
			return firstPart
		}
	}

	// ZIP 分卷格式2 (.zip, .z01, .z02, ...)
	if reZ01.MatchString(baseName) {
		firstPart := filepath.Join(baseDir, baseName[:len(baseName)-4]+".zip")
		if _, err := os.Stat(firstPart); err == nil {
			return firstPart
		}
	}

	// RAR 分卷 (.part1.rar, .part2.rar, ...)
	if idx := strings.LastIndex(baseName, ".part"); idx != -1 && rePartRar.MatchString(baseName) {
		return filepath.Join(baseDir, baseName[:idx]+".part1.rar")
	}

	// RAR 旧格式分卷 (.r01, .r02, ...)
	if reR01.MatchString(baseName) {
		return filepath.Join(baseDir, baseName[:len(baseName)-4]+".rar")
	}

	// 如果是 .zip 文件，检查是否是分卷的主文件
	if strings.HasSuffix(baseName, ".zip") {
		z01File := filepath.Join(baseDir, baseName[:len(baseName)-4]+".z01")
		if _, err := os.Stat(z01File); err == nil {
			return archivePath // 这是分卷的主文件
		}
	}

	// 如果不是分卷，返回原始路径
	return archivePath
}

// 函数说明：查找压缩文件
// 参数：
// dir: 目录路径
// 返回：压缩文件列表
func findCompressFiles(dir string) []string {
	var files []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		return files
	}

	var compressFiles []string
	var directories []string

	for _, entry := range entries {
		// 获取原始文件名并尝试解码
		decodedName := decodeGBK(entry.Name())

		// 用于匹配的小写名称
		lowerName := strings.ToLower(decodedName)

		if entry.IsDir() {
			directories = append(directories, decodedName+"/")
			continue
		}

		// 检查是否是压缩文件
		isCompressFile := false

		// 检查常规扩展名
		for _, ext := range compressExtensions {
			if strings.HasSuffix(lowerName, ext) {
				isCompressFile = true
				break
			}
		}

		// 如果不是常规压缩文件，检查分卷格式
		if !isCompressFile {
			for _, re := range rePartList {
				if re.MatchString(lowerName) {
					isCompressFile = true
					break
				}
			}
		}

		if isCompressFile {
			compressFiles = append(compressFiles, decodedName)
		}
	}

	// 分别排序
	sort.Strings(compressFiles)
	sort.Strings(directories)

	// 按顺序合并：压缩文件在前，目录在后
	files = append(files, compressFiles...)
	files = append(files, directories...)

	return files
}

// 函数说明：获取默认解压路径（去掉扩展名和分卷标识）
// 参数：
// archivePath: 压缩文件路径
// 返回：解压路径
func getDefaultExtractPath(archivePath string) string {
	// 获取文件名（不含扩展名）
	baseName := filepath.Base(archivePath)
	ext := filepath.Ext(baseName)
	nameWithoutExt := strings.TrimSuffix(baseName, ext)

	// 如果是分卷文件，去除分卷标识
	switch {
	case strings.HasSuffix(nameWithoutExt, ".7z"):
		nameWithoutExt = strings.TrimSuffix(nameWithoutExt, ".7z")
	case strings.HasSuffix(nameWithoutExt, ".zip"):
		nameWithoutExt = strings.TrimSuffix(nameWithoutExt, ".zip")
	case strings.HasSuffix(nameWithoutExt, ".rar"):
		nameWithoutExt = strings.TrimSuffix(nameWithoutExt, ".rar")
	}

	// RAR分卷去除分卷标识（如 .part1, .part2 等）
	if idx := strings.LastIndex(nameWithoutExt, ".part"); idx != -1 {
		nameWithoutExt = nameWithoutExt[:idx]
	}

	// 返回解压目录名
	return filepath.Join(filepath.Dir(archivePath), nameWithoutExt)
}

// dedupeVolumes 把分卷文件归一到首卷并去重，避免同一包按卷重复破解。
func dedupeVolumes(files []string) []string {
	seen := make(map[string]bool, len(files))
	out := files[:0]
	for _, f := range files {
		first := getFirstVolumePath(f)
		key := strings.ToLower(first)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, first)
	}
	return out
}
