package launcher

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

var (
	pathLocks  sync.Map
	osLinkFunc = os.Link
	linkTmpSeq atomic.Uint64
)

func lockForPath(path string) *sync.RWMutex {
	clean := filepath.Clean(path)
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	}
	if runtime.GOOS == "windows" {
		clean = strings.ToLower(clean)
	}
	v, _ := pathLocks.LoadOrStore(clean, &sync.RWMutex{})
	return v.(*sync.RWMutex)
}

func stripUTF8BOM(data []byte) []byte {
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return data[3:]
	}
	return data
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".agy-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmpName, perm)
	}
	if err := renameFileWithRetry(tmpName, path); err != nil {
		return fmt.Errorf("atomic replace %s: %w", path, err)
	}
	cleanup = false
	return nil
}

// copyFileAtomicWithSHA256 流式复制文件并校验 SHA-256 一致性，绝不产生 0 字节或半残缺文件。
func copyFileAtomicWithSHA256(src, dst string) error {
	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}
	if srcInfo.IsDir() {
		return fmt.Errorf("source %s is a directory", src)
	}
	if srcInfo.Size() == 0 {
		return fmt.Errorf("source %s is empty (0 bytes)", src)
	}

	sf, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open source %s: %w", src, err)
	}
	defer sf.Close()

	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create target directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".agy-copy-*")
	if err != nil {
		return fmt.Errorf("create temp copy file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	srcHasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, srcHasher), sf); err != nil {
		return fmt.Errorf("copy %s -> %s: %w", src, dst, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync copied file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close copied file: %w", err)
	}
	if runtime.GOOS != "windows" && srcInfo.Mode()&0o111 != 0 {
		_ = os.Chmod(tmpName, 0o755)
	}

	dstSum, err := fileSHA256(tmpName)
	if err != nil {
		return fmt.Errorf("verify copied sha256: %w", err)
	}
	wantSum := hex.EncodeToString(srcHasher.Sum(nil))
	if dstSum != wantSum {
		return fmt.Errorf("sha256 mismatch after copy: got %s want %s", dstSum, wantSum)
	}

	if err := renameFileWithRetry(tmpName, dst); err != nil {
		return fmt.Errorf("install copied file %s: %w", dst, err)
	}
	cleanup = false
	return nil
}

func fileSHA256(path string) (string, error) {
	raw, err := openAndHashFile(path)
	if err != nil {
		return "", err
	}
	return raw, nil
}

func openAndHashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// syncExecutableLinkOrCopy 优先同盘符 os.Link 硬链接，跨盘符或失败时回退为 SHA-256 校验原子副本。
func syncExecutableLinkOrCopy(src, dst string) error {
	mu := lockForPath(dst)
	mu.Lock()
	defer mu.Unlock()

	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}
	if srcInfo.IsDir() || srcInfo.Size() == 0 {
		return fmt.Errorf("invalid source executable %s", src)
	}

	srcHash, err := fileSHA256(src)
	if err != nil {
		return err
	}

	if dstInfo, err := os.Stat(dst); err == nil && !dstInfo.IsDir() && dstInfo.Size() == srcInfo.Size() {
		if dstHash, hErr := fileSHA256(dst); hErr == nil && dstHash == srcHash {
			if runtime.GOOS != "windows" && dstInfo.Mode()&0o111 == 0 && (!os.SameFile(srcInfo, dstInfo) || srcInfo.Mode()&0o111 != 0) {
				_ = os.Chmod(dst, 0o755)
			}
			return nil
		}
	}

	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	// 同盘符优先尝试进程内唯一临时硬链接再原子替换，持路径锁避免并发互删退化或窗口期缺失。
	tmpLink := filepath.Join(dir, fmt.Sprintf(".agy-link-%d-%d.tmp", os.Getpid(), linkTmpSeq.Add(1)))
	defer func() {
		_ = os.Remove(tmpLink)
	}()
	if err := osLinkFunc(src, tmpLink); err == nil {
		if renameErr := renameFileWithRetry(tmpLink, dst); renameErr == nil {
			return nil
		}
		_ = os.Remove(tmpLink)
	}

	// 回退到流式复制 + SHA-256 校验。
	return copyFileAtomicWithSHA256(src, dst)
}

// parseJSONC 使用标准状态机剥离 //、/* */ 注释及尾随逗号后严格解析 JSON 对象。
func parseJSONC(raw []byte, dst any) error {
	clean := stripUTF8BOM(raw)
	if len(bytes.TrimSpace(clean)) == 0 {
		return errors.New("empty JSONC content")
	}
	stripped, unterminatedBlock := stripJSONCommentsAndTrailingCommas(clean)
	if unterminatedBlock {
		return errors.New("unterminated block comment in JSONC")
	}
	if len(bytes.TrimSpace(stripped)) == 0 {
		stripped = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(stripped))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing data after JSON root value")
	}
	return nil
}

func stripJSONCommentsAndTrailingCommas(src []byte) ([]byte, bool) {
	// 第一阶段：状态机剥离字符串外的 // 与 /* */ 注释
	noComments := make([]byte, 0, len(src))
	inString := false
	escaped := false
	inLineComment := false
	inBlockComment := false

	for i := 0; i < len(src); i++ {
		c := src[i]
		if inLineComment {
			if c == '\n' {
				inLineComment = false
				noComments = append(noComments, c)
			}
			continue
		}
		if inBlockComment {
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if inString {
			noComments = append(noComments, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			noComments = append(noComments, c)
			continue
		}
		if c == '/' && i+1 < len(src) {
			next := src[i+1]
			if next == '/' {
				inLineComment = true
				i++
				continue
			}
			if next == '*' {
				inBlockComment = true
				i++
				continue
			}
		}
		noComments = append(noComments, c)
	}

	// 第二阶段：状态机剥离字符串外的尾随逗号（, 后紧跟空白与 } 或 ]）
	out := make([]byte, 0, len(noComments))
	inString = false
	escaped = false
	for i := 0; i < len(noComments); i++ {
		c := noComments[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(noComments) && (noComments[j] == ' ' || noComments[j] == '\t' || noComments[j] == '\r' || noComments[j] == '\n') {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out, inBlockComment
}
