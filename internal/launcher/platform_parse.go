package launcher

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const maxLauncherPlistBytes = 2 * 1024 * 1024

var (
	errBinaryPlistLauncher = errors.New("binary plist format is unsupported without conversion")
	darwinEnvKeyRe         = regexp.MustCompile(`(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=`)
)

// parseDarwinInfoPlistExecutable 纯 Go 解析 macOS Info.plist XML 顶层 <dict> 中的 CFBundleExecutable。
func parseDarwinInfoPlistExecutable(r io.Reader) (string, error) {
	if r == nil {
		return "", errors.New("nil Info.plist reader")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxLauncherPlistBytes))
	if err != nil {
		return "", err
	}
	if bytes.HasPrefix(data, []byte("bplist")) {
		return "", errBinaryPlistLauncher
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return "", errors.New("empty Info.plist")
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false

	var (
		dictDepth   int
		pendingKey  string
		inKey       bool
		inStringVal bool
		foundDict   bool
		textBuf     strings.Builder
	)

	for {
		tok, tokErr := dec.Token()
		if tokErr == io.EOF {
			break
		}
		if tokErr != nil {
			return "", tokErr
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			switch name {
			case "dict":
				dictDepth++
				if dictDepth == 1 {
					foundDict = true
				}
				if dictDepth > 1 {
					pendingKey = ""
				}
			case "key":
				if dictDepth == 1 {
					inKey = true
					textBuf.Reset()
				}
			case "string":
				if dictDepth == 1 && pendingKey != "" {
					inStringVal = true
					textBuf.Reset()
				}
			default:
				if dictDepth == 1 && pendingKey != "" {
					pendingKey = ""
				}
			}
		case xml.CharData:
			if inKey || inStringVal {
				textBuf.Write(t)
			}
		case xml.EndElement:
			name := strings.ToLower(t.Name.Local)
			switch name {
			case "dict":
				if dictDepth > 0 {
					dictDepth--
				}
				pendingKey = ""
			case "key":
				if inKey {
					pendingKey = strings.TrimSpace(textBuf.String())
					inKey = false
				}
			case "string":
				if inStringVal {
					val := strings.TrimSpace(textBuf.String())
					if pendingKey == "CFBundleExecutable" && val != "" {
						return val, nil
					}
					pendingKey = ""
					inStringVal = false
				}
			}
		}
	}
	if !foundDict {
		return "", errors.New("invalid Info.plist: missing root <dict>")
	}
	return "", errors.New("CFBundleExecutable not found in Info.plist")
}

// resolveMacOSAppBundleExecutable 将 .app Bundle 根目录解析为 Contents/MacOS/<CFBundleExecutable> 绝对路径。
// 若传入已是常规文件则原样返回；绝不调用 open -na 或注入 DYLD_*。
func resolveMacOSAppBundleExecutable(bundlePath string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(bundlePath))
	if clean == "" || clean == "." {
		return "", errors.New("empty executable path")
	}
	st, err := os.Stat(clean)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return clean, nil
	}

	if !strings.HasSuffix(strings.ToLower(filepath.Base(clean)), ".app") {
		return "", fmt.Errorf("executable path %s is a directory", clean)
	}
	contentsDir := filepath.Join(clean, "Contents")
	if cSt, cErr := os.Stat(contentsDir); cErr != nil || !cSt.IsDir() {
		return "", fmt.Errorf("invalid macOS app bundle %s: missing Contents directory", clean)
	}

	plistPath := filepath.Join(contentsDir, "Info.plist")
	if f, oErr := os.Open(plistPath); oErr == nil {
		execName, pErr := parseDarwinInfoPlistExecutable(f)
		_ = f.Close()
		if pErr == nil && execName != "" {
			cand := filepath.Join(contentsDir, "MacOS", execName)
			if cst, cErr := os.Stat(cand); cErr == nil && !cst.IsDir() {
				return cand, nil
			}
		}
	}

	trimmedAppName := strings.TrimSuffix(filepath.Base(clean), ".app")
	trimmedAppName = strings.TrimSuffix(trimmedAppName, ".APP")
	if trimmedAppName != "" {
		cand := filepath.Join(contentsDir, "MacOS", trimmedAppName)
		if cst, cErr := os.Stat(cand); cErr == nil && !cst.IsDir() {
			return cand, nil
		}
	}

	macDir := filepath.Join(contentsDir, "MacOS")
	if entries, rErr := os.ReadDir(macDir); rErr == nil {
		var bins []string
		for _, e := range entries {
			if e.IsDir() || strings.HasSuffix(strings.ToLower(e.Name()), ".dylib") {
				continue
			}
			bins = append(bins, filepath.Join(macDir, e.Name()))
		}
		if len(bins) == 1 {
			return bins[0], nil
		}
	}

	return "", fmt.Errorf("unable to resolve executable inside macOS app bundle %s", clean)
}

// parseLinuxProcEnviron 解析 Linux /proc/<pid>/environ（以 NUL 分隔），键名统一转为大写。
func parseLinuxProcEnviron(raw []byte) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	env := make(map[string]string)
	for _, item := range bytes.Split(raw, []byte{0}) {
		if len(item) == 0 {
			continue
		}
		eq := bytes.IndexByte(item, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(string(item[:eq])))
		if key == "" {
			continue
		}
		env[key] = string(item[eq+1:])
	}
	if len(env) == 0 {
		return nil
	}
	return env
}

// readProcEnvironFromFS 从指定 fs.FS（如 os.DirFS("/proc") 或 fstest.MapFS）读取 <pid>/environ。
func readProcEnvironFromFS(fsys fs.FS, pid int) (map[string]string, bool) {
	if fsys == nil || pid <= 0 {
		return nil, false
	}
	raw, err := fs.ReadFile(fsys, strconv.Itoa(pid)+"/environ")
	if err != nil {
		return nil, false
	}
	env := parseLinuxProcEnviron(raw)
	if len(env) == 0 {
		return nil, false
	}
	return env, true
}

// parseDarwinPSEwwEnv 从 `ps eww -p <pid> -o command=` 输出提取环境变量映射（键统一大写）。
func parseDarwinPSEwwEnv(output string) (map[string]string, bool) {
	return parseDarwinPSEwwEnvWithCmd(output, "")
}

// parseDarwinPSEwwEnvWithCmd 在剥离已知 expectedCmd 命令行前缀后，仅从环境变量尾段提取合法环境变量。
func parseDarwinPSEwwEnvWithCmd(output, expectedCmd string) (map[string]string, bool) {
	raw := strings.TrimSpace(output)
	if raw == "" {
		return nil, false
	}
	if lines := strings.Split(raw, "\n"); len(lines) > 1 {
		first := strings.TrimSpace(lines[0])
		if strings.EqualFold(first, "COMMAND") || strings.HasPrefix(strings.ToUpper(first), "PID ") {
			raw = strings.TrimSpace(strings.Join(lines[1:], " "))
		} else {
			raw = strings.TrimSpace(strings.Join(lines, " "))
		}
	}
	if raw == "" {
		return nil, false
	}

	targetSegment, stripped := stripLauncherExpectedCmdPrefix(raw, expectedCmd)
	if stripped && targetSegment == "" {
		return nil, false
	}

	rawMatches := darwinEnvKeyRe.FindAllStringSubmatchIndex(targetSegment, -1)
	validMatches := make([][]int, 0, len(rawMatches))
	for _, m := range rawMatches {
		rawKey := targetSegment[m[2]:m[3]]
		if isValidLauncherDarwinEnvKey(rawKey) {
			validMatches = append(validMatches, m)
		}
	}
	if len(validMatches) == 0 {
		return nil, false
	}

	env := make(map[string]string, len(validMatches))
	for i, m := range validMatches {
		key := strings.ToUpper(targetSegment[m[2]:m[3]])
		valStart := m[1]
		valEnd := len(targetSegment)
		if i+1 < len(validMatches) {
			valEnd = validMatches[i+1][0]
		}
		val := strings.TrimRight(targetSegment[valStart:valEnd], " \t\r\n")
		if key != "" {
			env[key] = val
		}
	}
	if len(env) == 0 {
		return nil, false
	}
	return env, true
}

func stripLauncherExpectedCmdPrefix(raw, expectedCmd string) (tail string, matched bool) {
	trimmedExp := strings.TrimSpace(expectedCmd)
	if trimmedExp == "" {
		return raw, false
	}
	if raw == trimmedExp {
		return "", true
	}
	if strings.HasPrefix(raw, trimmedExp) && len(raw) > len(trimmedExp) {
		next := raw[len(trimmedExp)]
		if next == ' ' || next == '\t' || next == '\r' || next == '\n' {
			return strings.TrimSpace(raw[len(trimmedExp):]), true
		}
	}
	if strings.Join(strings.Fields(raw), " ") == strings.Join(strings.Fields(trimmedExp), " ") {
		return "", true
	}
	return raw, false
}

func isValidLauncherDarwinEnvKey(key string) bool {
	if key == "" {
		return false
	}
	switch key {
	case "http_proxy", "https_proxy", "all_proxy", "no_proxy",
		"user", "home", "path", "shell", "tmpdir", "lang", "lc_all":
		return true
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c >= 'A' && c <= 'Z' {
			continue
		}
		if c == '_' {
			continue
		}
		if i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return true
}

// shellSingleQuote 使用 POSIX 单引号安全转义任意字符串（' -> '\”）。
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
