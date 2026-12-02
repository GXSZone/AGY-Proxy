package launcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/detector"
)

func defaultCLIShimFileName() string {
	if runtime.GOOS == "windows" {
		return "agy.cmd"
	}
	return "agy"
}

// DefaultCLIShimFileName 根据当前平台返回 CLI shim 文件名（Windows 为 agy.cmd，POSIX 为 agy）。
var DefaultCLIShimFileName = defaultCLIShimFileName()

// CLIShimResult 对齐 CLIShimDTO。
type CLIShimResult struct {
	ShimPath         string                 `json:"shim_path"`
	TargetExe        string                 `json:"target_exe"`
	ProxyAddr        string                 `json:"proxy_addr"`
	EscapedProcesses []detector.ProcessInfo `json:"escaped_processes"`
}

// DefaultShimDir 返回默认用户级 shim 目录（~/.agy-proxy/bin）。
func DefaultShimDir() (string, error) {
	home := resolveHostHomeDir()
	if home == "" {
		return "", errors.New("resolve user home dir: empty home directory")
	}
	return filepath.Join(home, ".agy-proxy", "bin"), nil
}

// EnsureCLIShim 在用户级 shimDir 生成隔离 CLI 包装器（Windows: agy.cmd；POSIX: agy shell shim，严禁修改安装目录）。
func EnsureCLIShim(shimDir, agyExe, gwAddr string, bypassHosts []string) (*CLIShimResult, error) {
	agyExe = strings.TrimSpace(agyExe)
	if agyExe == "" {
		return nil, fmt.Errorf("%s path is empty (target agy is not installed)", cliExecutableName())
	}
	exeInfo, err := os.Stat(agyExe)
	if err != nil {
		return nil, fmt.Errorf("%s not accessible at %s: %w", cliExecutableName(), agyExe, err)
	}
	if exeInfo.IsDir() {
		return nil, fmt.Errorf("%s path %s is a directory", cliExecutableName(), agyExe)
	}

	normAddr, err := normalizeProxyAddr(gwAddr)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(shimDir) == "" {
		resolved, err := DefaultShimDir()
		if err != nil {
			return nil, err
		}
		shimDir = resolved
	}
	if st, err := os.Stat(shimDir); err == nil && !st.IsDir() {
		return nil, fmt.Errorf("shim dir %s exists and is not a directory", shimDir)
	}
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		return nil, fmt.Errorf("create shim dir %s: %w", shimDir, err)
	}

	for i, h := range bypassHosts {
		if err := config.ValidateBypassHost(h); err != nil {
			return nil, fmt.Errorf("invalid bypass_hosts[%d]: %w", i, err)
		}
	}

	proxyURL := "http://" + normAddr
	noProxy := buildNoProxyValue(bypassHosts)
	shimPath := filepath.Join(shimDir, DefaultCLIShimFileName)

	var content string
	if runtime.GOOS == "windows" {
		content = buildWindowsCLIShimContent(agyExe, proxyURL, noProxy)
	} else {
		content = buildPOSIXCLIShimContent(agyExe, proxyURL, noProxy)
	}

	mu := lockForPath(shimPath)
	mu.Lock()
	defer mu.Unlock()
	if err := writeFileAtomic(shimPath, []byte(content), 0o755); err != nil {
		return nil, err
	}

	return &CLIShimResult{
		ShimPath:         shimPath,
		TargetExe:        agyExe,
		ProxyAddr:        normAddr,
		EscapedProcesses: []detector.ProcessInfo{},
	}, nil
}

func buildWindowsCLIShimContent(agyExe, proxyURL, noProxy string) string {
	// 严格使用 UTF-8 无 BOM + CRLF，chcp 65001 保障中文与空格路径、%* 完整透传引号与 & 等特殊字符。
	var b strings.Builder
	b.WriteString("@echo off\r\n")
	b.WriteString("chcp 65001 >nul\r\n")
	b.WriteString("setlocal\r\n")
	b.WriteString("set \"http_proxy=\"\r\n")
	b.WriteString("set \"https_proxy=\"\r\n")
	b.WriteString("set \"all_proxy=\"\r\n")
	b.WriteString("set \"no_proxy=\"\r\n")
	b.WriteString(fmt.Sprintf("set \"HTTP_PROXY=%s\"\r\n", proxyURL))
	b.WriteString(fmt.Sprintf("set \"HTTPS_PROXY=%s\"\r\n", proxyURL))
	b.WriteString(fmt.Sprintf("set \"ALL_PROXY=%s\"\r\n", proxyURL))
	b.WriteString(fmt.Sprintf("set \"NO_PROXY=%s\"\r\n", noProxy))
	b.WriteString("set \"NODE_USE_ENV_PROXY=1\"\r\n")
	b.WriteString(fmt.Sprintf("\"%s\" %%*\r\n", agyExe))
	return b.String()
}

func buildPOSIXCLIShimContent(agyBin, proxyURL, noProxy string) string {
	var b strings.Builder
	b.WriteString("#!/usr/bin/env sh\n")
	b.WriteString("unset http_proxy https_proxy all_proxy no_proxy\n")
	b.WriteString("export HTTP_PROXY=" + shellSingleQuote(proxyURL) + "\n")
	b.WriteString("export HTTPS_PROXY=" + shellSingleQuote(proxyURL) + "\n")
	b.WriteString("export ALL_PROXY=" + shellSingleQuote(proxyURL) + "\n")
	b.WriteString("export NO_PROXY=" + shellSingleQuote(noProxy) + "\n")
	b.WriteString("export NODE_USE_ENV_PROXY='1'\n")
	b.WriteString("exec " + shellSingleQuote(agyBin) + " \"$@\"\n")
	return b.String()
}

// RemoveCLIShim 幂等移除用户级 agy.cmd 包装器。
func RemoveCLIShim(shimDir string) error {
	if strings.TrimSpace(shimDir) == "" {
		resolved, err := DefaultShimDir()
		if err != nil {
			return err
		}
		shimDir = resolved
	}
	shimPath := filepath.Join(shimDir, DefaultCLIShimFileName)
	mu := lockForPath(shimPath)
	mu.Lock()
	defer mu.Unlock()
	err := os.Remove(shimPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// CheckEscape 精确排查运行中的独立 TargetCLI (agy) 进程，仅返回未配置有效代理或被 NO_PROXY=* 屏蔽的逃逸进程。
// IDE 子树下的 agy.exe --hub 及已注入有效代理的 agy.exe 进程不会被误报。
func CheckEscape(ctx context.Context, cfg *config.Config, opts ...detector.DetectOptions) (*CLIShimResult, error) {
	targets, err := detector.DetectAll(ctx, cfg, opts...)
	if err != nil {
		return nil, err
	}

	res := &CLIShimResult{
		EscapedProcesses: []detector.ProcessInfo{},
	}

	var cliStatus *detector.TargetStatus
	for i := range targets {
		if targets[i].ID == detector.TargetCLI {
			cliStatus = &targets[i]
			break
		}
	}
	if cliStatus == nil {
		return res, nil
	}
	res.TargetExe = cliStatus.ExecutablePath
	if !cliStatus.Running || len(cliStatus.Processes) == 0 {
		return res, nil
	}

	for _, proc := range cliStatus.Processes {
		if proc.Role == "hub" {
			continue
		}
		if isCLIProcessEscaped(proc, cliStatus.ProxyEnvActive) {
			res.EscapedProcesses = append(res.EscapedProcesses, proc)
		}
	}
	return res, nil
}

func isCLIProcessEscaped(proc detector.ProcessInfo, targetAllActive bool) bool {
	if env, ok := readProcessEnvReadOnly(proc.PID); ok {
		if isNoProxyWildcard(env["NO_PROXY"]) {
			return true
		}
		for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"} {
			if strings.TrimSpace(env[k]) != "" {
				return false
			}
		}
		if hasProxyServerFlag(proc.CommandLine) {
			return false
		}
		return true
	}

	// 若无法读取跨架构或权限受限进程的环境块，则参考命令行与权限拒绝标记避免误报
	if hasProxyServerFlag(proc.CommandLine) {
		return false
	}
	if proc.VMReadDenied {
		return false
	}
	return !targetAllActive && proc.Role == "main"
}

func isNoProxyWildcard(noProxy string) bool {
	cleaned := trimMatchingQuotes(strings.TrimSpace(noProxy))
	if cleaned == "" {
		return false
	}
	for _, part := range strings.Split(cleaned, ",") {
		if trimMatchingQuotes(strings.TrimSpace(part)) == "*" {
			return true
		}
	}
	return false
}

func hasProxyServerFlag(cmdLine string) bool {
	tokens := splitCommandLineTokens(cmdLine)
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		low := strings.ToLower(tok)
		if strings.HasPrefix(low, "--proxy-server=") {
			val := trimMatchingQuotes(strings.TrimSpace(tok[len("--proxy-server="):]))
			if val != "" && !strings.EqualFold(val, "direct://") {
				return true
			}
			continue
		}
		if low == "--proxy-server" && i+1 < len(tokens) {
			val := trimMatchingQuotes(strings.TrimSpace(tokens[i+1]))
			if val != "" && !strings.EqualFold(val, "direct://") && !strings.HasPrefix(val, "-") {
				return true
			}
		}
	}
	return false
}

func splitCommandLineTokens(cmdLine string) []string {
	var tokens []string
	var cur strings.Builder
	inToken := false
	var quote byte

	for i := 0; i < len(cmdLine); i++ {
		c := cmdLine[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			inToken = true
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			inToken = true
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteByte(c)
		inToken = true
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func trimMatchingQuotes(s string) string {
	for len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			s = strings.TrimSpace(s[1 : len(s)-1])
			continue
		}
		break
	}
	return s
}

func buildNoProxyValue(bypassHosts []string) string {
	defaults := []string{"localhost", "127.0.0.1", "::1"}
	seen := make(map[string]bool, len(bypassHosts)+len(defaults))
	out := make([]string, 0, len(bypassHosts)+len(defaults))

	add := func(raw string) {
		for _, part := range strings.Split(raw, ",") {
			item := strings.TrimSpace(part)
			if item == "" || item == "*" {
				continue
			}
			if config.ValidateBypassHost(item) != nil {
				continue
			}
			key := strings.ToLower(item)
			if !seen[key] {
				seen[key] = true
				out = append(out, item)
			}
		}
	}

	for _, h := range bypassHosts {
		add(h)
	}
	for _, d := range defaults {
		add(d)
	}
	return strings.Join(out, ",")
}
