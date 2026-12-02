//go:build ignore

package main

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type StubReport struct {
	PID          int               `json:"pid"`
	PPID         int               `json:"ppid"`
	Executable   string            `json:"executable"`
	BaseName     string            `json:"base_name"`
	Args         []string          `json:"args"`
	Env          map[string]string `json:"env"`
	ProxyUsed    string            `json:"proxy_used,omitempty"`
	LocalAddrs   []string          `json:"local_addrs,omitempty"`
	HTTPResults  []HTTPProbeResult `json:"http_results,omitempty"`
	ChildPIDs    []int             `json:"child_pids,omitempty"`
	CDPAddr      string            `json:"cdp_addr,omitempty"`
	CDPCaptures  []StubCDPRecord   `json:"cdp_captures,omitempty"`
	SettingsRead map[string]any    `json:"settings_read,omitempty"`
	ProfileCheck *StubProfileCheck `json:"profile_check,omitempty"`
	Error        string            `json:"error,omitempty"`
	StartedAtUTC string            `json:"started_at_utc"`
}

type StubProfileCheck struct {
	ForceFileTokenStorage bool   `json:"force_file_token_storage"`
	UserHomeDir           string `json:"user_home_dir"`
	UserDataDir           string `json:"user_data_dir,omitempty"`
	ExtensionsDir         string `json:"extensions_dir,omitempty"`
	TokenFilePath         string `json:"token_file_path"`
	TokenFileExists       bool   `json:"token_file_exists"`
	TokenFileContent      string `json:"token_file_content,omitempty"`
	TokenFileWritten      bool   `json:"token_file_written,omitempty"`
	PrelinkedCLIPath      string `json:"prelinked_cli_path"`
	PrelinkedCLIExists    bool   `json:"prelinked_cli_exists"`
	PrelinkedCLISHA256    string `json:"prelinked_cli_sha256,omitempty"`
	IDEArgvPath           string `json:"ide_argv_path"`
	IDEArgvContent        string `json:"ide_argv_content,omitempty"`
}

type HTTPProbeResult struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Body       string `json:"body,omitempty"`
	LocalAddr  string `json:"local_addr,omitempty"`
	ProxyUsed  string `json:"proxy_used,omitempty"`
	Error      string `json:"error,omitempty"`
}

type SpawnSpec struct {
	ExePath  string      `json:"exe_path"`
	Args     []string    `json:"args,omitempty"`
	Wait     bool        `json:"wait,omitempty"`
	Children []SpawnSpec `json:"children,omitempty"`
}

type StubCDPRecord struct {
	TargetID   string          `json:"target_id"`
	TargetType string          `json:"target_type"`
	Method     string          `json:"method"`
	ParamsJSON json.RawMessage `json:"params_json,omitempty"`
	ScriptText string          `json:"script_text,omitempty"`
	Timestamp  string          `json:"timestamp"`
}

type stubOptions struct {
	reportFile        string
	readyFile         string
	caFile            string
	proxyServer       string
	httpGetURLs       []string
	spawnSpecs        []SpawnSpec
	childArgs         string
	cdpServe          bool
	cdpPort           int
	writeCDPPort      string
	readSettings      string
	userDataDir       string
	extensionsDir     string
	profileTokenWrite string
	profileTokenCheck bool
	sleepSpec         string
	version           bool
	failOnHTTPError   bool
	exitCode          *int
	hasUnknownFlag    bool
	unknownFlagName   string
}

func main() {
	os.Exit(runStub())
}

func runStub() int {
	exePath, _ := os.Executable()
	baseName := filepath.Base(exePath)

	rawArgs := append([]string(nil), os.Args[1:]...)
	opts := parseStubArgs(rawArgs)

	report := StubReport{
		PID:          os.Getpid(),
		PPID:         os.Getppid(),
		Executable:   exePath,
		BaseName:     baseName,
		Args:         rawArgs,
		Env:          collectEnvMap(),
		StartedAtUTC: time.Now().UTC().Format(time.RFC3339Nano),
	}

	if opts.version {
		fmt.Println("agy-stub version 1.0.0")
	}

	childEnv := append([]string(nil), os.Environ()...)
	if opts.readSettings != "" {
		settingsMap, strippedEnv, err := handleReadSettings(opts.readSettings, childEnv)
		if err != nil {
			report.Error = appendErr(report.Error, fmt.Sprintf("read settings: %v", err))
		} else {
			report.SettingsRead = settingsMap
			childEnv = strippedEnv
		}
	}

	var cdpSrv *stubCDPServer
	if opts.cdpServe || opts.writeCDPPort != "" {
		var err error
		cdpSrv, err = startStubCDPServer(opts.cdpPort)
		if err != nil {
			report.Error = appendErr(report.Error, fmt.Sprintf("cdp serve: %v", err))
		} else {
			report.CDPAddr = cdpSrv.addr
			portFile := opts.writeCDPPort
			if portFile == "" {
				if opts.userDataDir != "" {
					portFile = filepath.Join(opts.userDataDir, "DevToolsActivePort")
				} else if appData := os.Getenv("APPDATA"); appData != "" {
					portFile = filepath.Join(appData, "Antigravity", "DevToolsActivePort")
				}
			}
			if portFile != "" {
				if err := writeActivePortFile(portFile, cdpSrv.port); err != nil {
					report.Error = appendErr(report.Error, fmt.Sprintf("write cdp port: %v", err))
				}
			}
			defer cdpSrv.Close()
		}
	}

	if opts.profileTokenWrite != "" || opts.profileTokenCheck {
		handleProfileSimulation(opts, &report)
	}

	var spawnedCmds []*exec.Cmd
	if len(opts.spawnSpecs) > 0 {
		for _, spec := range opts.spawnSpecs {
			cmd, pid, err := spawnChild(spec, childEnv)
			if err != nil {
				report.Error = appendErr(report.Error, fmt.Sprintf("spawn %s: %v", spec.ExePath, err))
				continue
			}
			report.ChildPIDs = append(report.ChildPIDs, pid)
			if spec.Wait || opts.sleepSpec == "" {
				if err := cmd.Wait(); err != nil {
					report.Error = appendErr(report.Error, fmt.Sprintf("wait child %d: %v", pid, err))
				}
			} else {
				spawnedCmds = append(spawnedCmds, cmd)
			}
		}
	}

	httpFailed := false
	if len(opts.httpGetURLs) > 0 {
		for _, u := range opts.httpGetURLs {
			res := performHTTPGet(u, opts.caFile, opts.proxyServer)
			if res.Error != "" || res.StatusCode >= 400 {
				httpFailed = true
			}
			if res.LocalAddr != "" {
				report.LocalAddrs = append(report.LocalAddrs, res.LocalAddr)
			}
			if res.ProxyUsed != "" && report.ProxyUsed == "" {
				report.ProxyUsed = res.ProxyUsed
			}
			report.HTTPResults = append(report.HTTPResults, res)
		}
	} else if opts.proxyServer != "" {
		report.ProxyUsed = normalizeProxyURL(opts.proxyServer)
	}

	if cdpSrv != nil {
		report.CDPCaptures = cdpSrv.Records()
	}

	// 初始快照落盘与就绪文件输出
	flushReports(opts, &report, cdpSrv)
	if opts.readyFile != "" {
		_ = writeReadyFile(opts.readyFile, &report)
	}

	// 保持存活或等待信号
	if opts.sleepSpec != "" {
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

		if strings.EqualFold(opts.sleepSpec, "forever") {
			eofCh := make(chan struct{})
			go func() {
				_, _ = io.Copy(io.Discard, os.Stdin)
				close(eofCh)
			}()
			select {
			case <-sigCh:
			case <-eofCh:
			}
		} else if d, err := time.ParseDuration(opts.sleepSpec); err == nil && d > 0 {
			timer := time.NewTimer(d)
			select {
			case <-timer.C:
			case <-sigCh:
				timer.Stop()
			}
		}
		signal.Stop(sigCh)
	}

	// 退出前清理仍存活的子进程并再次刷盘
	for _, cmd := range spawnedCmds {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}
	if cdpSrv != nil {
		report.CDPCaptures = cdpSrv.Records()
	}
	flushReports(opts, &report, cdpSrv)

	if opts.exitCode != nil {
		return *opts.exitCode
	}
	if opts.hasUnknownFlag {
		fmt.Fprintf(os.Stderr, "unknown flag: %s\n", opts.unknownFlagName)
		return 1
	}
	if opts.failOnHTTPError && httpFailed {
		return 1
	}
	return 0
}

func parseStubArgs(args []string) stubOptions {
	var opts stubOptions
	var pendingSpawnExes []string
	failUnknownEnv := os.Getenv("AGY_STUB_FAIL_UNKNOWN") == "1"

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "--") {
			continue
		}
		key := arg
		val := ""
		hasEq := false
		if idx := strings.IndexByte(arg, '='); idx >= 0 {
			key = arg[:idx]
			val = arg[idx+1:]
			hasEq = true
		}

		nextVal := func() string {
			if hasEq {
				return val
			}
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}

		switch key {
		case "--report-file":
			opts.reportFile = nextVal()
		case "--ready-file":
			opts.readyFile = nextVal()
		case "--ca-file":
			opts.caFile = nextVal()
		case "--proxy-server":
			opts.proxyServer = nextVal()
		case "--http-get", "--probe":
			if u := nextVal(); u != "" {
				opts.httpGetURLs = append(opts.httpGetURLs, u)
			}
		case "--spawn":
			raw := nextVal()
			if raw != "" {
				if strings.Contains(raw, "|") {
					parts := strings.Split(raw, "|")
					opts.spawnSpecs = append(opts.spawnSpecs, SpawnSpec{
						ExePath: parts[0],
						Args:    parts[1:],
					})
				} else {
					pendingSpawnExes = append(pendingSpawnExes, raw)
				}
			}
		case "--child-args":
			opts.childArgs = nextVal()
		case "--cdp-serve":
			opts.cdpServe = true
		case "--remote-debugging-port":
			if p, err := strconv.Atoi(nextVal()); err == nil {
				opts.cdpPort = p
				opts.cdpServe = true
			}
		case "--write-cdp-port":
			opts.writeCDPPort = nextVal()
		case "--read-settings":
			opts.readSettings = nextVal()
		case "--user-data-dir":
			opts.userDataDir = nextVal()
		case "--extensions-dir":
			opts.extensionsDir = nextVal()
		case "--profile-token-write":
			opts.profileTokenWrite = nextVal()
		case "--profile-token-check":
			if hasEq {
				opts.profileTokenCheck = strings.EqualFold(val, "true") || val == "1"
			} else {
				opts.profileTokenCheck = true
			}
		case "--sleep":
			opts.sleepSpec = nextVal()
		case "--version":
			opts.version = true
		case "--fail-on-http-error":
			if hasEq {
				opts.failOnHTTPError = strings.EqualFold(val, "true") || val == "1"
			} else {
				opts.failOnHTTPError = true
			}
		case "--exit-code":
			if code, err := strconv.Atoi(nextVal()); err == nil {
				opts.exitCode = &code
			}
		case "--unknown-flag-xyz":
			opts.hasUnknownFlag = true
			opts.unknownFlagName = key
		case "--type", "--hub", "--echo", "--tag":
			// 常见伪装/透传参数，保留在 Args 中即可
		default:
			if failUnknownEnv {
				opts.hasUnknownFlag = true
				opts.unknownFlagName = key
			}
		}
	}

	// 将通过 --spawn <exe> 与 --child-args "..." 组合传入的参数合成为 SpawnSpec
	var parsedChildArgs []string
	if opts.childArgs != "" {
		parsedChildArgs = splitCommandLineArgs(opts.childArgs)
	}
	for _, exe := range pendingSpawnExes {
		opts.spawnSpecs = append(opts.spawnSpecs, SpawnSpec{
			ExePath: exe,
			Args:    append([]string(nil), parsedChildArgs...),
		})
	}

	// 环境变量兜底
	if opts.reportFile == "" {
		opts.reportFile = os.Getenv("AGY_STUB_REPORT_FILE")
	}
	if opts.readyFile == "" {
		opts.readyFile = os.Getenv("AGY_STUB_READY_FILE")
	}
	if opts.caFile == "" {
		opts.caFile = os.Getenv("AGY_STUB_CA_FILE")
	}
	if opts.caFile == "" {
		opts.caFile = os.Getenv("AGY_PROXY_PROBE_CA_FILE")
	}
	if opts.proxyServer == "" {
		opts.proxyServer = os.Getenv("AGY_STUB_PROXY_SERVER")
	}
	if len(opts.httpGetURLs) == 0 {
		if envURLs := os.Getenv("AGY_STUB_HTTP_GET"); envURLs != "" {
			for _, u := range strings.Split(envURLs, ",") {
				u = strings.TrimSpace(u)
				if u != "" {
					opts.httpGetURLs = append(opts.httpGetURLs, u)
				}
			}
		}
	}
	if opts.writeCDPPort == "" {
		opts.writeCDPPort = os.Getenv("AGY_STUB_CDP_PORT_FILE")
	}
	if opts.readSettings == "" {
		opts.readSettings = os.Getenv("AGY_STUB_READ_SETTINGS")
	}
	if opts.profileTokenWrite == "" {
		opts.profileTokenWrite = os.Getenv("AGY_STUB_PROFILE_TOKEN")
	}
	if opts.sleepSpec == "" {
		opts.sleepSpec = os.Getenv("AGY_STUB_SLEEP")
	}
	if opts.exitCode == nil {
		if raw := os.Getenv("AGY_STUB_EXIT_CODE"); raw != "" {
			if code, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil {
				opts.exitCode = &code
			}
		}
	}
	if spawnJSON := strings.TrimSpace(os.Getenv("AGY_STUB_SPAWN_JSON")); spawnJSON != "" {
		specs, err := loadSpawnSpecs(spawnJSON)
		if err == nil && len(specs) > 0 {
			opts.spawnSpecs = append(opts.spawnSpecs, specs...)
		}
	}
	return opts
}

func loadSpawnSpecs(raw string) ([]SpawnSpec, error) {
	data := []byte(raw)
	if !strings.HasPrefix(raw, "[") && !strings.HasPrefix(raw, "{") {
		fileBytes, err := os.ReadFile(raw)
		if err != nil {
			return nil, err
		}
		data = fileBytes
	}
	var specs []SpawnSpec
	if err := json.Unmarshal(data, &specs); err == nil {
		return specs, nil
	}
	var single SpawnSpec
	if err := json.Unmarshal(data, &single); err != nil {
		return nil, err
	}
	return []SpawnSpec{single}, nil
}

func spawnChild(spec SpawnSpec, baseEnv []string) (*exec.Cmd, int, error) {
	cmd := exec.Command(spec.ExePath, spec.Args...)
	env := append([]string(nil), baseEnv...)
	if len(spec.Children) > 0 {
		childrenBytes, err := json.Marshal(spec.Children)
		if err != nil {
			return nil, 0, err
		}
		env = setOrReplaceEnv(env, "AGY_STUB_SPAWN_JSON", string(childrenBytes))
	} else {
		env = removeEnvKey(env, "AGY_STUB_SPAWN_JSON")
	}
	// 子进程不继承父进程的单个 --report-file 环境变量（若用了 AGY_STUB_REPORT_DIR 则各自按 PID 写入）
	env = removeEnvKey(env, "AGY_STUB_REPORT_FILE")
	env = removeEnvKey(env, "AGY_STUB_READY_FILE")
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		return nil, 0, err
	}
	return cmd, cmd.Process.Pid, nil
}

func handleReadSettings(path string, env []string) (map[string]any, []string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, env, err
	}
	cleaned := stripJSONCommentsAndTrailingCommas(string(raw))
	var parsed map[string]any
	if err := json.Unmarshal([]byte(cleaned), &parsed); err != nil {
		return nil, env, err
	}
	support, _ := parsed["http.proxySupport"].(string)
	if strings.EqualFold(strings.TrimSpace(support), "off") {
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			env = removeEnvKey(env, k)
		}
	}
	return parsed, env, nil
}

func performHTTPGet(targetURL, caFile, proxyServer string) HTTPProbeResult {
	res := HTTPProbeResult{URL: targetURL}

	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if caFile != "" {
		pemBytes, readErr := os.ReadFile(caFile)
		if readErr != nil {
			res.Error = fmt.Sprintf("read ca-file: %v", readErr)
			return res
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			res.Error = "append ca-file failed: no valid certs"
			return res
		}
	}

	dialer := &net.Dialer{Timeout: 8 * time.Second}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		},
		DisableKeepAlives: true,
	}

	if os.Getenv("AGY_STUB_DIRECT_RESOLVE") == "1" {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err == nil && (strings.HasSuffix(strings.ToLower(host), ".agy.test") || strings.EqualFold(host, "agy.test")) {
				addr = net.JoinHostPort("127.0.0.1", port)
			}
			return dialer.DialContext(ctx, network, addr)
		}
	} else {
		tr.DialContext = dialer.DialContext
	}

	if proxyServer != "" {
		norm := normalizeProxyURL(proxyServer)
		pu, err := url.Parse(norm)
		if err != nil {
			res.Error = fmt.Sprintf("parse proxy-server: %v", err)
			return res
		}
		res.ProxyUsed = norm
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			if shouldBypassNoProxy(req.URL.Hostname()) {
				return nil, nil
			}
			return pu, nil
		}
	} else {
		tr.Proxy = http.ProxyFromEnvironment
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
	}

	var localAddrMu sync.Mutex
	var capturedLocalAddr string
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil && info.Conn.LocalAddr() != nil {
				localAddrMu.Lock()
				capturedLocalAddr = info.Conn.LocalAddr().String()
				localAddrMu.Unlock()
			}
		},
	}

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, targetURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if res.ProxyUsed == "" && tr.Proxy != nil {
		if pu, pErr := tr.Proxy(req); pErr == nil && pu != nil {
			res.ProxyUsed = pu.String()
		}
	}

	resp, err := client.Do(req)
	localAddrMu.Lock()
	res.LocalAddr = capturedLocalAddr
	localAddrMu.Unlock()

	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	res.StatusCode = resp.StatusCode
	res.Body = string(bodyBytes)
	return res
}

func normalizeProxyURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		return raw
	}
	return "http://" + raw
}

func shouldBypassNoProxy(host string) bool {
	noProxy := os.Getenv("NO_PROXY")
	if noProxy == "" {
		noProxy = os.Getenv("no_proxy")
	}
	if noProxy == "" {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	for _, entry := range strings.Split(noProxy, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		if entry == "*" || entry == host {
			return true
		}
		if strings.HasPrefix(entry, ".") && strings.HasSuffix(host, entry) {
			return true
		}
	}
	return false
}

func flushReports(opts stubOptions, report *StubReport, cdpSrv *stubCDPServer) {
	if opts.reportFile != "" {
		_ = writeJSONAtomic(opts.reportFile, report)
	}
	if dir := os.Getenv("AGY_STUB_REPORT_DIR"); dir != "" {
		name := fmt.Sprintf("report_%s_%d.json", report.BaseName, report.PID)
		_ = writeJSONAtomic(filepath.Join(dir, name), report)
	}
	if cdpFile := os.Getenv("AGY_STUB_CDP_CAPTURE_FILE"); cdpFile != "" && cdpSrv != nil {
		_ = writeJSONAtomic(cdpFile, cdpSrv.Records())
	}
}

func writeReadyFile(path string, report *StubReport) error {
	payload := map[string]any{
		"pid":      report.PID,
		"ppid":     report.PPID,
		"cdp_addr": report.CDPAddr,
	}
	return writeJSONAtomic(path, payload)
}

func writeJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func writeActivePortFile(path string, port int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	content := fmt.Sprintf("%d\n/devtools/browser/stub-1\n", port)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func writeTextAtomic(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func fileSHA256Lower(path string) (string, error) {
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

func handleProfileSimulation(opts stubOptions, report *StubReport) {
	forceEnv := strings.TrimSpace(os.Getenv("AGY_CLI_FORCE_FILE_TOKEN_STORAGE"))
	forceOK := forceEnv == "1" || strings.EqualFold(forceEnv, "true")

	homeDir, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(homeDir) == "" {
		homeDir = os.Getenv("USERPROFILE")
	}

	check := &StubProfileCheck{
		ForceFileTokenStorage: forceOK,
		UserHomeDir:           homeDir,
		UserDataDir:           opts.userDataDir,
		ExtensionsDir:         opts.extensionsDir,
	}

	if strings.TrimSpace(homeDir) == "" {
		report.Error = appendErr(report.Error, "profile check: user home dir empty")
		report.ProfileCheck = check
		return
	}

	tokenPath := filepath.Join(homeDir, ".gemini", "jetski-standalone-oauth-token")
	cliPath := filepath.Join(homeDir, ".gemini", "bin", "agy.exe")
	argvPath := filepath.Join(homeDir, ".antigravity-ide", "argv.json")

	check.TokenFilePath = tokenPath
	check.PrelinkedCLIPath = cliPath
	check.IDEArgvPath = argvPath

	if opts.profileTokenWrite != "" {
		if !forceOK {
			report.Error = appendErr(report.Error, "refusing file token write without AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1")
		} else if writeErr := writeTextAtomic(tokenPath, opts.profileTokenWrite); writeErr != nil {
			report.Error = appendErr(report.Error, fmt.Sprintf("write profile token: %v", writeErr))
		} else {
			check.TokenFileWritten = true
		}
	}

	if data, readErr := os.ReadFile(tokenPath); readErr == nil {
		check.TokenFileExists = true
		check.TokenFileContent = string(data)
	}

	if info, statErr := os.Stat(cliPath); statErr == nil && !info.IsDir() {
		check.PrelinkedCLIExists = true
		if sum, hashErr := fileSHA256Lower(cliPath); hashErr == nil {
			check.PrelinkedCLISHA256 = sum
		} else {
			report.Error = appendErr(report.Error, fmt.Sprintf("hash prelinked cli: %v", hashErr))
		}
	}

	if data, readErr := os.ReadFile(argvPath); readErr == nil {
		check.IDEArgvContent = string(data)
	}

	report.ProfileCheck = check
}

func collectEnvMap() map[string]string {
	out := make(map[string]string)
	for _, entry := range os.Environ() {
		if idx := strings.IndexByte(entry, '='); idx > 0 {
			out[entry[:idx]] = entry[idx+1:]
		}
	}
	return out
}

func setOrReplaceEnv(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, entry := range env {
		if idx := strings.IndexByte(entry, '='); idx > 0 && strings.EqualFold(entry[:idx], key) {
			if !replaced {
				out = append(out, prefix+val)
				replaced = true
			}
			continue
		}
		out = append(out, entry)
	}
	if !replaced {
		out = append(out, prefix+val)
	}
	return out
}

func removeEnvKey(env []string, key string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if idx := strings.IndexByte(entry, '='); idx > 0 && strings.EqualFold(entry[:idx], key) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func splitCommandLineArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	hasToken := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			inQuote = !inQuote
			hasToken = true
			continue
		}
		if !inQuote && (c == ' ' || c == '\t') {
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		cur.WriteByte(c)
		hasToken = true
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args
}

func stripJSONCommentsAndTrailingCommas(src string) string {
	var out strings.Builder
	inString := false
	escaped := false
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if inString {
			out.WriteByte(ch)
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inString = false
			}
			continue
		}
		if ch == '"' {
			inString = true
			out.WriteByte(ch)
			continue
		}
		if ch == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				i += 2
				for i < len(src) && src[i] != '\n' {
					i++
				}
				if i < len(src) {
					out.WriteByte('\n')
				}
				continue
			}
			if src[i+1] == '*' {
				i += 2
				for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
					i++
				}
				i++
				continue
			}
		}
		out.WriteByte(ch)
	}
	cleaned := out.String()
	// 移除对象或数组中的尾随逗号
	var finalBuf strings.Builder
	inString = false
	escaped = false
	for i := 0; i < len(cleaned); i++ {
		ch := cleaned[i]
		if inString {
			finalBuf.WriteByte(ch)
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inString = false
			}
			continue
		}
		if ch == '"' {
			inString = true
			finalBuf.WriteByte(ch)
			continue
		}
		if ch == ',' {
			j := i + 1
			for j < len(cleaned) && (cleaned[j] == ' ' || cleaned[j] == '\t' || cleaned[j] == '\r' || cleaned[j] == '\n') {
				j++
			}
			if j < len(cleaned) && (cleaned[j] == '}' || cleaned[j] == ']') {
				continue
			}
		}
		finalBuf.WriteByte(ch)
	}
	return finalBuf.String()
}

func appendErr(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + "; " + add
}

// --- 内置轻量 RFC6455 Mock CDP 服务（供 --cdp-serve 使用） ---

type stubCDPServer struct {
	ln      net.Listener
	srv     *http.Server
	port    int
	addr    string
	mu      sync.Mutex
	records []StubCDPRecord
	nextID  atomic.Int64
	conns   map[net.Conn]struct{}
}

func startStubCDPServer(port int) (*stubCDPServer, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, err
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	s := &stubCDPServer{
		ln:    ln,
		port:  tcpAddr.Port,
		addr:  ln.Addr().String(),
		conns: make(map[net.Conn]struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", s.handleList)
	mux.HandleFunc("/json", s.handleList)
	mux.HandleFunc("/json/version", s.handleVersion)
	mux.HandleFunc("/devtools/page/", s.handleWS)

	s.srv = &http.Server{Handler: mux}
	go func() {
		_ = s.srv.Serve(ln)
	}()
	return s, nil
}

func (s *stubCDPServer) Close() {
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	_ = s.srv.Close()
}

func (s *stubCDPServer) Records() []StubCDPRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]StubCDPRecord, len(s.records))
	copy(out, s.records)
	return out
}

func (s *stubCDPServer) handleList(w http.ResponseWriter, r *http.Request) {
	targets := []map[string]string{
		{
			"id":                   "stub-page-1",
			"type":                 "page",
			"title":                "Antigravity Stub",
			"url":                  "http://127.0.0.1/index.html",
			"webSocketDebuggerUrl": fmt.Sprintf("ws://%s/devtools/page/stub-page-1", s.addr),
		},
		{
			"id":                   "stub-sw-1",
			"type":                 "service_worker",
			"title":                "Stub Worker",
			"url":                  "http://127.0.0.1/sw.js",
			"webSocketDebuggerUrl": fmt.Sprintf("ws://%s/devtools/page/stub-sw-1", s.addr),
		},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(targets)
}

func (s *stubCDPServer) handleVersion(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"Browser":              "Electron/Stub",
		"Protocol-Version":     "1.3",
		"webSocketDebuggerUrl": fmt.Sprintf("ws://%s/devtools/browser/stub-1", s.addr),
	})
}

func (s *stubCDPServer) handleWS(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "upgrade required", http.StatusUpgradeRequired)
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing key", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, bufrw, err := hj.Hijack()
	if err != nil {
		return
	}
	const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	sum := sha1.Sum([]byte(strings.TrimSpace(key) + wsGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := bufrw.WriteString(resp); err != nil {
		_ = conn.Close()
		return
	}
	if err := bufrw.Flush(); err != nil {
		_ = conn.Close()
		return
	}

	targetID := strings.TrimPrefix(r.URL.Path, "/devtools/page/")
	targetType := "page"
	if strings.Contains(targetID, "sw") {
		targetType = "service_worker"
	}

	s.mu.Lock()
	s.conns[conn] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()

	var writeMu sync.Mutex
	var fragBuf []byte
	var fragOpcode byte

	for {
		opcode, fin, payload, err := readStubWSFrame(bufrw.Reader)
		if err != nil {
			return
		}
		switch opcode {
		case 0x8: // Close
			_ = writeStubWSFrame(&writeMu, bufrw, 0x8, nil)
			return
		case 0x9: // Ping
			_ = writeStubWSFrame(&writeMu, bufrw, 0xA, payload)
			continue
		case 0xA: // Pong
			continue
		case 0x1, 0x2:
			if !fin {
				fragOpcode = opcode
				fragBuf = append(fragBuf[:0], payload...)
				continue
			}
		case 0x0:
			fragBuf = append(fragBuf, payload...)
			if !fin {
				continue
			}
			payload = fragBuf
			opcode = fragOpcode
			fragBuf = nil
		default:
			continue
		}
		if opcode != 0x1 && opcode != 0x2 {
			continue
		}

		var req struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(payload, &req); err != nil {
			continue
		}

		var scriptText string
		var paramsMap map[string]any
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &paramsMap) == nil {
			if src, ok := paramsMap["source"].(string); ok {
				scriptText = src
			} else if expr, ok := paramsMap["expression"].(string); ok {
				scriptText = expr
			}
		}

		s.mu.Lock()
		s.records = append(s.records, StubCDPRecord{
			TargetID:   targetID,
			TargetType: targetType,
			Method:     req.Method,
			ParamsJSON: req.Params,
			ScriptText: scriptText,
			Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		})
		s.mu.Unlock()

		var result any = map[string]any{}
		switch req.Method {
		case "Page.addScriptToEvaluateOnNewDocument":
			id := s.nextID.Add(1)
			result = map[string]any{"identifier": strconv.FormatInt(id, 10)}
		case "Runtime.evaluate":
			result = map[string]any{"result": map[string]any{"type": "undefined"}}
		}
		replyBytes, _ := json.Marshal(map[string]any{
			"id":     req.ID,
			"result": result,
		})
		if err := writeStubWSFrame(&writeMu, bufrw, 0x1, replyBytes); err != nil {
			return
		}
	}
}

func readStubWSFrame(r *bufio.Reader) (opcode byte, fin bool, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, false, nil, err
	}
	fin = hdr[0]&0x80 != 0
	opcode = hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	length := uint64(hdr[1] & 0x7F)

	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return 0, false, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return 0, false, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > 16<<20 {
		return 0, false, nil, errors.New("ws frame too large")
	}
	var maskKey [4]byte
	if masked {
		if _, err = io.ReadFull(r, maskKey[:]); err != nil {
			return 0, false, nil, err
		}
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(r, payload); err != nil {
		return 0, false, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return opcode, fin, payload, nil
}

func writeStubWSFrame(mu *sync.Mutex, w *bufio.ReadWriter, opcode byte, payload []byte) error {
	mu.Lock()
	defer mu.Unlock()
	var hdr [10]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	n := len(payload)
	hdrLen := 2
	switch {
	case n < 126:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}
	if _, err := w.Write(hdr[:hdrLen]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return w.Flush()
}
