//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
)

// ============================================================================
// Tier 4 专属私有辅助类型与函数（统一 t4 / T4 前缀，严禁跨文件符号碰撞）
// ============================================================================

type t4StubReport struct {
	PID          int                 `json:"pid"`
	PPID         int                 `json:"ppid"`
	Executable   string              `json:"executable"`
	BaseName     string              `json:"base_name"`
	Args         []string            `json:"args"`
	Env          map[string]string   `json:"env"`
	ProxyUsed    string              `json:"proxy_used"`
	LocalAddrs   []string            `json:"local_addrs"`
	HTTPResults  []t4StubHTTPResult  `json:"http_results"`
	ChildPIDs    []int               `json:"child_pids"`
	CDPAddr      string              `json:"cdp_addr"`
	CDPCaptures  []t4StubCDPRecord   `json:"cdp_captures"`
	SettingsRead map[string]any      `json:"settings_read"`
	ProfileCheck *t4StubProfileCheck `json:"profile_check"`
	Error        string              `json:"error"`
}

type t4StubCDPRecord struct {
	TargetID   string          `json:"target_id"`
	TargetType string          `json:"target_type"`
	Method     string          `json:"method"`
	ParamsJSON json.RawMessage `json:"params_json"`
	ScriptText string          `json:"script_text"`
	Timestamp  string          `json:"timestamp"`
}

type t4StubProfileCheck struct {
	ForceFileTokenStorage bool   `json:"force_file_token_storage"`
	UserHomeDir           string `json:"user_home_dir"`
	UserDataDir           string `json:"user_data_dir"`
	ExtensionsDir         string `json:"extensions_dir"`
	TokenFilePath         string `json:"token_file_path"`
	TokenFileExists       bool   `json:"token_file_exists"`
	TokenFileContent      string `json:"token_file_content"`
	TokenFileWritten      bool   `json:"token_file_written"`
	PrelinkedCLIPath      string `json:"prelinked_cli_path"`
	PrelinkedCLIExists    bool   `json:"prelinked_cli_exists"`
	PrelinkedCLISHA256    string `json:"prelinked_cli_sha256"`
	IDEArgvPath           string `json:"ide_argv_path"`
	IDEArgvContent        string `json:"ide_argv_content"`
}

type t4StubHTTPResult struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Body       string `json:"body"`
	LocalAddr  string `json:"local_addr"`
	ProxyUsed  string `json:"proxy_used"`
	Error      string `json:"error"`
}

type t4StubReady struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	CDPAddr string `json:"cdp_addr"`
}

func t4AssertNoPanic(t *testing.T, res CLIResult, label string) {
	t.Helper()
	combined := res.Stdout + "\n" + res.Stderr
	for _, needle := range []string{"panic:", "runtime error:", "fatal error:"} {
		if strings.Contains(strings.ToLower(combined), needle) {
			t.Fatalf("%s unexpectedly panicked (%q):\nstdout:\n%s\nstderr:\n%s", label, needle, res.Stdout, res.Stderr)
		}
	}
}

func t4WaitStubReady(t *testing.T, readyPath string, timeout time.Duration) t4StubReady {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(readyPath)
		if err == nil && len(bytes.TrimSpace(data)) > 0 {
			var r t4StubReady
			if json.Unmarshal(data, &r) == nil && r.PID > 0 {
				return r
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for stub ready file: %s", readyPath)
	return t4StubReady{}
}

func t4WaitFileNonEmpty(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if st, err := os.Stat(path); err == nil && st.Size() > 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for non-empty file: %s", path)
}

func t4ReadStubReport(t *testing.T, path string) t4StubReport {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil && len(bytes.TrimSpace(raw)) > 0 {
			var rep t4StubReport
			if uErr := json.Unmarshal(raw, &rep); uErr == nil && rep.PID > 0 {
				return rep
			} else {
				lastErr = uErr
			}
		} else {
			lastErr = err
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("read stub report %s failed: %v", path, lastErr)
	return t4StubReport{}
}

func t4WaitStubReports(t *testing.T, dir string, expectedCount int, timeout time.Duration) []t4StubReport {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		entries, err := os.ReadDir(dir)
		if err == nil && len(entries) >= expectedCount {
			var reports []t4StubReport
			allValid := true
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
					continue
				}
				raw, readErr := os.ReadFile(filepath.Join(dir, e.Name()))
				if readErr != nil {
					allValid = false
					break
				}
				var rep t4StubReport
				if json.Unmarshal(raw, &rep) != nil || rep.PID <= 0 {
					allValid = false
					break
				}
				reports = append(reports, rep)
			}
			if allValid && len(reports) >= expectedCount {
				return reports
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	entries, _ := os.ReadDir(dir)
	t.Fatalf("timeout waiting for %d stub reports in %s (got %d)", expectedCount, dir, len(entries))
	return nil
}

func t4WriteGatewayConfig(t *testing.T, sb *Sandbox, listenAddr, upType, upHost string, upPort int, upUser, upPass string) {
	t.Helper()
	if listenAddr == "" {
		listenAddr = "127.0.0.1:17890"
	}
	writeSandboxJSON(t, filepath.Join(sb.ConfigDir, "config.json"), map[string]any{
		"listen_addr": listenAddr,
		"upstream": map[string]any{
			"type":     upType,
			"host":     upHost,
			"port":     upPort,
			"username": upUser,
			"password": upPass,
		},
		"bypass_hosts": []string{"localhost", "127.0.0.1", "::1"},
	})
}

func t4NewProxyHTTPClient(t *testing.T, gwAddr string, pki *TestPKI) *http.Client {
	t.Helper()
	proxyURL, err := url.Parse("http://" + gwAddr)
	if err != nil {
		t.Fatalf("parse proxy addr %q: %v", gwAddr, err)
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
	}
	if pki != nil {
		tr.TLSClientConfig = &tls.Config{
			RootCAs:    pki.CertPool(),
			MinVersion: tls.VersionTLS12,
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
	}
}

func t4SOCKS5HTTPSRequest(proxyAddr, targetHost string, targetPort int, pki *TestPKI, method, pathAndQuery string, body []byte) (int, []byte, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 4*time.Second)
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return 0, nil, err
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return 0, nil, err
	}
	if sel[0] != 0x05 || sel[1] != 0x00 {
		return 0, nil, fmt.Errorf("unexpected socks5 greeting reply: %x", sel)
	}

	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(targetHost)))
	req = append(req, targetHost...)
	var pBuf [2]byte
	binary.BigEndian.PutUint16(pBuf[:], uint16(targetPort))
	req = append(req, pBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return 0, nil, err
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		return 0, nil, err
	}
	if repHdr[0] != 0x05 || repHdr[1] != 0x00 {
		return 0, nil, fmt.Errorf("socks5 connect failed: ver=0x%02x rep=0x%02x", repHdr[0], repHdr[1])
	}
	var skip int
	switch repHdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var dl [1]byte
		if _, err := io.ReadFull(conn, dl[:]); err != nil {
			return 0, nil, err
		}
		skip = int(dl[0]) + 2
	default:
		return 0, nil, fmt.Errorf("unexpected atyp 0x%02x", repHdr[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, skip)); err != nil {
		return 0, nil, err
	}

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: targetHost,
		RootCAs:    pki.CertPool(),
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		return 0, nil, err
	}
	defer tlsConn.Close()

	var httpReq *http.Request
	if len(body) > 0 {
		httpReq, err = http.NewRequest(method, fmt.Sprintf("https://%s:%d%s", targetHost, targetPort, pathAndQuery), bytes.NewReader(body))
		if err == nil {
			httpReq.ContentLength = int64(len(body))
		}
	} else {
		httpReq, err = http.NewRequest(method, fmt.Sprintf("https://%s:%d%s", targetHost, targetPort, pathAndQuery), nil)
	}
	if err != nil {
		return 0, nil, err
	}
	httpReq.Close = true
	if err := httpReq.Write(tlsConn); err != nil {
		return 0, nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), httpReq)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, respBytes, nil
}

func t4FindTarget(t *testing.T, resp DetectResponseDTO, id string) TargetStatusDTO {
	t.Helper()
	for _, tgt := range resp.Targets {
		if tgt.ID == id {
			return tgt
		}
	}
	t.Fatalf("target %q not found in detect response: %+v", id, resp.Targets)
	return TargetStatusDTO{}
}

func t4FindBoundary(t *testing.T, resp I18nBoundariesResponseDTO, id string) BoundaryReportDTO {
	t.Helper()
	for _, b := range resp.Targets {
		if b.TargetID == id {
			return b
		}
	}
	t.Fatalf("boundary report for %q not found: %+v", id, resp.Targets)
	return BoundaryReportDTO{}
}

func t4ReadJSONMap(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read json map %s: %v", path, err)
	}
	cleaned := t4StripJSONComments(string(raw))
	var m map[string]any
	if err := json.Unmarshal([]byte(cleaned), &m); err != nil {
		t.Fatalf("unmarshal %s: %v\nraw=%s", path, err, string(raw))
	}
	return m
}

func t4StripJSONComments(src string) string {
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
	return out.String()
}

func t4HasHanRune(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func t4CheckJSBalanced(src string) error {
	var stack []rune
	inSingle, inDouble, inTemplate := false, false, false
	inLineComment, inBlockComment := false, false
	escaped := false
	runes := []rune(src)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if inLineComment {
			if r == '\n' {
				inLineComment = false
			}
			continue
		}
		if inBlockComment {
			if r == '*' && i+1 < len(runes) && runes[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if inSingle || inDouble || inTemplate {
			if escaped {
				escaped = false
				continue
			}
			if r == '\\' {
				escaped = true
				continue
			}
			if inSingle && r == '\'' {
				inSingle = false
			} else if inDouble && r == '"' {
				inDouble = false
			} else if inTemplate && r == '`' {
				inTemplate = false
			}
			continue
		}
		if r == '/' && i+1 < len(runes) {
			if runes[i+1] == '/' {
				inLineComment = true
				i++
				continue
			}
			if runes[i+1] == '*' {
				inBlockComment = true
				i++
				continue
			}
		}
		switch r {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inTemplate = true
		case '(', '[', '{':
			stack = append(stack, r)
		case ')', ']', '}':
			if len(stack) == 0 {
				return fmt.Errorf("unexpected closing %q", r)
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if (r == ')' && top != '(') || (r == ']' && top != '[') || (r == '}' && top != '{') {
				return fmt.Errorf("mismatched %q for %q", r, top)
			}
		}
	}
	if inSingle || inDouble || inTemplate || len(stack) != 0 {
		return fmt.Errorf("unclosed quote or delimiter stack=%v", stack)
	}
	return nil
}

func t4MustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func t4ReserveDeadAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve dead addr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func t4GetEnvCI(env map[string]string, key string) string {
	for k, v := range env {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

func t4ContainsInt(slice []int, want int) bool {
	for _, v := range slice {
		if v == want {
			return true
		}
	}
	return false
}

func t4ContainsFoldSubstr(slice []string, substr string) bool {
	low := strings.ToLower(substr)
	for _, s := range slice {
		if strings.Contains(strings.ToLower(s), low) {
			return true
		}
	}
	return false
}

// t4TamperOneByteInPlacePreserveStat 对文件执行原地等长 1 字节异或翻转并恢复原修改时间，
// 彻底封杀仅检查 size/mtime 的假 SHA-256 校验。
func t4TamperOneByteInPlacePreserveStat(t *testing.T, path string) {
	t.Helper()
	infoBefore, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat before in-place tamper %s: %v", path, err)
	}
	if infoBefore.Size() == 0 {
		t.Fatalf("cannot in-place tamper 0-byte file %s", path)
	}
	offset := infoBefore.Size() / 2
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open for in-place tamper %s: %v", path, err)
	}
	var b [1]byte
	if _, err := f.ReadAt(b[:], offset); err != nil {
		_ = f.Close()
		t.Fatalf("read byte at %d in %s: %v", offset, path, err)
	}
	b[0] ^= 0xFF
	if _, err := f.WriteAt(b[:], offset); err != nil {
		_ = f.Close()
		t.Fatalf("write byte at %d in %s: %v", offset, path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close after in-place tamper %s: %v", path, err)
	}
	if err := os.Chtimes(path, infoBefore.ModTime(), infoBefore.ModTime()); err != nil {
		t.Fatalf("restore mtime on %s: %v", path, err)
	}
	infoAfter, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat after in-place tamper %s: %v", path, err)
	}
	if infoAfter.Size() != infoBefore.Size() {
		t.Fatalf("file size mutated during in-place tamper: before=%d after=%d", infoBefore.Size(), infoAfter.Size())
	}
}

func t4IsTextFileExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".go", ".md", ".txt", ".json", ".yml", ".yaml", ".html", ".css", ".js", ".ts", ".cmd", ".bat", ".sh", ".mod", ".sum", ".toml", ".gitignore":
		return true
	}
	return strings.EqualFold(filepath.Base(path), "LICENSE") || strings.EqualFold(filepath.Base(path), ".gitignore")
}

func t4IsValidCDPRevertRecord(rec t4StubCDPRecord) bool {
	if rec.Method == "Page.removeScriptToEvaluateOnNewDocument" {
		return true
	}
	if rec.Method != "Runtime.evaluate" {
		return false
	}
	low := strings.ToLower(rec.ScriptText)
	for _, kw := range []string{"disconnect", "restore", "revert", "cleanup", "clean", "disable", "destroy", "remove", "reset", "undo", "stop", "nodevalue", "textcontent", "false"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// ============================================================================
// Tier 4 — 12 个真实端到端应用级场景 (T4-01 .. T4-12，严禁 t.Parallel())
// ============================================================================

func TestT4_01_ColdStartDetectBaselineThreeTargetsAndNonTargetDirect(t *testing.T) {
	beforeSnap := CaptureSystemProxySnapshot(t)
	sb := NewFullSandbox(t)
	pki := NewTestPKI(t)
	caFile := pki.WriteCAFile(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})

	// 1. 冷启动 config init -> detect -> integrity snapshot
	if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json"); r.ExitCode != 0 {
		t.Fatalf("config init failed: %d %s", r.ExitCode, r.Stderr)
	}
	detRes := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
	if detRes.ExitCode != 0 {
		t.Fatalf("detect failed: %d %s", detRes.ExitCode, detRes.Stderr)
	}
	det := MustUnmarshalJSON[DetectResponseDTO](t, detRes.Stdout)
	for _, id := range []string{"antigravity", "antigravity_ide", "agy"} {
		tgt := t4FindTarget(t, det, id)
		if !tgt.Installed {
			t.Fatalf("expected %s installed=true, got %+v", id, tgt)
		}
	}

	basePath := filepath.Join(sb.Root, "t401_baseline.json")
	if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json"); r.ExitCode != 0 {
		t.Fatalf("integrity snapshot failed: %d %s", r.ExitCode, r.Stderr)
	}

	// 2. 启动带认证 MockSOCKS5Proxy + serve --headless
	s5 := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{
		RequireAuth: true,
		Username:    "u401",
		Password:    "p401",
	})
	t4WriteGatewayConfig(t, sb, "127.0.0.1:0", "socks5", s5.Host(), s5.Port(), "u401", "p401")
	sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
	t4WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "socks5", s5.Host(), s5.Port(), "u401", "p401")

	// 3. 三端全部通过网关访问 MockHTTPTarget
	// 3a. 桌面桩 + 派生 language_server.exe
	lsRepPath := filepath.Join(sb.Root, "t401_ls.json")
	lsArgs := fmt.Sprintf("--report-file %q --http-get %s --ca-file %q", lsRepPath, target.URLForProxy("/ping?t=ls"), caFile)
	if r := RunCLI(t, sb.Env(), 15*time.Second,
		"launch", "--target", "antigravity", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
		"--", "--spawn", sb.LangSrvExe, "--child-args", lsArgs,
	); r.ExitCode != 0 {
		t.Fatalf("launch antigravity failed: %d stdout=%s stderr=%s", r.ExitCode, r.Stdout, r.Stderr)
	}

	// 3b. IDE 协同 + 派生 agy.exe --hub
	if r := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--enable", "--proxy-addr", sh.Ready.ListenAddr, "--json"); r.ExitCode != 0 {
		t.Fatalf("ide sync-proxy failed: %d %s", r.ExitCode, r.Stderr)
	}
	hubRepPath := filepath.Join(sb.Root, "t401_hub.json")
	hubArgs := fmt.Sprintf("--hub --report-file %q --http-get %s --ca-file %q", hubRepPath, target.URLForProxy("/ping?t=hub"), caFile)
	if r := RunCLI(t, sb.Env(), 15*time.Second,
		"launch", "--target", "antigravity_ide", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
		"--", "--read-settings", sb.IDESettingsPath(), "--spawn", sb.CLIExe, "--child-args", hubArgs,
	); r.ExitCode != 0 {
		t.Fatalf("launch antigravity_ide failed: %d stdout=%s stderr=%s", r.ExitCode, r.Stdout, r.Stderr)
	}

	// 3c. CLI Shim
	if r := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--install", "--shim-dir", sb.ShimDir, "--json"); r.ExitCode != 0 {
		t.Fatalf("cli shim --install failed: %d %s", r.ExitCode, r.Stderr)
	}
	shimPath := filepath.Join(sb.ShimDir, "agy.cmd")
	cliRepPath := filepath.Join(sb.Root, "t401_cli.json")
	cleanEnv := sb.Env("!HTTP_PROXY", "!HTTPS_PROXY", "!ALL_PROXY", "!http_proxy", "!https_proxy", "!all_proxy")
	if r := RunBinary(t, "cmd.exe", cleanEnv, 15*time.Second,
		"/c", shimPath, "--report-file", cliRepPath, "--http-get", target.URLForProxy("/ping?t=cli"), "--ca-file", caFile,
	); r.ExitCode != 0 {
		t.Fatalf("agy.cmd run failed: %d stdout=%s stderr=%s", r.ExitCode, r.Stdout, r.Stderr)
	}

	if target.HitCount() != 3 || s5.AuthSuccessCount() < 3 {
		t.Fatalf("expected 3 target hits via authenticated SOCKS5 upstream, got hits=%d authOK=%d", target.HitCount(), s5.AuthSuccessCount())
	}
	target.AssertAllHitsViaEgress(t, s5.EgressAddrs())

	// 4. 非目标进程直连对照（双侧零增量）
	target.ResetHits()
	s5.ResetRecords()
	_, gwBefore := sh.Client.ProxyStats(t)

	ntRepPath := filepath.Join(sb.Root, "t401_nontarget.json")
	ntRes := RunBinary(t, sb.NonTargetExe, cleanEnv, 10*time.Second,
		"--report-file", ntRepPath, "--http-get", target.URLDirect("/ping?direct=t401"), "--ca-file", caFile,
	)
	if ntRes.ExitCode != 0 {
		t.Fatalf("non_target failed: %d %s", ntRes.ExitCode, ntRes.Stderr)
	}
	ntRep := t4ReadStubReport(t, ntRepPath)
	if len(ntRep.HTTPResults) != 1 || ntRep.HTTPResults[0].StatusCode != http.StatusOK {
		t.Fatalf("non_target expected HTTP 200 direct, got %+v", ntRep.HTTPResults)
	}
	if len(ntRep.LocalAddrs) == 0 || target.LastSourceAddr() != ntRep.LocalAddrs[0] {
		t.Fatalf("non_target source addr mismatch: target=%q stub=%v", target.LastSourceAddr(), ntRep.LocalAddrs)
	}

	_, gwAfter := sh.Client.ProxyStats(t)
	target.AssertZeroHitsViaEgress(t, s5.EgressAddrs())
	if gwAfter.TotalConns != gwBefore.TotalConns || s5.HitCount() != 0 {
		t.Fatalf("non_target leaked into proxy path! gw=(%d->%d) s5=%d", gwBefore.TotalConns, gwAfter.TotalConns, s5.HitCount())
	}

	// 4b. 追加非 127.0.0.1 域名直连对照，防止 http.ProxyFromEnvironment 跳过回环地址引发假阴性
	target.ResetHits()
	s5.ResetRecords()
	ntDNSRepPath := filepath.Join(sb.Root, "t401_nontarget_dns.json")
	ntDNSEnv := sb.Env("!HTTP_PROXY", "!HTTPS_PROXY", "!ALL_PROXY", "!http_proxy", "!https_proxy", "!all_proxy", "AGY_STUB_DIRECT_RESOLVE=1")
	ntDNSRes := RunBinary(t, sb.NonTargetExe, ntDNSEnv, 10*time.Second,
		"--report-file", ntDNSRepPath, "--http-get", target.URLForProxy("/ping?via=nontarget_dns"), "--ca-file", caFile,
	)
	if ntDNSRes.ExitCode != 0 {
		t.Fatalf("non_target dns direct failed: %d %s", ntDNSRes.ExitCode, ntDNSRes.Stderr)
	}
	ntDNSRep := t4ReadStubReport(t, ntDNSRepPath)
	if len(ntDNSRep.HTTPResults) != 1 || ntDNSRep.HTTPResults[0].StatusCode != http.StatusOK || ntDNSRep.ProxyUsed != "" {
		t.Fatalf("non_target dns expected direct HTTP 200 without proxy, got %+v (proxyUsed=%q)", ntDNSRep.HTTPResults, ntDNSRep.ProxyUsed)
	}
	if target.HitCount() != 1 || len(ntDNSRep.LocalAddrs) == 0 || target.LastSourceAddr() != ntDNSRep.LocalAddrs[0] {
		t.Fatalf("non_target dns source addr mismatch: hits=%d target=%q stub=%v", target.HitCount(), target.LastSourceAddr(), ntDNSRep.LocalAddrs)
	}
	_, gwAfterDNS := sh.Client.ProxyStats(t)
	target.AssertZeroHitsViaEgress(t, s5.EgressAddrs())
	if gwAfterDNS.TotalConns != gwBefore.TotalConns || s5.HitCount() != 0 {
		t.Fatalf("non_target dns leaked into proxy path! gw=(%d->%d) s5=%d", gwBefore.TotalConns, gwAfterDNS.TotalConns, s5.HitCount())
	}

	AssertSystemProxyUnchanged(t, beforeSnap)
	verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
	if verRes.ExitCode != 0 {
		t.Fatalf("integrity verify failed: %d %s", verRes.ExitCode, verRes.Stderr)
	}
	if vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout); !vr.AllIntact {
		t.Fatalf("install dir modified: %+v", vr)
	}
}

func TestT4_02_OfflineFaultInjectionAndWebUIHotFixLoop(t *testing.T) {
	sb := NewEmptySandbox(t)
	pki := NewTestPKI(t)
	caFile := pki.WriteCAFile(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
	deadAddr := t4ReserveDeadAddr(t)
	deadHost, deadPort, _ := net.SplitHostPort(deadAddr)

	deadPortNum, _ := strconv.Atoi(deadPort)
	t4WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", deadHost, deadPortNum, "", "")
	sh := StartServe(t, sb, []string{"AGY_PROXY_PROBE_CA_FILE=" + caFile}, ServeOptions{NoRegistry: true})
	t4WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", deadHost, deadPortNum, "", "")
	probeURL := target.URLForProxy("/generate_204")

	// 1. 阶段 1：deadAddr -> diag 与 API diag/run 报 Level 2 连接拒绝，请求收 502 且零直连
	diagCLI1 := RunCLI(t, sb.Env("AGY_PROXY_PROBE_CA_FILE="+caFile), 10*time.Second,
		"diag", "--probe-url", probeURL, "--json",
	)
	if diagCLI1.ExitCode == 0 {
		t.Fatalf("expected non-zero diag CLI exit for dead upstream")
	}
	c1, dr1, _ := sh.Client.DiagRun(t, map[string]any{"probe_url": probeURL})
	if c1 != http.StatusOK || dr1.OverallStatus == "healthy" {
		t.Fatalf("expected non-healthy DiagRun for dead upstream: code=%d report=%+v", c1, dr1)
	}
	gwClient := t4NewProxyHTTPClient(t, sh.Ready.ListenAddr, pki)
	if resp, err := gwClient.Get(target.URLForProxy("/ping?f=dead")); err == nil {
		resp.Body.Close()
		if resp.StatusCode < 500 {
			t.Fatalf("expected >=500 proxy error for dead upstream, got %d", resp.StatusCode)
		}
	}
	if target.HitCount() != 0 {
		t.Fatalf("SILENT DIRECT LEAK with dead upstream: hits=%d", target.HitCount())
	}

	// 2. 阶段 2：热切要求认证但错密的 Mock 上游
	hpAuth := NewMockHTTPProxy(t, HTTPProxyOptions{
		RequireAuth: true,
		Username:    "u402",
		Password:    "right-pass",
	})
	if code, body := sh.Client.SetConfig(t, map[string]any{
		"listen_addr": sh.Ready.ListenAddr,
		"upstream": map[string]any{
			"type":     "http",
			"host":     hpAuth.Host(),
			"port":     hpAuth.Port(),
			"username": "u402",
			"password": "wrong-pass",
		},
	}); code != http.StatusOK {
		t.Fatalf("hot config auth wrong failed: %d %s", code, string(body))
	}
	c2, dr2, _ := sh.Client.DiagRun(t, map[string]any{"probe_url": probeURL})
	if c2 != http.StatusOK || dr2.OverallStatus == "healthy" {
		t.Fatalf("expected non-healthy DiagRun on 407 wrong password: code=%d report=%+v", c2, dr2)
	}
	if target.HitCount() != 0 {
		t.Fatalf("SILENT DIRECT LEAK with 407 upstream: hits=%d", target.HitCount())
	}

	// 3. 阶段 3：热切正确账密上游但设靶标延迟 + 短超时 -> Level 3 超时
	if code, body := sh.Client.SetConfig(t, map[string]any{
		"listen_addr": sh.Ready.ListenAddr,
		"upstream": map[string]any{
			"type":     "http",
			"host":     hpAuth.Host(),
			"port":     hpAuth.Port(),
			"username": "u402",
			"password": "right-pass",
		},
	}); code != http.StatusOK {
		t.Fatalf("hot config auth right failed: %d %s", code, string(body))
	}
	target.SetDelay(2200 * time.Millisecond)
	diagTimeout := RunCLI(t, sb.Env("AGY_PROXY_PROBE_CA_FILE="+caFile), 10*time.Second,
		"diag", "--probe-url", probeURL, "--timeout", "400ms", "--json",
	)
	if diagTimeout.ExitCode == 0 {
		t.Fatalf("expected non-zero diag exit on Level 3 probe timeout")
	}

	// 4. 阶段 4：恢复靶标延迟 -> 重跑 WebUI diag/run 返回 healthy，真实请求成功且走上游出口
	target.SetDelay(0)
	target.ResetHits()
	c4, dr4, raw4 := sh.Client.DiagRun(t, map[string]any{"probe_url": probeURL})
	if c4 != http.StatusOK || dr4.OverallStatus != "healthy" {
		t.Fatalf("expected healthy DiagRun after recovery, code=%d body=%s", c4, string(raw4))
	}
	resp, err := gwClient.Get(target.URLForProxy("/ping?recovered=1"))
	if err != nil {
		t.Fatalf("recovered HTTPS request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after recovery, got %d", resp.StatusCode)
	}
	target.AssertAllHitsViaEgress(t, hpAuth.EgressAddrs())
}

func TestT4_03_MultiVersionIDEAndThirdPartyArtifactsAudit(t *testing.T) {
	sb := NewSandbox(t, SandboxOptions{
		WithIDE:                 true,
		WithIDEStaging:          true,
		WithThirdPartyArtifacts: true,
		IDEVersion:              "2.8.0",
		IDEStagingVersion:       "2.9.0",
	})

	artifactFiles := []string{
		sb.IDEExe,
		filepath.Join(sb.IDEStagingDir, "Antigravity IDE.exe"),
		filepath.Join(sb.IDEDir, "version.dll"),
		filepath.Join(sb.IDEDir, "config.json"),
		filepath.Join(sb.IDEDir, "antigravity-proxy.vsix"),
	}
	beforeHashes := make(map[string]string, len(artifactFiles))
	for _, f := range artifactFiles {
		beforeHashes[f] = FileSHA256(t, f)
	}

	detRes := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity_ide", "--json")
	if detRes.ExitCode != 0 {
		t.Fatalf("detect failed: %d %s", detRes.ExitCode, detRes.Stderr)
	}
	ide := t4FindTarget(t, MustUnmarshalJSON[DetectResponseDTO](t, detRes.Stdout), "antigravity_ide")
	if !t4ContainsFoldSubstr(ide.ExtraPaths, sb.IDEStagingDir) {
		t.Fatalf("expected ExtraPaths to contain staging dir %s, got %v", sb.IDEStagingDir, ide.ExtraPaths)
	}
	for _, name := range []string{"version.dll", "config.json", "antigravity-proxy.vsix"} {
		if !t4ContainsFoldSubstr(ide.ThirdPartyArtifacts, name) {
			t.Fatalf("expected ThirdPartyArtifacts to include %q, got %v", name, ide.ThirdPartyArtifacts)
		}
	}

	basePath := filepath.Join(sb.Root, "t403_base.json")
	if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--target", "antigravity_ide", "--out", basePath, "--json"); r.ExitCode != 0 {
		t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
	}

	writeSandboxJSON(t, sb.IDESettingsPath(), map[string]any{"editor.fontSize": 15})
	writeSandboxJSON(t, sb.IDEArgvPath(), map[string]any{"enable-crash-reporter": true})

	if r := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--enable", "--proxy-addr", "127.0.0.1:18088", "--json"); r.ExitCode != 0 {
		t.Fatalf("ide sync-proxy --enable failed: %d %s", r.ExitCode, r.Stderr)
	}
	if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
		t.Fatalf("i18n apply failed: %d %s", r.ExitCode, r.Stderr)
	}

	repPath := filepath.Join(sb.Root, "t403_ide.json")
	if r := RunCLI(t, sb.Env(), 10*time.Second,
		"launch", "--target", "antigravity_ide", "--proxy-addr", "127.0.0.1:18088", "--wait",
		"--", "--report-file", repPath, "--read-settings", sb.IDESettingsPath(),
	); r.ExitCode != 0 {
		t.Fatalf("launch IDE failed: %d %s", r.ExitCode, r.Stderr)
	}

	if r := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--disable", "--json"); r.ExitCode != 0 {
		t.Fatalf("ide sync-proxy --disable failed: %d %s", r.ExitCode, r.Stderr)
	}
	if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "revert", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
		t.Fatalf("i18n revert failed: %d %s", r.ExitCode, r.Stderr)
	}

	// 验证安装目录、暂存目录与第三方残留物 SHA-256 100% 不变
	verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--target", "antigravity_ide", "--baseline", basePath, "--json")
	if verRes.ExitCode != 0 {
		t.Fatalf("integrity verify failed: %d %s", verRes.ExitCode, verRes.Stderr)
	}
	if vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout); !vr.AllIntact {
		t.Fatalf("IDE install dir or staging modified: %+v", vr)
	}
	for _, f := range artifactFiles {
		if after := FileSHA256(t, f); after != beforeHashes[f] {
			t.Fatalf("file %s SHA-256 mutated: before=%s after=%s", f, beforeHashes[f], after)
		}
	}

	// 用户设置已还原
	settings := t4ReadJSONMap(t, sb.IDESettingsPath())
	if _, ok := settings["http.proxy"]; ok || settings["editor.fontSize"] != float64(15) {
		t.Fatalf("IDE settings.json not properly restored: %+v", settings)
	}
	argv := t4ReadJSONMap(t, sb.IDEArgvPath())
	if argv["locale"] == "zh-cn" || argv["enable-crash-reporter"] != true {
		t.Fatalf("IDE argv.json not properly restored: %+v", argv)
	}
}

func TestT4_04_DesktopLaunchDynamicCDPPortAndDOMIsolationI18n(t *testing.T) {
	sb := NewFullSandbox(t)
	basePath := filepath.Join(sb.Root, "t404_base.json")
	if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--target", "antigravity", "--out", basePath, "--json"); r.ExitCode != 0 {
		t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
	}
	beforeAsar := FileSHA256(t, sb.DesktopAsar)

	readyPath := filepath.Join(sb.Root, "t404_ready.json")
	repPath := filepath.Join(sb.Root, "t404_rep.json")
	cdpCapturePath := filepath.Join(sb.Root, "t404_cdp_captures.json")

	// launch --target antigravity --cdp-port 0 --wait 启动内置 --cdp-serve 的桌面桩（6s 足够完成 apply+revert 并自然退出刷盘）
	bin := ensureProxyBin(t)
	proc := StartManagedProcess(t, bin, sb.Env("AGY_STUB_CDP_CAPTURE_FILE="+cdpCapturePath),
		"launch", "--target", "antigravity", "--cdp-port", "0", "--wait",
		"--", "--cdp-serve", "--ready-file", readyPath, "--report-file", repPath, "--sleep", "6s",
	)
	defer proc.KillAndWait()
	_ = t4WaitStubReady(t, readyPath, 8*time.Second)
	t4WaitFileNonEmpty(t, sb.DesktopActivePortPath(), 6*time.Second)

	// 不传 --cdp-port，通过 DevToolsActivePort 自动发现并注入
	apRes := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity", "--json")
	if apRes.ExitCode != 0 {
		t.Fatalf("i18n apply failed: %d stdout=%s stderr=%s", apRes.ExitCode, apRes.Stdout, apRes.Stderr)
	}
	apAct := MustUnmarshalJSON[I18nActionDTO](t, apRes.Stdout)
	if !apAct.Applied || !apAct.InstallDirUntouched {
		t.Fatalf("unexpected apply action: %+v", apAct)
	}

	rvRes := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "revert", "--target", "antigravity", "--json")
	if rvRes.ExitCode != 0 {
		t.Fatalf("i18n revert failed: %d stdout=%s stderr=%s", rvRes.ExitCode, rvRes.Stdout, rvRes.Stderr)
	}

	// 等待桌面桩 6s 到期自然退出并把全部 CDPCaptures 刷入 cdpCapturePath
	var captures []t4StubCDPRecord
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(cdpCapturePath); err == nil && len(bytes.TrimSpace(raw)) > 0 {
			var parsed []t4StubCDPRecord
			if json.Unmarshal(raw, &parsed) == nil && len(parsed) > 0 {
				hasRevert := false
				for _, r := range parsed {
					if t4IsValidCDPRevertRecord(r) {
						hasRevert = true
						break
					}
				}
				if hasRevert {
					captures = parsed
					break
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(captures) == 0 {
		rep := t4ReadStubReport(t, repPath)
		captures = rep.CDPCaptures
	}
	if len(captures) == 0 {
		t.Fatalf("expected non-empty CDP captures from desktop stub")
	}

	var pageScripts []string
	var sawRevert bool
	for _, rec := range captures {
		if rec.TargetType != "page" {
			t.Fatalf("CDP injected into non-page target %q: %+v", rec.TargetType, rec)
		}
		if t4IsValidCDPRevertRecord(rec) {
			sawRevert = true
		} else if rec.ScriptText != "" {
			pageScripts = append(pageScripts, rec.ScriptText)
		}
	}
	if len(pageScripts) == 0 || !sawRevert {
		t.Fatalf("expected apply script and revert RPC on page target, scripts=%d sawRevert=%v captures=%+v", len(pageScripts), sawRevert, captures)
	}
	joined := strings.Join(pageScripts, "\n")

	nodeBin, nodeErr := exec.LookPath("node")
	if nodeErr != nil {
		// 无 node 时优雅降级静态规则校验（严禁 t.Skip）
		t.Log("node not found, fallback to static DOM isolation rules verification")
		if err := t4CheckJSBalanced(joined); err != nil {
			t.Fatalf("injected JS delimiter check failed: %v", err)
		}
		if !t4HasHanRune(joined) {
			t.Fatalf("expected Chinese dictionary entries in injected JS")
		}
		for _, guard := range []string{"INPUT", "TEXTAREA", "CODE", "PRE", "data-markdown-root"} {
			if !strings.Contains(joined, guard) {
				t.Fatalf("missing physical isolation guard %q in injected JS", guard)
			}
		}
	} else {
		harness := fmt.Sprintf(`
const vm = require('vm');
const injected = %s;
function makeNode(nodeType, tagName, value, attrs, parent) {
  return {
    nodeType, tagName: tagName || '', nodeName: tagName || '#text',
    nodeValue: value || '', textContent: value || '',
    parentElement: parent && parent.nodeType === 1 ? parent : null,
    parentNode: parent || null, childNodes: [], children: [],
    attributes: attrs || {}, isConnected: true,
    isContentEditable: !!(attrs && attrs.contenteditable === 'true'),
    getAttribute(k) { return (this.attributes && Object.prototype.hasOwnProperty.call(this.attributes, k)) ? this.attributes[k] : null; },
    hasAttribute(k) { return !!(this.attributes && Object.prototype.hasOwnProperty.call(this.attributes, k)); },
    closest(sel) {
      let cur = this.nodeType === 1 ? this : this.parentElement;
      const parts = String(sel).split(',').map(s => s.trim()).filter(Boolean);
      while (cur) {
        for (const p of parts) {
          if (p.startsWith('[') && p.endsWith(']')) {
            const attr = p.slice(1, -1).split('=')[0].trim();
            if (cur.hasAttribute(attr)) return cur;
          } else if (p.startsWith('.')) {
            const cls = (cur.attributes.class || '').split(/\s+/);
            if (cls.includes(p.slice(1))) return cur;
          } else if (cur.tagName && cur.tagName.toUpperCase() === p.toUpperCase()) {
            return cur;
          }
        }
        cur = cur.parentElement;
      }
      return null;
    },
    matches(sel) { return this.closest(sel) === this; },
    appendChild(c) { c.parentNode = this; if (this.nodeType === 1) c.parentElement = this; this.childNodes.push(c); if (c.nodeType === 1) this.children.push(c); return c; },
    querySelectorAll() { return []; }, querySelector() { return null; }
  };
}
const root = makeNode(1, 'BODY', '', {}, null);
const words = ['Settings', 'File', 'Edit', 'View', 'Search', 'Save', 'Cancel', 'Proxy', 'Language', 'Help', 'General'];
const normalTexts = [];
for (const w of words) {
  const sp = makeNode(1, 'SPAN', '', {}, root);
  const tx = makeNode(3, '', w, {}, sp);
  sp.appendChild(tx); root.appendChild(sp);
  normalTexts.push({ orig: w, node: tx });
}
const protectedNodes = [];
for (const spec of [
  { tag: 'TEXTAREA', attrs: {} },
  { tag: 'CODE', attrs: {} },
  { tag: 'PRE', attrs: {} },
  { tag: 'INPUT', attrs: { type: 'text', value: 'Settings' } },
  { tag: 'DIV', attrs: { 'data-markdown-root': '1' } }
]) {
  const el = makeNode(1, spec.tag, '', spec.attrs, root);
  root.appendChild(el);
  for (const w of words) {
    const tx = makeNode(3, '', w, {}, el);
    el.appendChild(tx);
    protectedNodes.push({ tag: spec.tag, orig: w, node: tx });
  }
}
function walkText(node, out) { if (node.nodeType === 3) out.push(node); for (const c of node.childNodes) walkText(c, out); }
const sandbox = {
  window: null, globalThis: null, console, setTimeout: () => 1, clearTimeout: () => {},
  Node: { TEXT_NODE: 3, ELEMENT_NODE: 1 },
  NodeFilter: { SHOW_TEXT: 4, FILTER_ACCEPT: 1, FILTER_REJECT: 2, FILTER_SKIP: 3 },
  MutationObserver: class { observe() {} disconnect() {} },
  document: {
    body: root, documentElement: root, readyState: 'complete',
    addEventListener: () => {}, removeEventListener: () => {},
    createTreeWalker(start, what, filter) {
      const list = []; walkText(start || root, list); let idx = -1;
      return { nextNode() { while (++idx < list.length) { const n = list[idx]; if (filter && typeof filter.acceptNode === 'function' && filter.acceptNode(n) !== 1) continue; return n; } return null; } };
    }
  }
};
sandbox.window = sandbox; sandbox.globalThis = sandbox;
vm.runInNewContext(injected, sandbox);
const translated = normalTexts.filter(x => x.node.nodeValue !== x.orig && /[\u4e00-\u9fff]/.test(x.node.nodeValue));
if (translated.length === 0) { console.error('NO_NORMAL_TRANSLATED'); process.exit(2); }
for (const p of protectedNodes) {
  if (p.node.nodeValue !== p.orig) { console.error('PROTECTED_MUTATED:' + p.tag + ':' + p.orig); process.exit(3); }
}
`, t4MustJSONString(t, joined))
		harnessPath := filepath.Join(sb.Root, "t404_dom_harness.js")
		writeSandboxFile(t, harnessPath, []byte(harness))
		nodeRes := RunBinary(t, nodeBin, sb.Env(), 10*time.Second, harnessPath)
		if nodeRes.ExitCode != 0 {
			t.Fatalf("node DOM isolation check failed (code=%d): stdout=%s stderr=%s", nodeRes.ExitCode, nodeRes.Stdout, nodeRes.Stderr)
		}
	}

	proc.KillAndWait()

	verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--target", "antigravity", "--baseline", basePath, "--json")
	if verRes.ExitCode != 0 {
		t.Fatalf("integrity verify failed: %d %s", verRes.ExitCode, verRes.Stderr)
	}
	if vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout); !vr.AllIntact {
		t.Fatalf("desktop install dir modified: %+v", vr)
	}
	if FileSHA256(t, sb.DesktopAsar) != beforeAsar {
		t.Fatalf("app.asar SHA-256 mutated")
	}
}

func TestT4_05_IDEDualSynergyAndAgyHubProcessTree(t *testing.T) {
	sb := NewFullSandbox(t)
	pki := NewTestPKI(t)
	caFile := pki.WriteCAFile(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
	hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

	t4WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
	sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

	basePath := filepath.Join(sb.Root, "t405_base.json")
	if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--target", "antigravity_ide", "--out", basePath, "--json"); r.ExitCode != 0 {
		t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
	}

	if r := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--enable", "--proxy-addr", sh.Ready.ListenAddr, "--json"); r.ExitCode != 0 {
		t.Fatalf("ide sync-proxy failed: %d %s", r.ExitCode, r.Stderr)
	}
	if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
		t.Fatalf("i18n apply failed: %d %s", r.ExitCode, r.Stderr)
	}

	reportDir := filepath.Join(sb.Root, "t405_reports")
	readyPath := filepath.Join(sb.Root, "t405_ready.json")
	hubArgs := fmt.Sprintf("--hub --http-get %s --ca-file %q --sleep 12s", target.URLForProxy("/ping?via=ide-hub"), caFile)
	bin := ensureProxyBin(t)
	proc := StartManagedProcess(t, bin, sb.Env("AGY_STUB_REPORT_DIR="+reportDir),
		"launch", "--target", "antigravity_ide", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
		"--", "--ready-file", readyPath, "--read-settings", sb.IDESettingsPath(), "--spawn", sb.CLIExe, "--child-args", hubArgs, "--sleep", "12s",
	)
	defer proc.KillAndWait()
	rd := t4WaitStubReady(t, readyPath, 8*time.Second)
	reps := t4WaitStubReports(t, reportDir, 2, 10*time.Second)

	var hubPID int
	for _, r := range reps {
		if strings.EqualFold(r.BaseName, "agy.exe") {
			hubPID = r.PID
			if len(r.HTTPResults) != 1 || r.HTTPResults[0].StatusCode != http.StatusOK {
				t.Fatalf("hub child HTTP request failed: %+v", r.HTTPResults)
			}
		}
	}
	if hubPID <= 0 {
		t.Fatalf("expected agy.exe --hub report, got %+v", reps)
	}
	target.AssertAllHitsViaEgress(t, hp.EgressAddrs())

	detRes := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
	if detRes.ExitCode != 0 {
		t.Fatalf("detect failed: %d %s", detRes.ExitCode, detRes.Stderr)
	}
	det := MustUnmarshalJSON[DetectResponseDTO](t, detRes.Stdout)
	ide := t4FindTarget(t, det, "antigravity_ide")
	if len(ide.MainPIDs) != 1 || ide.MainPIDs[0] != rd.PID {
		t.Fatalf("expected IDE MainPIDs=[%d], got %v", rd.PID, ide.MainPIDs)
	}
	var sawHubInIDE bool
	for _, p := range ide.Processes {
		if p.PID == hubPID && p.Role == "hub" {
			sawHubInIDE = true
			break
		}
	}
	if !sawHubInIDE {
		t.Fatalf("expected hub PID %d with role=hub under antigravity_ide.Processes, got %+v", hubPID, ide.Processes)
	}

	escRes := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--check-escape", "--json")
	if escRes.ExitCode != 0 {
		t.Fatalf("check-escape failed: %d %s", escRes.ExitCode, escRes.Stderr)
	}
	escDTO := MustUnmarshalJSON[CLIShimDTO](t, escRes.Stdout)
	for _, ep := range escDTO.EscapedProcesses {
		if ep.PID == hubPID {
			t.Fatalf("agy.exe --hub child PID %d falsely reported as escaped CLI!", hubPID)
		}
	}

	argv := t4ReadJSONMap(t, sb.IDEArgvPath())
	if argv["locale"] != "zh-cn" {
		t.Fatalf("expected argv.json locale=zh-cn, got %+v", argv)
	}

	proc.KillAndWait()
	verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--target", "antigravity_ide", "--baseline", basePath, "--json")
	if verRes.ExitCode != 0 {
		t.Fatalf("verify failed: %d %s", verRes.ExitCode, verRes.Stderr)
	}
	if vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout); !vr.AllIntact {
		t.Fatalf("IDE install dir modified: %+v", vr)
	}
}

func TestT4_06_CLIShimEscapeDetectionAndRunWrapper(t *testing.T) {
	sb := NewFullSandbox(t)
	pki := NewTestPKI(t)
	caFile := pki.WriteCAFile(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
	hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

	t4WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
	sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
	t4WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", hp.Host(), hp.Port(), "", "")

	beforeCLI := FileSHA256(t, sb.CLIExe)
	beforeVer := FileSHA256(t, sb.CLIVersionLog)

	if r := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--install", "--shim-dir", sb.ShimDir, "--json"); r.ExitCode != 0 {
		t.Fatalf("cli shim --install failed: %d %s", r.ExitCode, r.Stderr)
	}
	shimPath := filepath.Join(sb.ShimDir, "agy.cmd")
	cleanEnv := sb.Env("!HTTP_PROXY", "!HTTPS_PROXY", "!ALL_PROXY", "!http_proxy", "!https_proxy", "!all_proxy")

	// (a) 常驻 Shim 进程 & (b) 常驻 agy-proxy run 进程 & (c) 常驻裸逃逸进程
	rShim := filepath.Join(sb.Root, "t406_shim_ready.json")
	pShim := StartManagedProcess(t, "cmd.exe", cleanEnv, "/c", shimPath, "--ready-file", rShim, "--sleep", "12s")
	defer pShim.KillAndWait()
	rdShim := t4WaitStubReady(t, rShim, 8*time.Second)

	rRun := filepath.Join(sb.Root, "t406_run_ready.json")
	pRun := StartManagedProcess(t, ensureProxyBin(t), cleanEnv, "run", "--", "--ready-file", rRun, "--sleep", "12s")
	defer pRun.KillAndWait()
	rdRun := t4WaitStubReady(t, rRun, 8*time.Second)

	rBare := filepath.Join(sb.Root, "t406_bare_ready.json")
	pBare := StartManagedProcess(t, sb.CLIExe, cleanEnv, "--ready-file", rBare, "--sleep", "12s")
	defer pBare.KillAndWait()
	rdBare := t4WaitStubReady(t, rBare, 8*time.Second)

	escRes := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--check-escape", "--json")
	if escRes.ExitCode != 0 {
		t.Fatalf("check-escape failed: %d %s", escRes.ExitCode, escRes.Stderr)
	}
	escDTO := MustUnmarshalJSON[CLIShimDTO](t, escRes.Stdout)
	var sawBare bool
	for _, ep := range escDTO.EscapedProcesses {
		if ep.PID == rdBare.PID {
			sawBare = true
		}
		if ep.PID == rdShim.PID || ep.PID == rdRun.PID {
			t.Fatalf("check-escape falsely flagged proxied CLI PID %d: %+v", ep.PID, ep)
		}
	}
	if !sawBare {
		t.Fatalf("expected check-escape to detect bare PID %d, got %+v", rdBare.PID, escDTO.EscapedProcesses)
	}

	pShim.KillAndWait()
	pRun.KillAndWait()
	pBare.KillAndWait()

	// 验证 agy.cmd 与 agy-proxy run 实际流量均经代理到达靶标，且 run 输出中文引导
	repShim := filepath.Join(sb.Root, "t406_shim_http.json")
	if r := RunBinary(t, "cmd.exe", cleanEnv, 15*time.Second,
		"/c", shimPath, "--report-file", repShim, "--http-get", target.URLForProxy("/ping?via=shim"), "--ca-file", caFile,
	); r.ExitCode != 0 {
		t.Fatalf("agy.cmd HTTP failed: %d %s", r.ExitCode, r.Stderr)
	}
	repRun := filepath.Join(sb.Root, "t406_run_http.json")
	runRes := RunCLI(t, cleanEnv, 15*time.Second,
		"run", "--", "--report-file", repRun, "--http-get", target.URLForProxy("/ping?via=run"), "--ca-file", caFile,
	)
	if runRes.ExitCode != 0 {
		t.Fatalf("agy-proxy run HTTP failed: %d stdout=%s stderr=%s", runRes.ExitCode, runRes.Stdout, runRes.Stderr)
	}
	if !t4HasHanRune(runRes.Stdout + runRes.Stderr) {
		t.Fatalf("expected Chinese banner in agy-proxy run output:\n%s\n%s", runRes.Stdout, runRes.Stderr)
	}
	if target.HitCount() != 2 {
		t.Fatalf("expected 2 target hits, got %d", target.HitCount())
	}
	target.AssertAllHitsViaEgress(t, hp.EgressAddrs())

	if r := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--remove", "--shim-dir", sb.ShimDir, "--json"); r.ExitCode != 0 {
		t.Fatalf("cli shim --remove failed: %d %s", r.ExitCode, r.Stderr)
	}
	if FileSHA256(t, sb.CLIExe) != beforeCLI || FileSHA256(t, sb.CLIVersionLog) != beforeVer {
		t.Fatalf("agy.exe or agy.version.json modified during shim lifecycle")
	}
}

func TestT4_07_PureWebUIAPIControlPlaneAndSecurityLoop(t *testing.T) {
	sb := NewFullSandbox(t)
	pki := NewTestPKI(t)
	caFile := pki.WriteCAFile(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
	hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

	// 零业务 CLI 调用，直接启动 serve --headless
	sh := StartServe(t, sb, []string{"AGY_PROXY_PROBE_CA_FILE=" + caFile}, ServeOptions{NoRegistry: true})

	// 1. GET / 返回中文 HTML
	hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
	rootResp, err := hc.Get(sh.Client.BaseURL + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	rootBytes, _ := io.ReadAll(rootResp.Body)
	rootResp.Body.Close()
	if rootResp.StatusCode != http.StatusOK || !t4HasHanRune(string(rootBytes)) {
		t.Fatalf("GET / invalid: status=%d hasHan=%v", rootResp.StatusCode, t4HasHanRune(string(rootBytes)))
	}

	// 2. 安全拦截：无 Token / 错 Token / 恶意 Origin 对敏感读写与 profiles 均 401/403
	for _, opts := range []WebUIReqOption{
		WithToken(""),
		WithToken("wrong-token"),
		WithOrigin("https://evil.example.com"),
	} {
		cCfg, _ := sh.Client.SetConfig(t, map[string]any{"listen_addr": sh.Ready.ListenAddr}, opts)
		if cCfg != http.StatusUnauthorized && cCfg != http.StatusForbidden {
			t.Fatalf("expected 401/403 on unauthorized SetConfig, got %d", cCfg)
		}
		cProf, _, _ := sh.Client.CreateProfile(t, map[string]any{"id": "evil-p", "name": "evil"}, opts)
		if cProf != http.StatusUnauthorized && cProf != http.StatusForbidden {
			t.Fatalf("expected 401/403 on unauthorized CreateProfile, got %d", cProf)
		}
		cDel, _ := sh.Client.DeleteProfile(t, "x", opts)
		if cDel != http.StatusUnauthorized && cDel != http.StatusForbidden {
			t.Fatalf("expected 401/403 on unauthorized DeleteProfile, got %d", cDel)
		}
	}

	// 3. 合法 Token 全链路闭环
	if code, det := sh.Client.Targets(t); code != http.StatusOK || len(det.Targets) != 3 {
		t.Fatalf("GET /api/v1/targets failed: code=%d targets=%d", code, len(det.Targets))
	}
	if code, snap, raw := sh.Client.SnapshotIntegrity(t, map[string]any{}); code != http.StatusOK || len(snap.Snapshots) != 3 {
		t.Fatalf("SnapshotIntegrity failed: %d %s", code, string(raw))
	}
	if code, raw := sh.Client.SetConfig(t, map[string]any{
		"listen_addr": sh.Ready.ListenAddr,
		"upstream": map[string]any{
			"type": "http",
			"host": hp.Host(),
			"port": hp.Port(),
		},
	}); code != http.StatusOK {
		t.Fatalf("SetConfig failed: %d %s", code, string(raw))
	}

	cProf, prof, rawProf := sh.Client.CreateProfile(t, map[string]any{
		"id":                   "webui-p1",
		"name":                 "WebUI 账号",
		"upstream_mode":        "global",
		"localization_enabled": true,
	})
	if (cProf != http.StatusOK && cProf != http.StatusCreated) || prof.ID != "webui-p1" {
		t.Fatalf("CreateProfile failed: code=%d raw=%s", cProf, string(rawProf))
	}

	cDiag, diagRep, rawDiag := sh.Client.DiagRun(t, map[string]any{"probe_url": target.URLForProxy("/generate_204")})
	if cDiag != http.StatusOK || diagRep.OverallStatus != "healthy" {
		t.Fatalf("DiagRun failed: code=%d raw=%s", cDiag, string(rawDiag))
	}

	repFile := filepath.Join(sb.Root, "t407_launch.json")
	cLaunch, lRes, rawLaunch := sh.Client.Launch(t, map[string]any{
		"target_id":  "agy",
		"profile_id": "webui-p1",
		"wait":       true,
		"args": []string{
			"--report-file", repFile,
			"--profile-token-check",
			"--profile-token-write", "test-dummy-webui-1",
			"--http-get", target.URLForProxy("/ping?via=webui"),
			"--ca-file", caFile,
		},
	})
	if cLaunch != http.StatusOK || lRes.TargetID != "agy" {
		t.Fatalf("WebUI Launch failed: code=%d raw=%s", cLaunch, string(rawLaunch))
	}
	rep := t4ReadStubReport(t, repFile)
	if rep.ProfileCheck == nil || !rep.ProfileCheck.ForceFileTokenStorage || rep.ProfileCheck.TokenFileContent != "test-dummy-webui-1" {
		t.Fatalf("WebUI profile launch isolation check failed: %+v", rep.ProfileCheck)
	}
	target.AssertAllHitsViaEgress(t, hp.EgressAddrs())

	if code, stats := sh.Client.ProxyStats(t); code != http.StatusOK || stats.TotalConns < 1 {
		t.Fatalf("ProxyStats failed: code=%d stats=%+v", code, stats)
	}
	if code, logs, _ := sh.Client.ProxyLogs(t, 10); code != http.StatusOK || len(logs) == 0 {
		t.Fatalf("ProxyLogs failed: code=%d len=%d", code, len(logs))
	}

	if code, act, rawI := sh.Client.I18nApply(t, map[string]any{"target_id": "antigravity_ide"}); code != http.StatusOK || !act.Applied {
		t.Fatalf("I18nApply failed: code=%d raw=%s", code, string(rawI))
	}
	if code, vr, rawV := sh.Client.VerifyIntegrity(t, map[string]any{}); code != http.StatusOK || !vr.AllIntact {
		t.Fatalf("VerifyIntegrity failed: code=%d raw=%s", code, string(rawV))
	}
	if code, rawD := sh.Client.DeleteProfile(t, "webui-p1"); code != http.StatusOK && code != http.StatusNoContent {
		t.Fatalf("DeleteProfile failed: code=%d raw=%s", code, string(rawD))
	}

	if exitCode := sh.Stop(t); exitCode != 0 {
		t.Fatalf("expected clean exit 0 from serve shutdown, got %d", exitCode)
	}
}

func TestT4_08_ThreeTargetsI18nBoundariesConsistencyAudit(t *testing.T) {
	sb := NewEmptySandbox(t)
	cliRes := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "boundaries", "--json")
	if cliRes.ExitCode != 0 {
		t.Fatalf("cli i18n boundaries failed: %d %s", cliRes.ExitCode, cliRes.Stderr)
	}
	cliDTO := MustUnmarshalJSON[I18nBoundariesResponseDTO](t, cliRes.Stdout)

	sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
	apiCode, apiDTO := sh.Client.I18nBoundaries(t)
	if apiCode != http.StatusOK {
		t.Fatalf("GET /api/v1/i18n/boundaries failed: %d", apiCode)
	}
	if len(cliDTO.Targets) != 3 || len(apiDTO.Targets) != 3 {
		t.Fatalf("expected 3 targets in CLI and API boundaries, got cli=%d api=%d", len(cliDTO.Targets), len(apiDTO.Targets))
	}

	for _, id := range []string{"antigravity", "antigravity_ide", "agy"} {
		cb := t4FindBoundary(t, cliDTO, id)
		ab := t4FindBoundary(t, apiDTO, id)
		if cb.Mechanism != ab.Mechanism || cb.ModificationLevel != ab.ModificationLevel || cb.TechnicalBasis != ab.TechnicalBasis {
			t.Fatalf("CLI vs WebUI boundary mismatch for %s:\ncli=%+v\napi=%+v", id, cb, ab)
		}
	}

	desk := t4FindBoundary(t, cliDTO, "antigravity")
	ide := t4FindBoundary(t, cliDTO, "antigravity_ide")
	cli := t4FindBoundary(t, cliDTO, "agy")
	if desk.ModificationLevel != "zero_install_mod" || ide.ModificationLevel != "zero_install_mod" {
		t.Fatalf("expected zero_install_mod for desktop & IDE, got desk=%q ide=%q", desk.ModificationLevel, ide.ModificationLevel)
	}
	if cli.ModificationLevel != "wrapper_only" && cli.ModificationLevel != "zero_install_mod" {
		t.Fatalf("unexpected CLI modification_level=%q", cli.ModificationLevel)
	}

	readmeBytes, err := os.ReadFile(filepath.Join(repoRoot, "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	readmeText := strings.ToLower(string(readmeBytes))
	for _, kw := range []string{"app.asar", "google.google-antigravity", "argv.json", "cdp", "免修改"} {
		if !strings.Contains(readmeText, kw) {
			t.Fatalf("README.md missing boundary disclosure keyword %q", kw)
		}
	}

	// 若 docs/ 下存在文档，核对不包含相悖表述
	docsDir := filepath.Join(repoRoot, "docs")
	if entries, err := os.ReadDir(docsDir); err == nil && len(entries) > 0 {
		var docsJoined strings.Builder
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".md") {
				if b, rErr := os.ReadFile(filepath.Join(docsDir, e.Name())); rErr == nil {
					docsJoined.Write(b)
					docsJoined.WriteByte('\n')
				}
			}
		}
		if docsJoined.Len() > 0 && !strings.Contains(strings.ToLower(docsJoined.String()), "antigravity") {
			t.Fatalf("docs/ markdown files do not reference Antigravity boundaries")
		}
	}
}

func TestT4_09_HighConcurrencyMixedTunnelAndUpstreamHotSwap(t *testing.T) {
	sb := NewEmptySandbox(t)
	pki := NewTestPKI(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
	up1 := NewMockHTTPProxy(t, HTTPProxyOptions{})
	up2 := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{
		RequireAuth: true,
		Username:    "u409",
		Password:    "p409",
	})

	t4WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", up1.Host(), up1.Port(), "", "")
	sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

	runMixedBatch := func(tag string, countEach int) error {
		gwClient := t4NewProxyHTTPClient(t, sh.Ready.ListenAddr, pki)
		var wg sync.WaitGroup
		errCh := make(chan error, countEach*2)
		for i := 0; i < countEach; i++ {
			idx := i
			wg.Add(2)
			go func() {
				defer wg.Done()
				payload := bytes.Repeat([]byte{byte('A' + idx%26)}, 512)
				sum := sha256.Sum256(payload)
				wantHex := hex.EncodeToString(sum[:])
				resp, err := gwClient.Post(target.URLForProxy(fmt.Sprintf("/echo?%s=h%d", tag, idx)), "application/octet-stream", bytes.NewReader(payload))
				if err != nil {
					errCh <- fmt.Errorf("%s http[%d]: %w", tag, idx, err)
					return
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("%s http[%d] status=%d", tag, idx, resp.StatusCode)
					return
				}
				var echo struct {
					BodySHA256 string `json:"body_sha256"`
				}
				if json.Unmarshal(body, &echo) != nil || echo.BodySHA256 != wantHex {
					errCh <- fmt.Errorf("%s http[%d] echo sha mismatch", tag, idx)
				}
			}()
			go func() {
				defer wg.Done()
				payload := bytes.Repeat([]byte{byte('a' + idx%26)}, 512)
				sum := sha256.Sum256(payload)
				wantHex := hex.EncodeToString(sum[:])
				code, body, err := t4SOCKS5HTTPSRequest(sh.Ready.ListenAddr, "mock-target.agy.test", target.Port(), pki, http.MethodPost, fmt.Sprintf("/echo?%s=s%d", tag, idx), payload)
				if err != nil {
					errCh <- fmt.Errorf("%s s5[%d]: %w", tag, idx, err)
					return
				}
				if code != http.StatusOK {
					errCh <- fmt.Errorf("%s s5[%d] status=%d", tag, idx, code)
					return
				}
				var echo struct {
					BodySHA256 string `json:"body_sha256"`
				}
				if json.Unmarshal(body, &echo) != nil || echo.BodySHA256 != wantHex {
					errCh <- fmt.Errorf("%s s5[%d] echo sha mismatch", tag, idx)
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			return err
		}
		return nil
	}

	// 1. 阶段 1：40 路混合经 up1
	if err := runMixedBatch("b1", 20); err != nil {
		t.Fatalf("batch 1 via up1 failed: %v", err)
	}
	if target.HitCount() != 40 {
		t.Fatalf("expected 40 hits in batch 1, got %d", target.HitCount())
	}
	target.AssertAllHitsViaEgress(t, up1.EgressAddrs())

	// 2. 断流并发 + 热切换至 up2
	var dropWG sync.WaitGroup
	dropWG.Add(1)
	go func() {
		defer dropWG.Done()
		c := t4NewProxyHTTPClient(t, sh.Ready.ListenAddr, pki)
		for i := 0; i < 4; i++ {
			if resp, err := c.Get(target.URLForProxy(fmt.Sprintf("/ping?mid=%d", i))); err == nil {
				resp.Body.Close()
			}
		}
	}()
	up1.Close()
	if code, body := sh.Client.SetConfig(t, map[string]any{
		"listen_addr": sh.Ready.ListenAddr,
		"upstream": map[string]any{
			"type":     "socks5",
			"host":     up2.Host(),
			"port":     up2.Port(),
			"username": "u409",
			"password": "p409",
		},
	}); code != http.StatusOK {
		t.Fatalf("hot swap to up2 failed: %d %s", code, string(body))
	}
	dropWG.Wait()

	// 3. 阶段 2：40 路混合经 up2
	target.ResetHits()
	if err := runMixedBatch("b2", 20); err != nil {
		t.Fatalf("batch 2 via up2 failed: %v", err)
	}
	if target.HitCount() != 40 || up2.AuthSuccessCount() < 40 {
		t.Fatalf("expected 40 hits via authenticated up2, got hits=%d authOK=%d", target.HitCount(), up2.AuthSuccessCount())
	}
	target.AssertAllHitsViaEgress(t, up2.EgressAddrs())

	// 等待活跃连接归零
	var stats ProxyStatsDTO
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, st := sh.Client.ProxyStats(t)
		stats = st
		if stats.ActiveConns == 0 && stats.SuccessConns >= 80 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if stats.ActiveConns != 0 || stats.SuccessConns < 80 {
		t.Fatalf("expected ActiveConns=0 and SuccessConns>=80, got %+v", stats)
	}
}

func TestT4_10_ZeroCGOBuildUnitTestsAndComplianceFinalAudit(t *testing.T) {
	// 1. 独立临时目录执行 CGO_ENABLED=0 go build 与 go test ./...
	tmpExe := filepath.Join(t.TempDir(), "agy-proxy-audit.exe")
	buildCmd := exec.Command("go", "build", "-o", tmpExe, "./cmd/agy-proxy")
	buildCmd.Dir = repoRoot
	buildCmd.Env = setOrReplaceEnv(os.Environ(), "CGO_ENABLED", "0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("CGO_ENABLED=0 go build ./cmd/agy-proxy failed: %v\n%s", err, string(out))
	}

	testCmd := exec.Command("go", "test", "-count=1", "./...")
	testCmd.Dir = repoRoot
	testCmd.Env = setOrReplaceEnv(os.Environ(), "CGO_ENABLED", "0")
	if out, err := testCmd.CombinedOutput(); err != nil {
		t.Fatalf("CGO_ENABLED=0 go test -count=1 ./... failed: %v\n%s", err, string(out))
	}

	// 2. 用刚编译的二进制验证原地等长 1 字节异或翻转 + 恢复 ModTime 必须被 SHA-256 检出
	sb := NewSandbox(t, SandboxOptions{WithCLI: true})
	basePath := filepath.Join(sb.Root, "t410_base.json")
	if r := RunBinary(t, tmpExe, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json"); r.ExitCode != 0 {
		t.Fatalf("snapshot with fresh binary failed: %d %s", r.ExitCode, r.Stderr)
	}
	t4TamperOneByteInPlacePreserveStat(t, sb.CLIExe)
	verRes := RunBinary(t, tmpExe, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
	if verRes.ExitCode == 0 {
		t.Fatalf("expected integrity verify to fail after equal-length 1-byte XOR tamper with preserved ModTime")
	}
	if vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout); vr.AllIntact {
		t.Fatalf("expected AllIntact=false after in-place tamper, got true")
	}

	// 3. 静态扫描全仓隐私合规（使用拼接防止自误报）
	curProfile := strings.TrimSpace(os.Getenv("USERPROFILE"))
	curUser := strings.TrimSpace(os.Getenv("USERNAME"))
	placeholderUsers := map[string]bool{
		"yourname": true, "your-user": true, "yourusername": true, "username": true,
		"user": true, "example": true, "administrator": true, "public": true,
		"default": true, "runneradmin": true, "admin": true, "test": true, "demo": true,
	}
	winUserRe := regexp.MustCompile("(?i)[a-z]:[\\\\/]+" + "users[\\\\/]+([^\\s\\\\/\"'\\x60<>()（）\\[\\]{},，。;；:：!！?？]+(?: +[a-z0-9._-]+)*)")
	secretPatterns := []*regexp.Regexp{
		regexp.MustCompile("ghp" + "_[A-Za-z0-9]{20,}"),
		regexp.MustCompile("github_" + "pat_[A-Za-z0-9_]{20,}"),
		regexp.MustCompile("\\bsk" + "-(?:proj-)?[A-Za-z0-9_-]{20,}"),
		regexp.MustCompile("AK" + "IA[0-9A-Z]{16}"),
		regexp.MustCompile("AI" + "za[0-9A-Za-z\\-_]{20,}"),
		regexp.MustCompile("GOCSPX" + "-[A-Za-z0-9_-]{20,}"),
		regexp.MustCompile("-----BEGIN " + "[A-Z ]*PRIVATE KEY-----"),
	}

	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "go.sum" || !t4IsTextFileExt(path) {
			return nil
		}
		raw, rErr := os.ReadFile(path)
		if rErr != nil || bytes.IndexByte(raw, 0) >= 0 {
			return nil
		}
		text := string(raw)
		low := strings.ToLower(text)
		if curProfile != "" && len(curProfile) > 3 && strings.Contains(low, strings.ToLower(curProfile)) {
			t.Errorf("personal USERPROFILE path leaked in %s", path)
		}
		if curUser != "" && len(curUser) >= 2 {
			uLow := strings.ToLower(curUser)
			if strings.Contains(low, `\users\`+uLow) || strings.Contains(low, `/users/`+uLow) {
				t.Errorf("personal username path leaked in %s", path)
			}
		}
		for _, m := range winUserRe.FindAllStringSubmatch(text, -1) {
			if len(m) == 2 {
				seg := strings.ToLower(strings.TrimRight(strings.TrimSpace(m[1]), "."))
				if !placeholderUsers[seg] {
					t.Errorf("non-placeholder user path %q in %s", m[0], path)
				}
			}
		}
		for _, re := range secretPatterns {
			if re.MatchString(text) {
				t.Errorf("secret pattern %s matched in %s", re.String(), path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("privacy walk failed: %v", err)
	}

	// 4. Google 安全红线 AST 终审：扫描 internal/ 与 cmd/ 非测试源代码
	// 全仓（含 internal/accountauth）绝对一票否决：写凭据、MITM、私有配额/生成 API、真实硬编码密钥、私人端口
	alwaysForbiddenDomains := []string{
		"cloudcode-pa" + ".googleapis.com",
		"generativelanguage" + ".googleapis.com",
	}
	alwaysForbiddenSubstrings := []string{
		"v1" + "internal:",
	}
	alwaysForbiddenCredAPI := []string{"Cred" + "WriteW", "Cred" + "Write"}
	// 仅允许受控包 internal/accountauth 使用标准 OAuth2 与只读凭据读取
	oauthDomains := []string{
		"accounts" + ".google.com",
		"oauth2" + ".googleapis.com",
		"www" + ".googleapis.com",
	}
	readOnlyCredAPI := []string{"Cred" + "ReadW", "Cred" + "Read"}
	forbiddenPortSet := map[int]bool{
		7000 + 890: true, 7000 + 891: true, 7000 + 897: true,
		10000 + 808: true, 10000 + 809: true, 10000 + 81: true, 1000 + 81: true, 20000 + 171: true,
	}
	credTargetSentinel := "gemini:" + "antigravity"
	mitmCallName := "Create" + "Certificate"
	wwwGooglePrefix := "www" + ".googleapis.com"

	fset := token.NewFileSet()
	for _, sub := range []string{"internal", "cmd"} {
		dir := filepath.Join(repoRoot, sub)
		if _, statErr := os.Stat(dir); os.IsNotExist(statErr) {
			continue
		}
		walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, wErr error) error {
			if wErr != nil || d.IsDir() {
				return wErr
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			af, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				return parseErr
			}
			normPath := filepath.ToSlash(path)
			inAccountAuth := strings.Contains(normPath, "/internal/accountauth/")
			inConfigOrCmdOrAuth := strings.HasPrefix(path, filepath.Join(repoRoot, "internal", "config")) ||
				strings.HasPrefix(path, filepath.Join(repoRoot, "cmd")) ||
				inAccountAuth ||
				strings.Contains(normPath, "/internal/desktop/")

			ast.Inspect(af, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.BasicLit:
					if node.Kind == token.INT && inConfigOrCmdOrAuth {
						if v, cErr := strconv.Atoi(node.Value); cErr == nil && forbiddenPortSet[v] {
							t.Errorf("forbidden private port literal %d in %s", v, path)
						}
					}
					if node.Kind == token.STRING {
						if unq, uErr := strconv.Unquote(node.Value); uErr == nil {
							lowUnq := strings.ToLower(unq)
							for _, dom := range alwaysForbiddenDomains {
								if strings.Contains(lowUnq, dom) {
									t.Errorf("Google safety redline: forbidden private Google API %q in %s", dom, path)
								}
							}
							for _, subStr := range alwaysForbiddenSubstrings {
								if strings.Contains(lowUnq, subStr) {
									t.Errorf("Google safety redline: forbidden private protocol %q in %s", subStr, path)
								}
							}
							for _, api := range alwaysForbiddenCredAPI {
								if strings.Contains(unq, api) {
									t.Errorf("Google safety redline: forbidden Credential write API %q in %s", api, path)
								}
							}
							if inAccountAuth {
								if strings.Contains(lowUnq, wwwGooglePrefix) {
									if !strings.Contains(lowUnq, wwwGooglePrefix+"/oauth2/v2/userinfo") &&
										!strings.Contains(lowUnq, wwwGooglePrefix+"/auth/") {
										t.Errorf("Google safety redline: unapproved www.googleapis.com path %q in %s", unq, path)
									}
								}
							} else {
								for _, dom := range oauthDomains {
									if strings.Contains(lowUnq, dom) {
										t.Errorf("Google safety redline: hardcoded Google endpoint %q in %s", dom, path)
									}
								}
								for _, api := range readOnlyCredAPI {
									if strings.Contains(unq, api) {
										t.Errorf("Google safety redline: Windows Credential Manager API %q in %s", api, path)
									}
								}
								if strings.Contains(lowUnq, credTargetSentinel) {
									t.Errorf("Google safety redline: credential target %q in %s", credTargetSentinel, path)
								}
							}
						}
					}
				case *ast.SelectorExpr:
					if node.Sel.Name == mitmCallName {
						t.Errorf("Google safety redline: MITM %s call found in %s", mitmCallName, path)
					}
					for _, api := range alwaysForbiddenCredAPI {
						if node.Sel.Name == api {
							t.Errorf("Google safety redline: Credential write API %s call found in %s", api, path)
						}
					}
					if !inAccountAuth {
						for _, api := range readOnlyCredAPI {
							if node.Sel.Name == api {
								t.Errorf("Google safety redline: Credential API %s call found in %s", api, path)
							}
						}
					}
				case *ast.Ident:
					if node.Name == mitmCallName {
						t.Errorf("Google safety redline: MITM %s ident found in %s", mitmCallName, path)
					}
				}
				return true
			})
			return nil
		})
		if walkErr != nil {
			t.Fatalf("AST Google safety audit %s failed: %v", dir, walkErr)
		}
	}

	// 5. GitHub 公开发布必备文件与风控提示检查
	for _, rel := range []string{"README.md", "LICENSE", "THIRD_PARTY_NOTICES.md", ".gitignore", filepath.Join(".github", "workflows", "ci.yml")} {
		st, statErr := os.Stat(filepath.Join(repoRoot, rel))
		if statErr != nil || st.Size() == 0 {
			t.Fatalf("missing or empty required release file %s: err=%v", rel, statErr)
		}
	}
	readmeRaw, err := os.ReadFile(filepath.Join(repoRoot, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	readmeStr := string(readmeRaw)
	if !strings.Contains(readmeStr, "风控") && !strings.Contains(readmeStr, "封号") && !strings.Contains(readmeStr, "合规") {
		t.Fatalf("README.md missing Google account risk/compliance notice")
	}
}

func TestT4_11_ThreeTargetsMultiAccountConcurrentIsolation(t *testing.T) {
	sb := NewFullSandbox(t)
	pki := NewTestPKI(t)
	caFile := pki.WriteCAFile(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})

	const hostSentinel = "test-dummy-host-sentinel"
	writeSandboxFile(t, sb.HostTokenPath(), []byte(hostSentinel))
	sb.EnsureHostIDEExtensionSentinel(t, "host-ext-1.0", "ext.txt", "ext-ok")

	if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
		t.Fatalf("host i18n apply failed: %d %s", r.ExitCode, r.Stderr)
	}

	upWork := NewMockHTTPProxy(t, HTTPProxyOptions{})
	upPersonal := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{
		RequireAuth: true,
		Username:    "u-pers",
		Password:    "p-pers",
	})

	t4WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", upWork.Host(), upWork.Port(), "", "")
	if r := RunCLI(t, sb.Env(), 10*time.Second,
		"profile", "create",
		"--id", "acct-work",
		"--name", "工作账号",
		"--upstream-mode", "global",
		"--localization",
		"--json",
	); r.ExitCode != 0 {
		t.Fatalf("create acct-work failed: %d %s", r.ExitCode, r.Stderr)
	}
	if r := RunCLI(t, sb.Env(), 10*time.Second,
		"profile", "create",
		"--id", "acct-personal",
		"--name", "个人账号",
		"--upstream-mode", "custom",
		"--upstream-type", "socks5",
		"--upstream-host", upPersonal.Host(),
		"--upstream-port", fmt.Sprintf("%d", upPersonal.Port()),
		"--upstream-user", "u-pers",
		"--upstream-pass", "p-pers",
		"--localization",
		"--json",
	); r.ExitCode != 0 {
		t.Fatalf("create acct-personal failed: %d %s", r.ExitCode, r.Stderr)
	}

	basePath := filepath.Join(sb.Root, "t411_base.json")
	if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json"); r.ExitCode != 0 {
		t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
	}

	sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
	t4WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", upWork.Host(), upWork.Port(), "", "")

	// 1. 并发拉起双 Profile 桌面端（各自独立 desktop-data + --cdp-serve）
	drWork := filepath.Join(sb.Root, "t411_dw_ready.json")
	drPers := filepath.Join(sb.Root, "t411_dp_ready.json")
	capWork := filepath.Join(sb.Root, "t411_dw_cdp.json")
	capPers := filepath.Join(sb.Root, "t411_dp_cdp.json")

	// 2. 并发拉起双 Profile IDE 端（各自 ide-data + 共享 extensions-dir + 预链接 agy.exe + argv.json）
	irWork := filepath.Join(sb.Root, "t411_iw_ready.json")
	irPers := filepath.Join(sb.Root, "t411_ip_ready.json")
	irepWork := filepath.Join(sb.Root, "t411_iw_rep.json")
	irepPers := filepath.Join(sb.Root, "t411_ip_rep.json")

	bin := ensureProxyBin(t)
	pDW := StartManagedProcess(t, bin, sb.Env("AGY_STUB_CDP_CAPTURE_FILE="+capWork),
		"launch", "--target", "antigravity", "--profile", "acct-work", "--cdp-port", "0", "--wait",
		"--", "--cdp-serve", "--ready-file", drWork, "--sleep", "12s",
	)
	defer pDW.KillAndWait()
	pDP := StartManagedProcess(t, bin, sb.Env("AGY_STUB_CDP_CAPTURE_FILE="+capPers),
		"launch", "--target", "antigravity", "--profile", "acct-personal", "--cdp-port", "0", "--wait",
		"--", "--cdp-serve", "--ready-file", drPers, "--sleep", "12s",
	)
	defer pDP.KillAndWait()
	pIW := StartManagedProcess(t, bin, sb.Env(),
		"launch", "--target", "antigravity_ide", "--profile", "acct-work", "--wait",
		"--", "--ready-file", irWork, "--report-file", irepWork, "--profile-token-check", "--sleep", "12s",
	)
	defer pIW.KillAndWait()
	pIP := StartManagedProcess(t, bin, sb.Env(),
		"launch", "--target", "antigravity_ide", "--profile", "acct-personal", "--wait",
		"--", "--ready-file", irPers, "--report-file", irepPers, "--profile-token-check", "--sleep", "12s",
	)
	defer pIP.KillAndWait()

	dwRd := t4WaitStubReady(t, drWork, 8*time.Second)
	dpRd := t4WaitStubReady(t, drPers, 8*time.Second)
	_ = t4WaitStubReady(t, irWork, 8*time.Second)
	_ = t4WaitStubReady(t, irPers, 8*time.Second)

	t4WaitFileNonEmpty(t, sb.ProfileDesktopActivePortPath("acct-work"), 6*time.Second)
	t4WaitFileNonEmpty(t, sb.ProfileDesktopActivePortPath("acct-personal"), 6*time.Second)

	// 对双桌面实例 CDP 端口分别注入汉化
	for _, dp := range []t4StubReady{dwRd, dpRd} {
		_, portStr, _ := net.SplitHostPort(dp.CDPAddr)
		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity", "--cdp-port", portStr, "--json"); r.ExitCode != 0 {
			t.Fatalf("i18n apply desktop cdp=%s failed: %d %s", portStr, r.ExitCode, r.Stderr)
		}
	}

	// 核验 IDE 隔离报告（共享扩展、预链接 agy.exe、argv.json 汉化）
	wantCLISHA := FileSHA256(t, sb.CLIExe)
	for _, tc := range []struct {
		id  string
		rep string
	}{
		{"acct-work", irepWork},
		{"acct-personal", irepPers},
	} {
		r := t4ReadStubReport(t, tc.rep)
		if !t4ContainsFoldSubstr(r.Args, "--user-data-dir="+sb.ProfileIDEDataDir(tc.id)) ||
			!t4ContainsFoldSubstr(r.Args, "--extensions-dir="+sb.IDEUserExtensionsDir()) {
			t.Fatalf("IDE %s args mismatch: %v", tc.id, r.Args)
		}
		if r.ProfileCheck == nil || !r.ProfileCheck.PrelinkedCLIExists || r.ProfileCheck.PrelinkedCLISHA256 != wantCLISHA {
			t.Fatalf("IDE %s prelinked agy.exe check failed: %+v", tc.id, r.ProfileCheck)
		}
		if !strings.Contains(strings.ToLower(r.ProfileCheck.IDEArgvContent), "zh-cn") {
			t.Fatalf("IDE %s argv.json missing zh-cn: %q", tc.id, r.ProfileCheck.IDEArgvContent)
		}
	}

	// 3. CLI 分两阶段验证各自写入独立模拟 Token 且分别独占对应专属上游出口
	crepW := filepath.Join(sb.Root, "t411_cw_rep.json")
	if r := RunCLI(t, sb.Env(), 15*time.Second,
		"launch", "--target", "agy", "--profile", "acct-work", "--wait",
		"--", "--report-file", crepW, "--profile-token-check", "--profile-token-write", "test-dummy-work-token",
		"--http-get", target.URLForProxy("/echo?acct=work"), "--ca-file", caFile,
	); r.ExitCode != 0 {
		t.Fatalf("CLI acct-work failed: %d %s", r.ExitCode, r.Stderr)
	}
	if upWork.HitCount() != 1 || upPersonal.HitCount() != 0 {
		t.Fatalf("acct-work upstream split failed: work=%d personal=%d", upWork.HitCount(), upPersonal.HitCount())
	}
	target.AssertAllHitsViaEgress(t, upWork.EgressAddrs())

	target.ResetHits()
	upWork.ResetRecords()
	upPersonal.ResetRecords()

	crepP := filepath.Join(sb.Root, "t411_cp_rep.json")
	if r := RunCLI(t, sb.Env(), 15*time.Second,
		"launch", "--target", "agy", "--profile", "acct-personal", "--wait",
		"--", "--report-file", crepP, "--profile-token-check", "--profile-token-write", "test-dummy-personal-token",
		"--http-get", target.URLForProxy("/echo?acct=personal"), "--ca-file", caFile,
	); r.ExitCode != 0 {
		t.Fatalf("CLI acct-personal failed: %d %s", r.ExitCode, r.Stderr)
	}
	if upPersonal.HitCount() < 1 || upPersonal.AuthSuccessCount() < 1 || upWork.HitCount() != 0 {
		t.Fatalf("acct-personal upstream split failed: personal=%d auth=%d work=%d",
			upPersonal.HitCount(), upPersonal.AuthSuccessCount(), upWork.HitCount())
	}
	target.AssertAllHitsViaEgress(t, upPersonal.EgressAddrs())

	// 校验双模拟 Token 文件互相隔离且宿主哨兵不变
	wTok, err := os.ReadFile(sb.ProfileTokenPath("acct-work"))
	if err != nil || string(wTok) != "test-dummy-work-token" {
		t.Fatalf("acct-work token mismatch: %q err=%v", string(wTok), err)
	}
	pTok, err := os.ReadFile(sb.ProfileTokenPath("acct-personal"))
	if err != nil || string(pTok) != "test-dummy-personal-token" {
		t.Fatalf("acct-personal token mismatch: %q err=%v", string(pTok), err)
	}
	hTok, err := os.ReadFile(sb.HostTokenPath())
	if err != nil || string(hTok) != hostSentinel {
		t.Fatalf("host token sentinel mutated: %q err=%v", string(hTok), err)
	}

	pDW.KillAndWait()
	pDP.KillAndWait()
	pIW.KillAndWait()
	pIP.KillAndWait()

	verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
	if verRes.ExitCode != 0 {
		t.Fatalf("integrity verify failed: %d %s", verRes.ExitCode, verRes.Stderr)
	}
	if vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout); !vr.AllIntact {
		t.Fatalf("install dir modified during multi-account concurrent run: %+v", vr)
	}
	_ = sh
}

func TestT4_12_ProfileLifecycleAndThirdPartyMCPBoundaryAudit(t *testing.T) {
	sb := NewFullSandbox(t)
	const hostSentinel = "test-dummy-host-keep-t412"
	writeSandboxFile(t, sb.HostTokenPath(), []byte(hostSentinel))

	basePath := filepath.Join(sb.Root, "t412_base.json")
	if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json"); r.ExitCode != 0 {
		t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
	}

	sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

	// 1. WebUI 创建 Profile，CLI 复核一致
	cCode, created, cRaw := sh.Client.CreateProfile(t, map[string]any{
		"id":            "life-p1",
		"name":          "生命周期测试",
		"note":          "lifecycle",
		"upstream_mode": "global",
	})
	if (cCode != http.StatusOK && cCode != http.StatusCreated) || created.ID != "life-p1" {
		t.Fatalf("WebUI CreateProfile failed: code=%d raw=%s", cCode, string(cRaw))
	}

	showRes := RunCLI(t, sb.Env(), 10*time.Second, "profile", "show", "--id", "life-p1", "--json")
	if showRes.ExitCode != 0 || !strings.Contains(showRes.Stdout, "life-p1") {
		t.Fatalf("CLI profile show mismatch: exit=%d stdout=%s stderr=%s", showRes.ExitCode, showRes.Stdout, showRes.Stderr)
	}

	// 2. WebUI launch 带 profile_id 启动并写入模拟 token
	repPath := filepath.Join(sb.Root, "t412_launch.json")
	lCode, lDTO, lRaw := sh.Client.Launch(t, map[string]any{
		"target_id":  "agy",
		"profile_id": "life-p1",
		"wait":       true,
		"args": []string{
			"--report-file", repPath,
			"--profile-token-check",
			"--profile-token-write", "test-dummy-life-1",
		},
	})
	if lCode != http.StatusOK || lDTO.TargetID != "agy" {
		t.Fatalf("WebUI Launch with profile_id failed: code=%d raw=%s", lCode, string(lRaw))
	}
	if _, err := os.Stat(sb.ProfileTokenPath("life-p1")); err != nil {
		t.Fatalf("expected profile token created at %s: %v", sb.ProfileTokenPath("life-p1"), err)
	}

	// 3. WebUI 删除 Profile，验证目录清理、三端安装零改动、宿主哨兵不变
	dCode, dRaw := sh.Client.DeleteProfile(t, "life-p1")
	if dCode != http.StatusOK && dCode != http.StatusNoContent {
		t.Fatalf("WebUI DeleteProfile failed: code=%d raw=%s", dCode, string(dRaw))
	}
	if _, err := os.Stat(sb.ProfileDir("life-p1")); !os.IsNotExist(err) {
		t.Fatalf("expected life-p1 dir deleted, stat err=%v", err)
	}

	hTok, err := os.ReadFile(sb.HostTokenPath())
	if err != nil || string(hTok) != hostSentinel {
		t.Fatalf("host token sentinel mutated: %q err=%v", string(hTok), err)
	}
	verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
	if verRes.ExitCode != 0 {
		t.Fatalf("verify failed: %d %s", verRes.ExitCode, verRes.Stderr)
	}
	if vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout); !vr.AllIntact {
		t.Fatalf("install dir modified: %+v", vr)
	}

	// 4. 核查 i18n boundaries 与 README.md 对第三方插件/MCP OAuth 隔离边界的客观披露
	bRes := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "boundaries", "--json")
	if bRes.ExitCode != 0 {
		t.Fatalf("i18n boundaries failed: %d %s", bRes.ExitCode, bRes.Stderr)
	}
	bJoined := strings.ToLower(bRes.Stdout)
	if !strings.Contains(bJoined, "mcp") && !strings.Contains(bJoined, "antigravity.plugins") && !strings.Contains(bJoined, "credential") && !strings.Contains(bJoined, "插件") {
		t.Fatalf("i18n boundaries missing third-party plugin/MCP OAuth isolation boundary disclosure:\n%s", bRes.Stdout)
	}

	readmeBytes, err := os.ReadFile(filepath.Join(repoRoot, "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	readmeLow := strings.ToLower(string(readmeBytes))
	if !strings.Contains(readmeLow, "mcp") && !strings.Contains(readmeLow, "antigravity.plugins") {
		t.Fatalf("README.md missing third-party plugin / MCP OAuth isolation boundary disclosure")
	}
}
