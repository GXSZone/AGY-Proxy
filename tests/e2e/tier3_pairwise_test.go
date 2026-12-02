//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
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
// Tier 3 专属本地辅助定义（统一使用 t3 / T3 前缀，严禁跨文件符号冲突）
// ============================================================================

type t3StubReport struct {
	PID          int                 `json:"pid"`
	PPID         int                 `json:"ppid"`
	Executable   string              `json:"executable"`
	BaseName     string              `json:"base_name"`
	Args         []string            `json:"args"`
	Env          map[string]string   `json:"env"`
	ProxyUsed    string              `json:"proxy_used"`
	LocalAddrs   []string            `json:"local_addrs"`
	HTTPResults  []t3StubHTTPRes     `json:"http_results"`
	ChildPIDs    []int               `json:"child_pids"`
	CDPAddr      string              `json:"cdp_addr"`
	CDPCaptures  []t3StubCDPRecord   `json:"cdp_captures"`
	SettingsRead map[string]any      `json:"settings_read"`
	ProfileCheck *t3StubProfileCheck `json:"profile_check"`
	Error        string              `json:"error"`
}

type t3StubHTTPRes struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Body       string `json:"body"`
	LocalAddr  string `json:"local_addr"`
	ProxyUsed  string `json:"proxy_used"`
	Error      string `json:"error"`
}

type t3StubCDPRecord struct {
	TargetID   string          `json:"target_id"`
	TargetType string          `json:"target_type"`
	Method     string          `json:"method"`
	ParamsJSON json.RawMessage `json:"params_json"`
	ScriptText string          `json:"script_text"`
	Timestamp  string          `json:"timestamp"`
}

type t3StubProfileCheck struct {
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

type t3StubReady struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	CDPAddr string `json:"cdp_addr"`
}

func t3WriteGatewayConfig(t *testing.T, sb *Sandbox, listenAddr, upType, upHost string, upPort int, upUser, upPass string) {
	t.Helper()
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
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

func t3ReserveDeadAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func t3SplitHostPortInt(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatalf("Atoi port(%q): %v", pStr, err)
	}
	return h, p
}

func t3NewProxyHTTPClient(t *testing.T, gwAddr string, pki *TestPKI) *http.Client {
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

func t3HTTPSGetViaSOCKS5(proxyAddr string, targetPort int, pathAndQuery string, pki *TestPKI) (int, string, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 4*time.Second)
	if err != nil {
		return 0, "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return 0, "", err
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return 0, "", err
	}
	if sel[0] != 0x05 || sel[1] != 0x00 {
		return 0, "", fmt.Errorf("unexpected socks5 greeting reply: %x", sel)
	}

	host := "mock-target.agy.test"
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(targetPort))
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return 0, "", err
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		return 0, "", err
	}
	if repHdr[0] != 0x05 || repHdr[1] != 0x00 {
		return 0, "", fmt.Errorf("socks5 connect failed: ver=0x%02x rep=0x%02x", repHdr[0], repHdr[1])
	}
	var skip int
	switch repHdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var dLen [1]byte
		if _, err := io.ReadFull(conn, dLen[:]); err != nil {
			return 0, "", err
		}
		skip = int(dLen[0]) + 2
	default:
		return 0, "", fmt.Errorf("unexpected atyp 0x%02x", repHdr[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, skip)); err != nil {
		return 0, "", err
	}

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: "mock-target.agy.test",
		RootCAs:    pki.CertPool(),
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		return 0, "", err
	}
	defer tlsConn.Close()

	if !strings.HasPrefix(pathAndQuery, "/") {
		pathAndQuery = "/" + pathAndQuery
	}
	rawReq := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: mock-target.agy.test:%d\r\nConnection: close\r\n\r\n", pathAndQuery, targetPort)
	if _, err := io.WriteString(tlsConn, rawReq); err != nil {
		return 0, "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(body), nil
}

func t3AssertNoPanic(t *testing.T, res CLIResult, label string) {
	t.Helper()
	combined := res.Stdout + "\n" + res.Stderr
	for _, needle := range []string{"panic:", "runtime error:", "fatal error:"} {
		if strings.Contains(strings.ToLower(combined), needle) {
			t.Fatalf("%s unexpectedly panicked (%q):\nstdout:\n%s\nstderr:\n%s", label, needle, res.Stdout, res.Stderr)
		}
	}
}

func t3FindTarget(t *testing.T, resp DetectResponseDTO, id string) TargetStatusDTO {
	t.Helper()
	for _, tgt := range resp.Targets {
		if tgt.ID == id {
			return tgt
		}
	}
	t.Fatalf("target %q not found in detect response: %+v", id, resp.Targets)
	return TargetStatusDTO{}
}

func t3ContainsString(slice []string, want string) bool {
	for _, s := range slice {
		if s == want {
			return true
		}
	}
	return false
}

func t3ContainsFoldSubstr(slice []string, substr string) bool {
	for _, s := range slice {
		if strings.Contains(strings.ToLower(s), strings.ToLower(substr)) {
			return true
		}
	}
	return false
}

func t3ContainsAnyFold(s string, keywords ...string) bool {
	low := strings.ToLower(s)
	for _, kw := range keywords {
		if strings.Contains(low, strings.ToLower(kw)) {
			return true
		}
	}
	return false
}

func t3ContainsInt(slice []int, want int) bool {
	for _, v := range slice {
		if v == want {
			return true
		}
	}
	return false
}

func t3HasHanRune(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func t3GetEnvCI(env map[string]string, key string) string {
	if v, ok := env[key]; ok {
		return v
	}
	for k, v := range env {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

func t3ReadJSONMap(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read json map %s: %v", path, err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal %s: %v\nraw=%s", path, err, string(raw))
	}
	return m
}

func t3ReadStubReportFile(t *testing.T, path string) t3StubReport {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read stub report %s: %v", path, err)
	}
	return MustUnmarshalJSON[t3StubReport](t, string(raw))
}

func t3WaitStubReady(t *testing.T, readyPath string, timeout time.Duration) t3StubReady {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(readyPath)
		if err == nil && len(bytes.TrimSpace(data)) > 0 {
			var r t3StubReady
			if json.Unmarshal(data, &r) == nil && r.PID > 0 {
				return r
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for stub ready file: %s", readyPath)
	return t3StubReady{}
}

func t3WaitStubReportFile(t *testing.T, reportPath string, timeout time.Duration) t3StubReport {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(reportPath)
		if err == nil && len(bytes.TrimSpace(raw)) > 0 {
			var rep t3StubReport
			if json.Unmarshal(raw, &rep) == nil && rep.PID > 0 {
				return rep
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for stub report file: %s", reportPath)
	return t3StubReport{}
}

func t3WaitStubReports(t *testing.T, dir string, expectedCount int, timeout time.Duration) []t3StubReport {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		entries, err := os.ReadDir(dir)
		if err == nil && len(entries) >= expectedCount {
			var reports []t3StubReport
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
				var rep t3StubReport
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
	t.Fatalf("timeout waiting for %d valid stub reports in %s (got %d dir entries)", expectedCount, dir, len(entries))
	return nil
}

func t3WaitActivePortFile(t *testing.T, path string, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil && len(bytes.TrimSpace(raw)) > 0 {
			line, _, _ := strings.Cut(string(raw), "\n")
			line = strings.TrimSpace(line)
			if p, convErr := strconv.Atoi(line); convErr == nil && p > 0 {
				return p
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for DevToolsActivePort file: %s", path)
	return 0
}

func t3StripJSComments(src string) string {
	var out strings.Builder
	out.Grow(len(src))
	inSingle, inDouble, inTick := false, false, false
	inLineComment, inBlockComment := false, false
	escaped := false

	for i := 0; i < len(src); i++ {
		c := src[i]
		if inLineComment {
			if c == '\n' {
				inLineComment = false
				out.WriteByte(c)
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
		if inSingle || inDouble || inTick {
			out.WriteByte(c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if inSingle && c == '\'' {
				inSingle = false
			} else if inDouble && c == '"' {
				inDouble = false
			} else if inTick && c == '`' {
				inTick = false
			}
			continue
		}
		if c == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				inLineComment = true
				i++
				continue
			}
			if src[i+1] == '*' {
				inBlockComment = true
				i++
				continue
			}
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inTick = true
		}
		out.WriteByte(c)
	}
	return out.String()
}

func t3IsValidCDPRevertRecord(rec CDPRecord) bool {
	if rec.Method == "Page.removeScriptToEvaluateOnNewDocument" {
		return true
	}
	if rec.Method != "Runtime.evaluate" {
		return false
	}
	code := strings.ToLower(strings.TrimSpace(t3StripJSComments(rec.ScriptText)))
	if code == "" {
		return false
	}
	for _, kw := range []string{
		"disconnect",
		"restore",
		"revert",
		"cleanup",
		"clean",
		"disable",
		"destroy",
		"remove",
		"reset",
		"undo",
		"unmount",
		"stop",
		"nodevalue",
		"textcontent",
		"delete ",
		"false",
	} {
		if strings.Contains(code, kw) {
			return true
		}
	}
	return false
}

func t3TamperOneByteInPlacePreserveStat(t *testing.T, path string) {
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
		t.Fatalf("read byte at offset %d in %s: %v", offset, path, err)
	}
	b[0] ^= 0xFF
	if _, err := f.WriteAt(b[:], offset); err != nil {
		_ = f.Close()
		t.Fatalf("write byte at offset %d in %s: %v", offset, path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close after in-place tamper %s: %v", path, err)
	}
	if err := os.Chtimes(path, infoBefore.ModTime(), infoBefore.ModTime()); err != nil {
		t.Fatalf("restore mtime on %s: %v", path, err)
	}
}

func t3IsTextFileExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".exe", ".dll", ".so", ".dylib", ".asar", ".vsix", ".zip", ".gz", ".png", ".jpg", ".jpeg", ".ico", ".gif", ".woff", ".woff2", ".ttf", ".bin", ".pdb", ".obj", ".a":
		return false
	}
	return true
}

func t3AssertAllTargetHitsByQueryInEgress(t *testing.T, hits []TargetHit, querySubstr string, egressAddrs map[string]struct{}) {
	t.Helper()
	matched := 0
	for i, h := range hits {
		if !strings.Contains(h.Query, querySubstr) {
			continue
		}
		matched++
		if _, ok := egressAddrs[h.RemoteAddr]; !ok {
			t.Fatalf("hit[%d] (%s %s?%s) came from %s which is NOT in expected egressAddrs %v",
				i, h.Method, h.Path, h.Query, h.RemoteAddr, egressAddrs)
		}
	}
	if matched == 0 {
		t.Fatalf("expected at least 1 target hit matching query %q, got 0 in %+v", querySubstr, hits)
	}
}

// ============================================================================
// Tier 3: 跨特性两两组合测试套件 (T3-01 .. T3-24，严格串行执行)
// ============================================================================

func TestT3_PairwiseCombinations(t *testing.T) {
	// T3-01 (F1 + F2): config set --target-override 压过标准目录并精准解析自定义版本号
	t.Run("T3-01_F1_F2_ConfigTargetOverrideAndDetect", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{
			WithIDE:    true,
			IDEVersion: "1.0.0",
		})
		customDir := filepath.Join(sb.Root, "custom_ide_v299")
		customExe := filepath.Join(customDir, "Antigravity IDE.exe")
		copyStubWithTag(t, customExe, "custom-ide-2.9.9")
		writeSandboxJSON(t, filepath.Join(customDir, "resources", "app", "product.json"), map[string]any{
			"nameShort": "Antigravity IDE",
			"version":   "2.9.9",
		})

		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json"); r.ExitCode != 0 {
			t.Fatalf("config init failed: %d %s", r.ExitCode, r.Stderr)
		}
		setRes := RunCLI(t, sb.Env(), 10*time.Second,
			"config", "set", "--target-override", "antigravity_ide="+customExe, "--json")
		if setRes.ExitCode != 0 {
			t.Fatalf("config set --target-override failed: %d stdout=%s stderr=%s", setRes.ExitCode, setRes.Stdout, setRes.Stderr)
		}

		showRes := RunCLI(t, sb.Env(), 10*time.Second, "config", "show", "--json")
		if showRes.ExitCode != 0 {
			t.Fatalf("config show failed: %d %s", showRes.ExitCode, showRes.Stderr)
		}
		cfg := MustUnmarshalJSON[ConfigDTO](t, showRes.Stdout)
		if !strings.EqualFold(cfg.TargetOverrides["antigravity_ide"], customExe) {
			t.Fatalf("TargetOverrides[antigravity_ide]=%q, want %q", cfg.TargetOverrides["antigravity_ide"], customExe)
		}

		detRes := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
		if detRes.ExitCode != 0 {
			t.Fatalf("detect failed: %d %s", detRes.ExitCode, detRes.Stderr)
		}
		det := MustUnmarshalJSON[DetectResponseDTO](t, detRes.Stdout)
		ide := t3FindTarget(t, det, "antigravity_ide")
		if !ide.Installed || !strings.EqualFold(ide.ExecutablePath, customExe) || ide.Version != "2.9.9" {
			t.Fatalf("expected override IDE exe=%q version=2.9.9, got %+v", customExe, ide)
		}
	})

	// T3-02 (F2 + F4): IDE 主版 + _ 暂存版 + version.dll 残留，detect 与 integrity snapshot/verify 全覆盖且零改盘
	t.Run("T3-02_F2_F4_DetectStagingAndThirdPartyWithIntegrity", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{
			WithIDE:                 true,
			WithIDEStaging:          true,
			WithThirdPartyArtifacts: true,
			IDEVersion:              "2.8.0",
			IDEStagingVersion:       "2.9.0",
		})
		tracked := []string{
			sb.IDEExe,
			filepath.Join(sb.IDEStagingDir, "Antigravity IDE.exe"),
			filepath.Join(sb.IDEDir, "version.dll"),
			filepath.Join(sb.IDEDir, "config.json"),
			filepath.Join(sb.IDEDir, "antigravity-proxy.vsix"),
		}
		beforeHashes := make(map[string]string, len(tracked))
		for _, p := range tracked {
			beforeHashes[p] = FileSHA256(t, p)
		}

		detRes := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity_ide", "--json")
		if detRes.ExitCode != 0 {
			t.Fatalf("detect failed: %d %s", detRes.ExitCode, detRes.Stderr)
		}
		det := MustUnmarshalJSON[DetectResponseDTO](t, detRes.Stdout)
		ide := t3FindTarget(t, det, "antigravity_ide")
		if !ide.Installed {
			t.Fatalf("expected antigravity_ide installed")
		}
		if !t3ContainsFoldSubstr(ide.ThirdPartyArtifacts, "version.dll") || !t3ContainsFoldSubstr(ide.ThirdPartyArtifacts, "config.json") {
			t.Fatalf("expected version.dll and config.json in ThirdPartyArtifacts, got %v", ide.ThirdPartyArtifacts)
		}
		if !t3ContainsFoldSubstr(ide.ExtraPaths, "_") {
			t.Fatalf("expected staging _ path in ExtraPaths, got %v", ide.ExtraPaths)
		}

		basePath := filepath.Join(sb.Root, "t3_02_base.json")
		snapRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--target", "antigravity_ide", "--out", basePath, "--json")
		if snapRes.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", snapRes.ExitCode, snapRes.Stderr)
		}
		baseRaw, err := os.ReadFile(basePath)
		if err != nil {
			t.Fatalf("read baseline: %v", err)
		}
		baseText := strings.ToLower(string(baseRaw))
		if !strings.Contains(baseText, "version.dll") {
			t.Fatalf("baseline missing third-party artifact version.dll: %s", string(baseRaw))
		}

		verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--target", "antigravity_ide", "--baseline", basePath, "--json")
		if verRes.ExitCode != 0 {
			t.Fatalf("verify failed: %d %s", verRes.ExitCode, verRes.Stderr)
		}
		vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout)
		if !vr.AllIntact {
			t.Fatalf("expected AllIntact=true, got %+v", vr)
		}

		for p, want := range beforeHashes {
			if got := FileSHA256(t, p); got != want {
				t.Fatalf("file %s SHA-256 mutated: before=%s after=%s", p, want, got)
			}
		}
	})

	// T3-03 (F2 + F3): IDE 主版与 _ 暂存版共存时仅启动主版并派生 renderer + agy --hub，校验精确归属
	t.Run("T3-03_F2_F3_StagingCoexistenceAndProcessAttribution", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{
			WithIDE:        true,
			WithIDEStaging: true,
			WithCLI:        true,
		})
		reportDir := filepath.Join(sb.Root, "t3_03_reports")
		if err := os.MkdirAll(reportDir, 0755); err != nil {
			t.Fatal(err)
		}
		spawnJSON, err := json.Marshal([]map[string]any{
			{"exe_path": sb.IDEExe, "args": []string{"--type=renderer", "--sleep", "15s"}, "wait": false},
			{"exe_path": sb.CLIExe, "args": []string{"--hub", "--sleep", "15s"}, "wait": false},
		})
		if err != nil {
			t.Fatal(err)
		}
		env := sb.Env(
			"AGY_STUB_REPORT_DIR="+reportDir,
			"AGY_STUB_SPAWN_JSON="+string(spawnJSON),
		)
		proc := StartManagedProcess(t, sb.IDEExe, env, "--sleep", "15s")
		defer proc.KillAndWait()

		reports := t3WaitStubReports(t, reportDir, 3, 8*time.Second)
		var idePID, rendererPID, hubPID int
		for _, r := range reports {
			switch r.BaseName {
			case "Antigravity IDE.exe":
				if t3ContainsFoldSubstr(r.Args, "--type=renderer") {
					rendererPID = r.PID
				} else {
					idePID = r.PID
				}
			case "agy.exe":
				hubPID = r.PID
			}
		}
		if idePID == 0 || rendererPID == 0 || hubPID == 0 {
			t.Fatalf("missing expected PIDs: ide=%d renderer=%d hub=%d", idePID, rendererPID, hubPID)
		}

		detRes := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
		if detRes.ExitCode != 0 {
			t.Fatalf("detect failed: %d %s", detRes.ExitCode, detRes.Stderr)
		}
		det := MustUnmarshalJSON[DetectResponseDTO](t, detRes.Stdout)
		ide := t3FindTarget(t, det, "antigravity_ide")
		cli := t3FindTarget(t, det, "agy")

		if !ide.Running || len(ide.MainPIDs) != 1 || ide.MainPIDs[0] != idePID {
			t.Fatalf("expected antigravity_ide running with MainPIDs=[%d], got %+v", idePID, ide)
		}
		if t3ContainsInt(cli.MainPIDs, hubPID) {
			t.Fatalf("agy MainPIDs must NOT attribute --hub child %d, got %v", hubPID, cli.MainPIDs)
		}
		var sawRenderer, sawHub bool
		for _, p := range ide.Processes {
			if p.PID == rendererPID && (p.Role == "renderer" || p.Role == "helper") {
				sawRenderer = true
			}
			if p.PID == hubPID && p.Role == "hub" {
				sawHub = true
			}
		}
		if !sawRenderer || !sawHub {
			t.Fatalf("expected renderer(%d) and hub(%d) under IDE Processes, got %+v", rendererPID, hubPID, ide.Processes)
		}
	})

	// T3-04 (F5 + F6): 同端口混合入站（HTTP CONNECT + SOCKS5）先走 MockHTTPProxy 再热切至认证 MockSOCKS5Proxy
	t.Run("T3-04_F5_F6_SamePortMixedInboundAndUpstreamHotSwap", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
		s5 := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{
			RequireAuth: true,
			Username:    "test-dummy-t3u",
			Password:    "test-dummy-t3p",
		})

		t3WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		client := t3NewProxyHTTPClient(t, sh.Ready.ListenAddr, pki)

		// 阶段 1：经 MockHTTPProxy
		resp1, err := client.Get(target.URLForProxy("/ping?stage=1&in=http"))
		if err != nil {
			t.Fatalf("stage1 HTTP CONNECT failed: %v", err)
		}
		resp1.Body.Close()
		if resp1.StatusCode != http.StatusOK {
			t.Fatalf("stage1 HTTP status=%d", resp1.StatusCode)
		}
		code1, _, err := t3HTTPSGetViaSOCKS5(sh.Ready.ListenAddr, target.Port(), "/ping?stage=1&in=s5", pki)
		if err != nil || code1 != http.StatusOK {
			t.Fatalf("stage1 SOCKS5 failed: code=%d err=%v", code1, err)
		}
		if hp.HitCount() != 2 || s5.HitCount() != 0 {
			t.Fatalf("stage1 expected hp=2 s5=0, got hp=%d s5=%d", hp.HitCount(), s5.HitCount())
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())

		// 阶段 2：热切换至认证 SOCKS5 上游
		target.ResetHits()
		hp.ResetRecords()
		setCode, setRaw := sh.Client.SetConfig(t, map[string]any{
			"listen_addr": sh.Ready.ListenAddr,
			"upstream": map[string]any{
				"type":     "socks5",
				"host":     s5.Host(),
				"port":     s5.Port(),
				"username": "test-dummy-t3u",
				"password": "test-dummy-t3p",
			},
		})
		if setCode != http.StatusOK {
			t.Fatalf("hot swap config failed: code=%d raw=%s", setCode, string(setRaw))
		}

		resp2, err := client.Get(target.URLForProxy("/ping?stage=2&in=http"))
		if err != nil {
			t.Fatalf("stage2 HTTP CONNECT failed: %v", err)
		}
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK {
			t.Fatalf("stage2 HTTP status=%d", resp2.StatusCode)
		}
		code2, _, err := t3HTTPSGetViaSOCKS5(sh.Ready.ListenAddr, target.Port(), "/ping?stage=2&in=s5", pki)
		if err != nil || code2 != http.StatusOK {
			t.Fatalf("stage2 SOCKS5 failed: code=%d err=%v", code2, err)
		}
		if s5.HitCount() != 2 || s5.AuthSuccessCount() < 2 || hp.HitCount() != 0 {
			t.Fatalf("stage2 expected s5=2 authOK>=2 hp=0, got s5=%d auth=%d hp=%d", s5.HitCount(), s5.AuthSuccessCount(), hp.HitCount())
		}
		target.AssertAllHitsViaEgress(t, s5.EgressAddrs())
	})

	// T3-05 (F6 + F7): 热切至不可达 deadAddr 后 diag 报错分类且真实请求返回 502、target.HitCount() == 0
	t.Run("T3-05_F6_F7_HotSwapDeadUpstreamDiagAndNoDirectBypass", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t3WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, []string{"AGY_PROXY_PROBE_CA_FILE=" + caFile}, ServeOptions{NoRegistry: true})

		// 先确认健康路径正常，再清零靶标计数
		client := t3NewProxyHTTPClient(t, sh.Ready.ListenAddr, pki)
		warmResp, err := client.Get(target.URLForProxy("/generate_204"))
		if err != nil {
			t.Fatalf("warmup request failed: %v", err)
		}
		warmResp.Body.Close()
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
		target.ResetHits()

		// 热切换上游至已关闭端口 deadAddr
		deadAddr := t3ReserveDeadAddr(t)
		deadHost, deadPort := t3SplitHostPortInt(t, deadAddr)
		setCode, setRaw := sh.Client.SetConfig(t, map[string]any{
			"listen_addr": sh.Ready.ListenAddr,
			"upstream": map[string]any{
				"type": "http",
				"host": deadHost,
				"port": deadPort,
			},
		})
		if setCode != http.StatusOK {
			t.Fatalf("hot swap to dead upstream failed: code=%d raw=%s", setCode, string(setRaw))
		}

		// 同步实际监听端口供 CLI diag 与 WebUI diag/run 检查
		t3WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", deadHost, deadPort, "", "")
		diagCLI := RunCLI(t, sb.Env("AGY_PROXY_PROBE_CA_FILE="+caFile), 15*time.Second,
			"diag", "--probe-url", target.URLForProxy("/generate_204"), "--json")
		t3AssertNoPanic(t, diagCLI, "T3-05-diag-cli")
		rep := MustUnmarshalJSON[DiagReportDTO](t, diagCLI.Stdout)
		if rep.OverallStatus == "healthy" || len(rep.Checks) < 2 {
			t.Fatalf("expected non-healthy diag with >=2 checks, got %+v", rep)
		}
		lvl2 := rep.Checks[1]
		if t3ContainsAnyFold(lvl2.Status, "ok", "pass", "healthy") ||
			!t3ContainsAnyFold(lvl2.Detail+" "+lvl2.Suggestion, "refused", "拒绝", "connect", "失败", "unreachable") {
			t.Fatalf("expected Level 2 refusal diagnosis, got %+v", lvl2)
		}

		// 发送真实代理请求：必须返回 502（或 TLS 隧道建立失败 error）且绝对不得直连靶标
		resp, reqErr := client.Get(target.URLForProxy("/echo?dead=true"))
		if reqErr == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway && resp.StatusCode < 500 {
				t.Fatalf("expected 502/5xx for dead upstream, got %d", resp.StatusCode)
			}
		}
		// 对照可直连地址 127.0.0.1 经网关同样禁止直连
		if respDirect, errDirect := client.Get(target.URLDirect("/echo?direct_probe=1")); errDirect == nil {
			respDirect.Body.Close()
			if respDirect.StatusCode < 500 {
				t.Fatalf("expected 502/5xx for URLDirect with dead upstream, got %d", respDirect.StatusCode)
			}
		}

		_, stats := sh.Client.ProxyStats(t)
		if stats.FailedConns < 1 {
			t.Fatalf("expected FailedConns >= 1, got %+v", stats)
		}
		if target.HitCount() != 0 {
			t.Fatalf("SILENT DIRECT LEAK: expected target.HitCount() == 0, got %d", target.HitCount())
		}
	})

	// T3-06 (F1 + F7): config init 默认空上游下启动 serve，不传 --probe-url（遵守 Google 合规），diag 报未配置上游
	t.Run("T3-06_F1_F7_DefaultEmptyUpstreamDiagCompliance", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json"); r.ExitCode != 0 {
			t.Fatalf("config init failed: %d %s", r.ExitCode, r.Stderr)
		}
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		t3WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "", "", 0, "", "")

		// 严禁传入 --probe-url 或 AGY_PROXY_PROBE_URL，绝不向外网发请求
		res := RunCLI(t, sb.Env("!AGY_PROXY_PROBE_URL"), 10*time.Second, "diag", "--json")
		t3AssertNoPanic(t, res, "T3-06-diag-no-probe")
		rep := MustUnmarshalJSON[DiagReportDTO](t, res.Stdout)
		if rep.OverallStatus == "healthy" || len(rep.Checks) < 2 {
			t.Fatalf("expected non-healthy diag with empty upstream, got %+v", rep)
		}
		lvl2 := rep.Checks[1]
		if t3ContainsAnyFold(lvl2.Status, "ok", "pass", "healthy") {
			t.Fatalf("expected Level 2 check to fail when upstream is empty, got %+v", lvl2)
		}
		if !t3ContainsAnyFold(lvl2.Detail+" "+lvl2.Suggestion, "未配置", "empty", "upstream", "上游", "config") {
			t.Fatalf("expected Level 2 to explain unconfigured upstream, got %+v", lvl2)
		}
	})

	// T3-07 (F8 + F5): launch 桌面桩（--proxy-server）+ 派生 language_server.exe（仅 env）并发走同一混合网关
	t.Run("T3-07_F8_F5_DesktopAndLangServerConcurrentViaMixedGateway", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t3WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		reportDir := filepath.Join(sb.Root, "t3_07_reports")
		if err := os.MkdirAll(reportDir, 0755); err != nil {
			t.Fatal(err)
		}
		spawnJSON, err := json.Marshal([]map[string]any{
			{
				"exe_path": sb.LangSrvExe,
				"args": []string{
					"--http-get", target.URLForProxy("/echo?src=ls"),
					"--ca-file", caFile,
				},
				"wait": false,
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		env := sb.Env(
			"AGY_STUB_REPORT_DIR="+reportDir,
			"AGY_STUB_SPAWN_JSON="+string(spawnJSON),
		)
		res := RunCLI(t, env, 15*time.Second,
			"launch", "--target", "antigravity", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
			"--", "--http-get", target.URLForProxy("/echo?src=desktop"), "--ca-file", caFile, "--sleep", "1200ms",
		)
		if res.ExitCode != 0 {
			t.Fatalf("launch failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}

		reports := t3WaitStubReports(t, reportDir, 2, 5*time.Second)
		for _, r := range reports {
			if len(r.HTTPResults) != 1 || r.HTTPResults[0].StatusCode != http.StatusOK {
				t.Fatalf("process %s HTTP probe failed: %+v", r.BaseName, r.HTTPResults)
			}
		}
		if target.HitCount() != 2 || hp.HitCount() < 2 {
			t.Fatalf("expected target=2 & hp>=2, got target=%d hp=%d", target.HitCount(), hp.HitCount())
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
	})

	// T3-08 (F8 + F6): 网关上游为强制 RFC1929 认证 SOCKS5，对客户端透明隔离账密且全走认证出口
	t.Run("T3-08_F8_F6_ClientCredentialIsolationWithAuthSOCKS5Upstream", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})

		const s5User, s5Pass = "test-dummy-s5user", "test-dummy-s5secret"
		s5 := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{
			RequireAuth: true,
			Username:    s5User,
			Password:    s5Pass,
		})

		t3WriteGatewayConfig(t, sb, "127.0.0.1:0", "socks5", s5.Host(), s5.Port(), s5User, s5Pass)
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		parentRepPath := filepath.Join(sb.Root, "t3_08_parent.json")
		childRepPath := filepath.Join(sb.Root, "t3_08_child.json")
		childArgs := fmt.Sprintf("--report-file %q --http-get %s --ca-file %q", childRepPath, target.URLForProxy("/ping?src=ls"), caFile)

		res := RunCLI(t, sb.Env(), 15*time.Second,
			"launch", "--target", "antigravity", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
			"--", "--report-file", parentRepPath, "--http-get", target.URLForProxy("/ping?src=desk"), "--ca-file", caFile,
			"--spawn", sb.LangSrvExe, "--child-args", childArgs,
		)
		if res.ExitCode != 0 {
			t.Fatalf("launch failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}

		parentRep := t3ReadStubReportFile(t, parentRepPath)
		childRep := t3ReadStubReportFile(t, childRepPath)
		for _, rep := range []t3StubReport{parentRep, childRep} {
			if len(rep.HTTPResults) != 1 || rep.HTTPResults[0].StatusCode != http.StatusOK {
				t.Fatalf("stub %s HTTP failed: %+v", rep.BaseName, rep.HTTPResults)
			}
			for _, a := range rep.Args {
				if strings.Contains(a, s5Pass) || strings.Contains(a, s5User) {
					t.Fatalf("upstream credentials leaked into client args %q", a)
				}
			}
			for k, v := range rep.Env {
				if strings.Contains(v, s5Pass) || strings.Contains(v, s5User) {
					t.Fatalf("upstream credentials leaked into client env %s=%q", k, v)
				}
			}
		}

		if s5.AuthSuccessCount() < 2 {
			t.Fatalf("expected s5.AuthSuccessCount >= 2, got %d", s5.AuthSuccessCount())
		}
		target.AssertAllHitsViaEgress(t, s5.EgressAddrs())
	})

	// T3-09 (F8 + F4): snapshot -> 三端依次隔离启动走代理 -> integrity verify + FileSHA256 二次真值比对
	t.Run("T3-09_F8_F4_ThreeTargetsLaunchAndSHA256Integrity", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		coreFiles := []string{
			sb.DesktopExe,
			sb.DesktopAsar,
			sb.LangSrvExe,
			sb.IDEExe,
			sb.CLIExe,
			sb.CLIVersionLog,
		}
		beforeSHA := make(map[string]string, len(coreFiles))
		for _, p := range coreFiles {
			beforeSHA[p] = FileSHA256(t, p)
		}

		basePath := filepath.Join(sb.Root, "t3_09_base.json")
		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json"); r.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}

		t3WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		for _, tgtID := range []string{"antigravity", "antigravity_ide", "agy"} {
			repPath := filepath.Join(sb.Root, "t3_09_"+tgtID+".json")
			r := RunCLI(t, sb.Env(), 15*time.Second,
				"launch", "--target", tgtID, "--proxy-addr", sh.Ready.ListenAddr, "--wait",
				"--", "--report-file", repPath, "--http-get", target.URLForProxy("/ping?t="+tgtID), "--ca-file", caFile,
			)
			if r.ExitCode != 0 {
				t.Fatalf("launch %s failed: %d stdout=%s stderr=%s", tgtID, r.ExitCode, r.Stdout, r.Stderr)
			}
			rep := t3ReadStubReportFile(t, repPath)
			if len(rep.HTTPResults) != 1 || rep.HTTPResults[0].StatusCode != http.StatusOK {
				t.Fatalf("launch %s HTTP failed: %+v", tgtID, rep.HTTPResults)
			}
		}

		if target.HitCount() != 3 {
			t.Fatalf("expected 3 target hits across three targets, got %d", target.HitCount())
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())

		verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
		if verRes.ExitCode != 0 {
			t.Fatalf("integrity verify failed: %d %s", verRes.ExitCode, verRes.Stderr)
		}
		vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout)
		if !vr.AllIntact {
			t.Fatalf("expected AllIntact=true, got %+v", vr)
		}
		for _, p := range coreFiles {
			if got := FileSHA256(t, p); got != beforeSHA[p] {
				t.Fatalf("file %s SHA-256 changed: before=%s after=%s", p, beforeSHA[p], got)
			}
		}
	})

	// T3-10 (F8 + F3): launch 常驻桌面桩 + 派生 language_server.exe + 孙进程 node.exe -> detect 校验 ProxyEnvActive 与角色
	t.Run("T3-10_F8_F3_LaunchThreeTierTreeAndDetectProxyEnvActive", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{
			WithDesktop:       true,
			WithNodeInDesktop: true,
		})
		reportDir := filepath.Join(sb.Root, "t3_10_reports")
		if err := os.MkdirAll(reportDir, 0755); err != nil {
			t.Fatal(err)
		}
		spawnJSON, err := json.Marshal([]map[string]any{
			{
				"exe_path": sb.LangSrvExe,
				"args":     []string{"--sleep", "15s"},
				"wait":     false,
				"children": []map[string]any{
					{
						"exe_path": sb.NodeExe,
						"args":     []string{"--sleep", "15s"},
						"wait":     false,
					},
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		env := sb.Env(
			"AGY_STUB_REPORT_DIR="+reportDir,
			"AGY_STUB_SPAWN_JSON="+string(spawnJSON),
		)
		bin := ensureProxyBin(t)
		proc := StartManagedProcess(t, bin, env,
			"launch", "--target", "antigravity", "--proxy-addr", "127.0.0.1:18190", "--wait",
			"--", "--sleep", "15s",
		)
		defer proc.KillAndWait()

		reports := t3WaitStubReports(t, reportDir, 3, 8*time.Second)
		var deskPID, lsPID, nodePID int
		for _, r := range reports {
			switch r.BaseName {
			case "Antigravity.exe":
				deskPID = r.PID
			case "language_server.exe":
				lsPID = r.PID
			case "node.exe":
				nodePID = r.PID
			}
		}
		if deskPID == 0 || lsPID == 0 || nodePID == 0 {
			t.Fatalf("missing 3-tier PIDs: desk=%d ls=%d node=%d", deskPID, lsPID, nodePID)
		}

		detRes := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity", "--json")
		if detRes.ExitCode != 0 {
			t.Fatalf("detect failed: %d %s", detRes.ExitCode, detRes.Stderr)
		}
		det := MustUnmarshalJSON[DetectResponseDTO](t, detRes.Stdout)
		desk := t3FindTarget(t, det, "antigravity")
		if !desk.Running || !desk.ProxyEnvActive {
			t.Fatalf("expected desktop running=true & proxy_env_active=true, got %+v", desk)
		}
		if len(desk.MainPIDs) != 1 || desk.MainPIDs[0] != deskPID {
			t.Fatalf("expected MainPIDs=[%d], got %v", deskPID, desk.MainPIDs)
		}
		var sawMain, sawLS, sawNode bool
		for _, p := range desk.Processes {
			if p.PID == deskPID && p.Role == "main" {
				sawMain = true
			}
			if p.PID == lsPID && p.PPID == deskPID && p.Role == "language_server" {
				sawLS = true
			}
			if p.PID == nodePID && p.PPID == lsPID && p.Role == "node" {
				sawNode = true
			}
		}
		if !sawMain || !sawLS || !sawNode {
			t.Fatalf("incomplete 3-tier tree attribution (main=%v ls=%v node=%v): %+v", sawMain, sawLS, sawNode, desk.Processes)
		}
	})

	// T3-11 (F9 + F8): ide sync-proxy --enable 协同 launch，防止 http.proxySupport=off 剥离环境且流量全走代理
	t.Run("T3-11_F9_F8_IDESyncProxyPreventsEnvStrip", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		writeSandboxJSON(t, sb.IDESettingsPath(), map[string]any{
			"http.proxySupport": "off",
			"editor.fontSize":   15,
		})

		t3WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		if r := RunCLI(t, sb.Env(), 10*time.Second,
			"ide", "sync-proxy", "--enable", "--proxy-addr", sh.Ready.ListenAddr, "--json"); r.ExitCode != 0 {
			t.Fatalf("ide sync-proxy --enable failed: %d %s", r.ExitCode, r.Stderr)
		}

		parentRepPath := filepath.Join(sb.Root, "t3_11_parent.json")
		childRepPath := filepath.Join(sb.Root, "t3_11_child.json")
		childArgs := fmt.Sprintf("--report-file %q --http-get %s --ca-file %q", childRepPath, target.URLForProxy("/ping?via=ide_sync"), caFile)
		res := RunCLI(t, sb.Env(), 15*time.Second,
			"launch", "--target", "antigravity_ide", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
			"--", "--report-file", parentRepPath, "--read-settings", sb.IDESettingsPath(), "--spawn", sb.CLIExe, "--child-args", childArgs,
		)
		if res.ExitCode != 0 {
			t.Fatalf("launch antigravity_ide failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}

		parentRep := t3ReadStubReportFile(t, parentRepPath)
		wantProxy := "http://" + sh.Ready.ListenAddr
		if parentRep.SettingsRead["http.proxy"] != wantProxy {
			t.Fatalf("settings.json http.proxy=%v, want %q", parentRep.SettingsRead["http.proxy"], wantProxy)
		}
		childRep := t3ReadStubReportFile(t, childRepPath)
		if t3GetEnvCI(childRep.Env, "HTTPS_PROXY") != wantProxy {
			t.Fatalf("child HTTPS_PROXY=%q (stripped?), want %q", t3GetEnvCI(childRep.Env, "HTTPS_PROXY"), wantProxy)
		}
		if len(childRep.HTTPResults) != 1 || childRep.HTTPResults[0].StatusCode != http.StatusOK {
			t.Fatalf("child HTTP failed: %+v", childRep.HTTPResults)
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
	})

	// T3-12 (F9 + F12): 同目录交叉启停（ide sync-proxy 与 i18n apply/revert）互不破坏对方用户级配置
	t.Run("T3-12_F9_F12_CrossEnableDisableAndRevertIsolation", func(t *testing.T) {
		sb := NewFullSandbox(t)
		writeSandboxJSON(t, sb.IDESettingsPath(), map[string]any{
			"editor.tabSize": 4,
		})
		writeSandboxJSON(t, sb.IDEArgvPath(), map[string]any{
			"enable-crash-reporter": true,
		})

		if r := RunCLI(t, sb.Env(), 10*time.Second,
			"ide", "sync-proxy", "--enable", "--proxy-addr", "127.0.0.1:18191", "--json"); r.ExitCode != 0 {
			t.Fatalf("ide sync-proxy --enable failed: %d %s", r.ExitCode, r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second,
			"i18n", "apply", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
			t.Fatalf("i18n apply failed: %d %s", r.ExitCode, r.Stderr)
		}

		// 仅关闭 proxy sync，验证 argv.json locale 与补充语言包完好
		if r := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--disable", "--json"); r.ExitCode != 0 {
			t.Fatalf("ide sync-proxy --disable failed: %d %s", r.ExitCode, r.Stderr)
		}
		settingsAfterDisable := t3ReadJSONMap(t, sb.IDESettingsPath())
		if settingsAfterDisable["editor.tabSize"] != float64(4) {
			t.Fatalf("settings.json editor.tabSize lost: %+v", settingsAfterDisable)
		}
		if _, hasProxy := settingsAfterDisable["http.proxy"]; hasProxy {
			t.Fatalf("http.proxy still present after sync-proxy --disable: %+v", settingsAfterDisable)
		}
		argvMid := t3ReadJSONMap(t, sb.IDEArgvPath())
		if argvMid["locale"] != "zh-cn" {
			t.Fatalf("argv.json locale clobbered by sync-proxy --disable: %+v", argvMid)
		}
		extEntries, err := os.ReadDir(sb.IDEUserExtensionsDir())
		if err != nil || len(extEntries) == 0 {
			t.Fatalf("supplemental language pack removed by sync-proxy --disable: err=%v len=%d", err, len(extEntries))
		}

		// 再执行 i18n revert，验证 settings.json 原有键仍完好
		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "revert", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
			t.Fatalf("i18n revert failed: %d %s", r.ExitCode, r.Stderr)
		}
		argvFinal := t3ReadJSONMap(t, sb.IDEArgvPath())
		if argvFinal["enable-crash-reporter"] != true || argvFinal["locale"] == "zh-cn" {
			t.Fatalf("argv.json revert unexpected: %+v", argvFinal)
		}
		settingsFinal := t3ReadJSONMap(t, sb.IDESettingsPath())
		if settingsFinal["editor.tabSize"] != float64(4) {
			t.Fatalf("settings.json corrupted by i18n revert: %+v", settingsFinal)
		}
	})

	// T3-13 (F10 + F6): cli shim --install 生成 agy.cmd -> 连续 3 次带已知载荷的 HTTPS 请求 -> 统计与出口核对
	t.Run("T3-13_F10_F6_CLIShimMultipleRequestsAndProxyStats", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t3WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		t3WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", hp.Host(), hp.Port(), "", "")

		if r := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--install", "--shim-dir", sb.ShimDir, "--json"); r.ExitCode != 0 {
			t.Fatalf("cli shim --install failed: %d %s", r.ExitCode, r.Stderr)
		}
		shimPath := filepath.Join(sb.ShimDir, "agy.cmd")
		cleanEnv := sb.Env("!HTTP_PROXY", "!HTTPS_PROXY", "!ALL_PROXY", "!http_proxy", "!https_proxy", "!all_proxy")

		payloadTag := strings.Repeat("P", 512)
		for i := 1; i <= 3; i++ {
			repPath := filepath.Join(sb.Root, fmt.Sprintf("t3_13_req_%d.json", i))
			targetURL := target.URLForProxy(fmt.Sprintf("/echo?seq=%d_%s", i, payloadTag))
			cmdRes := RunBinary(t, "cmd.exe", cleanEnv, 15*time.Second,
				"/c", shimPath, "--report-file", repPath, "--http-get", targetURL, "--ca-file", caFile,
			)
			if cmdRes.ExitCode != 0 {
				t.Fatalf("shim run #%d failed: %d stdout=%s stderr=%s", i, cmdRes.ExitCode, cmdRes.Stdout, cmdRes.Stderr)
			}
			rep := t3ReadStubReportFile(t, repPath)
			if len(rep.HTTPResults) != 1 || rep.HTTPResults[0].StatusCode != http.StatusOK {
				t.Fatalf("shim run #%d HTTP failed: %+v", i, rep.HTTPResults)
			}
		}

		var stats ProxyStatsDTO
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			code, st := sh.Client.ProxyStats(t)
			if code == http.StatusOK && st.TotalConns >= 3 && st.SuccessConns >= 3 && st.BytesSent > 0 && st.BytesRecv > 0 {
				stats = st
				break
			}
			stats = st
			time.Sleep(25 * time.Millisecond)
		}
		if stats.TotalConns < 3 || stats.SuccessConns < 3 || stats.BytesSent < 1500 || stats.BytesRecv < 400 {
			t.Fatalf("unexpected ProxyStats after 3 shim requests: %+v", stats)
		}
		hits := target.Hits()
		if len(hits) != 3 {
			t.Fatalf("expected 3 target hits, got %d (%+v)", len(hits), hits)
		}
		seenSeq := make(map[string]int, 3)
		for _, h := range hits {
			for i := 1; i <= 3; i++ {
				prefix := fmt.Sprintf("seq=%d_%s", i, payloadTag)
				if strings.Contains(h.Query, prefix) {
					seenSeq[fmt.Sprintf("%d", i)]++
				}
			}
		}
		for i := 1; i <= 3; i++ {
			k := fmt.Sprintf("%d", i)
			if seenSeq[k] != 1 {
				t.Fatalf("expected exact 1 hit for seq=%s, got %d (hits=%+v)", k, seenSeq[k], hits)
			}
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
	})

	// T3-14 (F10 + F3): Shim 拉起 vs 裸环境直起双进程并发 -> --check-escape 与 detect 精准识别逃逸 PID
	t.Run("T3-14_F10_F3_ShimVsBareCLIEscapeAndDetect", func(t *testing.T) {
		sb := NewFullSandbox(t)
		t3WriteGatewayConfig(t, sb, "127.0.0.1:18192", "", "", 0, "", "")
		if r := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--install", "--shim-dir", sb.ShimDir, "--json"); r.ExitCode != 0 {
			t.Fatalf("cli shim --install failed: %d %s", r.ExitCode, r.Stderr)
		}
		shimPath := filepath.Join(sb.ShimDir, "agy.cmd")
		cleanEnv := sb.Env("!HTTP_PROXY", "!HTTPS_PROXY", "!ALL_PROXY", "!http_proxy", "!https_proxy", "!all_proxy")

		rA := filepath.Join(sb.Root, "t3_14_shim_ready.json")
		rB := filepath.Join(sb.Root, "t3_14_bare_ready.json")

		pA := StartManagedProcess(t, "cmd.exe", cleanEnv, "/c", shimPath, "--ready-file", rA, "--sleep", "15s")
		defer pA.KillAndWait()
		pB := StartManagedProcess(t, sb.CLIExe, cleanEnv, "--ready-file", rB, "--sleep", "15s")
		defer pB.KillAndWait()

		rfA := t3WaitStubReady(t, rA, 8*time.Second)
		rfB := t3WaitStubReady(t, rB, 8*time.Second)

		escRes := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--check-escape", "--json")
		if escRes.ExitCode != 0 {
			t.Fatalf("check-escape failed: %d %s", escRes.ExitCode, escRes.Stderr)
		}
		escDTO := MustUnmarshalJSON[CLIShimDTO](t, escRes.Stdout)
		var sawA, sawB bool
		for _, ep := range escDTO.EscapedProcesses {
			if ep.PID == rfA.PID {
				sawA = true
			}
			if ep.PID == rfB.PID {
				sawB = true
			}
		}
		if !sawB || sawA {
			t.Fatalf("expected EscapedProcesses to contain bare PID %d and exclude shim PID %d, got %+v",
				rfB.PID, rfA.PID, escDTO.EscapedProcesses)
		}

		detRes := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "agy", "--json")
		if detRes.ExitCode != 0 {
			t.Fatalf("detect --target agy failed: %d %s", detRes.ExitCode, detRes.Stderr)
		}
		det := MustUnmarshalJSON[DetectResponseDTO](t, detRes.Stdout)
		cli := t3FindTarget(t, det, "agy")
		if !cli.Running || !t3ContainsInt(cli.MainPIDs, rfA.PID) || !t3ContainsInt(cli.MainPIDs, rfB.PID) {
			t.Fatalf("expected detect agy running with MainPIDs [%d, %d], got %+v", rfA.PID, rfB.PID, cli)
		}
	})

	// T3-15 (F11 + F8): launch --cdp-port 0 拉起内置 CDP 桌面桩自动写 DevToolsActivePort -> i18n apply 自动发现
	t.Run("T3-15_F11_F8_LaunchDesktopWithCDPPortAndAutoDiscoverApply", func(t *testing.T) {
		sb := NewFullSandbox(t)
		readyPath := filepath.Join(sb.Root, "t3_15_ready.json")
		repPath := filepath.Join(sb.Root, "t3_15_rep.json")

		bin := ensureProxyBin(t)
		proc := StartManagedProcess(t, bin, sb.Env(),
			"launch", "--target", "antigravity", "--proxy-addr", "127.0.0.1:18193", "--cdp-port", "0", "--wait",
			"--", "--cdp-serve", "--ready-file", readyPath, "--report-file", repPath, "--sleep", "4s",
		)
		defer proc.KillAndWait()

		_ = t3WaitStubReady(t, readyPath, 8*time.Second)
		cdpPort := t3WaitActivePortFile(t, sb.DesktopActivePortPath(), 8*time.Second)
		if cdpPort <= 0 {
			t.Fatalf("expected valid CDP port in %s", sb.DesktopActivePortPath())
		}

		// 不手动传 --cdp-port，验证自动从 DevToolsActivePort 发现并注入
		apRes := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity", "--json")
		if apRes.ExitCode != 0 {
			t.Fatalf("i18n apply failed: %d stdout=%s stderr=%s", apRes.ExitCode, apRes.Stdout, apRes.Stderr)
		}
		act := MustUnmarshalJSON[I18nActionDTO](t, apRes.Stdout)
		if !act.Applied || !act.InstallDirUntouched {
			t.Fatalf("unexpected i18n apply result: %+v", act)
		}

		// 等待桌面桩 4s 到期优雅退出以刷盘 CDPCaptures
		if err := proc.Wait(10 * time.Second); err != nil {
			t.Fatalf("wait desktop stub exit: %v", err)
		}
		rep := t3WaitStubReportFile(t, repPath, 3*time.Second)

		var pageScripts []string
		for _, capRec := range rep.CDPCaptures {
			if capRec.TargetType != "page" {
				t.Fatalf("injected into non-page target %q: %+v", capRec.TargetType, capRec)
			}
			if capRec.ScriptText != "" {
				pageScripts = append(pageScripts, capRec.ScriptText)
			}
		}
		if len(pageScripts) == 0 {
			t.Fatalf("expected page CDP scripts captured, got %+v", rep.CDPCaptures)
		}
		joined := strings.Join(pageScripts, "\n")
		if !t3HasHanRune(joined) || !strings.Contains(joined, "data-markdown-root") {
			t.Fatalf("injected script missing Chinese dictionary or DOM isolation rules")
		}
	})

	// T3-16 (F11 + F4): CDP apply/revert 全周期 SHA-256 零修改（含 app.asar 与防假阳性原地翻转对照）
	t.Run("T3-16_F11_F4_CDPApplyRevertAndSHA256Integrity", func(t *testing.T) {
		sb := NewFullSandbox(t)
		cdp := NewMockCDPServer(t)
		if err := cdp.WriteActivePortFile(sb.DesktopActivePortPath()); err != nil {
			t.Fatal(err)
		}

		beforeExe := FileSHA256(t, sb.DesktopExe)
		beforeAsar := FileSHA256(t, sb.DesktopAsar)
		beforeLS := FileSHA256(t, sb.LangSrvExe)

		basePath := filepath.Join(sb.Root, "t3_16_base.json")
		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--target", "antigravity", "--out", basePath, "--json"); r.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity", "--json"); r.ExitCode != 0 {
			t.Fatalf("i18n apply failed: %d %s", r.ExitCode, r.Stderr)
		}
		beforeRevCount := len(cdp.Records())
		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "revert", "--target", "antigravity", "--json"); r.ExitCode != 0 {
			t.Fatalf("i18n revert failed: %d %s", r.ExitCode, r.Stderr)
		}
		recs := cdp.Records()
		if len(recs) <= beforeRevCount {
			t.Fatalf("expected revert CDP RPC call")
		}
		var sawValidRev bool
		for _, rec := range recs[beforeRevCount:] {
			if rec.TargetType != "page" {
				t.Fatalf("revert hit non-page target %q", rec.TargetType)
			}
			if t3IsValidCDPRevertRecord(rec) {
				sawValidRev = true
			}
		}
		if !sawValidRev {
			t.Fatalf("no valid revert RPC observed in %+v", recs[beforeRevCount:])
		}

		verOK := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--target", "antigravity", "--baseline", basePath, "--json")
		if verOK.ExitCode != 0 {
			t.Fatalf("verify failed: %d %s", verOK.ExitCode, verOK.Stderr)
		}
		vrOK := MustUnmarshalJSON[VerifyResponseDTO](t, verOK.Stdout)
		if !vrOK.AllIntact {
			t.Fatalf("expected AllIntact=true after CDP apply/revert, got %+v", vrOK)
		}
		if FileSHA256(t, sb.DesktopExe) != beforeExe || FileSHA256(t, sb.DesktopAsar) != beforeAsar || FileSHA256(t, sb.LangSrvExe) != beforeLS {
			t.Fatalf("desktop install files SHA-256 mutated")
		}

		// 防假阳性真值验证：等长原地异或翻转 app.asar 1 字节并恢复 ModTime，verify 必须检出且不误判核心二进制损坏
		t3TamperOneByteInPlacePreserveStat(t, sb.DesktopAsar)
		verFail := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--target", "antigravity", "--baseline", basePath, "--json")
		if verFail.ExitCode == 0 {
			t.Fatalf("expected verify failure after in-place app.asar tamper")
		}
		vrFail := MustUnmarshalJSON[VerifyResponseDTO](t, verFail.Stdout)
		if vrFail.AllIntact || len(vrFail.Reports) != 1 || vrFail.Reports[0].IntactInstallDir || !vrFail.Reports[0].IntactCoreBinaries {
			t.Fatalf("expected IntactInstallDir=false & IntactCoreBinaries=true for app.asar tamper, got %+v", vrFail)
		}
	})

	// T3-17 (F13 + F10): config set 热更上游后，agy-proxy run 中文封装透传执行 agy.exe 全走新上游
	t.Run("T3-17_F13_F10_ConfigHotUpdateAndCLIRunWrapper", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp1 := NewMockHTTPProxy(t, HTTPProxyOptions{})
		hp2 := NewMockHTTPProxy(t, HTTPProxyOptions{})

		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json"); r.ExitCode != 0 {
			t.Fatal(r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "set",
			"--upstream-type", "http", "--upstream-host", hp1.Host(), "--upstream-port", strconv.Itoa(hp1.Port()), "--json"); r.ExitCode != 0 {
			t.Fatal(r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "set",
			"--upstream-type", "http", "--upstream-host", hp2.Host(), "--upstream-port", strconv.Itoa(hp2.Port()), "--json"); r.ExitCode != 0 {
			t.Fatal(r.Stderr)
		}

		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "set", "--listen", sh.Ready.ListenAddr, "--json"); r.ExitCode != 0 {
			t.Fatal(r.Stderr)
		}

		repPath := filepath.Join(sb.Root, "t3_17_run.json")
		runRes := RunCLI(t, sb.Env(), 15*time.Second,
			"run", "--", "--report-file", repPath, "--http-get", target.URLForProxy("/ping?via=run_wrapper"), "--ca-file", caFile)
		if runRes.ExitCode != 0 {
			t.Fatalf("agy-proxy run failed: %d stdout=%s stderr=%s", runRes.ExitCode, runRes.Stdout, runRes.Stderr)
		}
		if !t3HasHanRune(runRes.Stdout + "\n" + runRes.Stderr) {
			t.Fatalf("expected Chinese wrapper guidance in agy-proxy run output")
		}

		rep := t3ReadStubReportFile(t, repPath)
		if len(rep.HTTPResults) != 1 || rep.HTTPResults[0].StatusCode != http.StatusOK {
			t.Fatalf("run HTTP failed: %+v", rep.HTTPResults)
		}
		if hp1.HitCount() != 0 || hp2.HitCount() != 1 {
			t.Fatalf("expected hp1=0 hp2=1, got hp1=%d hp2=%d", hp1.HitCount(), hp2.HitCount())
		}
		target.AssertAllHitsViaEgress(t, hp2.EgressAddrs())
	})

	// T3-18 (F14 + F7): POST /api/v1/config 热写入错误密码连向认证上游 -> POST /api/v1/diag/run 传本地 probe_url
	t.Run("T3-18_F14_F7_WebUIHotWrongPasswordAndDiagClassification", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hpAuth := NewMockHTTPProxy(t, HTTPProxyOptions{
			RequireAuth: true,
			Username:    "test-dummy-u18",
			Password:    "test-dummy-correct-18",
		})

		t3WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hpAuth.Host(), hpAuth.Port(), "test-dummy-u18", "test-dummy-correct-18")
		sh := StartServe(t, sb, []string{"AGY_PROXY_PROBE_CA_FILE=" + caFile}, ServeOptions{NoRegistry: true})

		setCode, setRaw := sh.Client.SetConfig(t, map[string]any{
			"listen_addr": sh.Ready.ListenAddr,
			"upstream": map[string]any{
				"type":     "http",
				"host":     hpAuth.Host(),
				"port":     hpAuth.Port(),
				"username": "test-dummy-u18",
				"password": "test-dummy-wrong-18",
			},
		})
		if setCode != http.StatusOK {
			t.Fatalf("POST /api/v1/config failed: code=%d raw=%s", setCode, string(setRaw))
		}

		diagCode, rep, diagRaw := sh.Client.DiagRun(t, map[string]any{
			"probe_url": target.URLForProxy("/generate_204"),
		})
		if diagCode != http.StatusOK {
			t.Fatalf("POST /api/v1/diag/run failed: code=%d raw=%s", diagCode, string(diagRaw))
		}
		if rep.OverallStatus == "healthy" || len(rep.Checks) < 2 {
			t.Fatalf("expected non-healthy diag with >=2 checks, got %+v", rep)
		}
		lvl2 := rep.Checks[1]
		if t3ContainsAnyFold(lvl2.Status, "ok", "pass", "healthy") ||
			!t3ContainsAnyFold(lvl2.Detail+" "+lvl2.Suggestion, "407", "auth", "认证", "credential", "密码") {
			t.Fatalf("expected Level 2 407/auth error classification, got %+v", lvl2)
		}
		if target.HitCount() != 0 {
			t.Fatalf("expected target.HitCount() == 0 on auth failure, got %d", target.HitCount())
		}
	})

	// T3-19 (F14 + F11): WebUI API 远程控制 Mock CDP 注入/还原并核验 boundaries 一致性
	t.Run("T3-19_F14_F11_WebUIControlCDPAndBoundariesConsistency", func(t *testing.T) {
		sb := NewFullSandbox(t)
		cdp := NewMockCDPServer(t)
		if err := cdp.WriteActivePortFile(sb.DesktopActivePortPath()); err != nil {
			t.Fatal(err)
		}
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		aCode, aAct, aRaw := sh.Client.I18nApply(t, map[string]any{"target_id": "antigravity"})
		if aCode != http.StatusOK || !aAct.Applied || !aAct.InstallDirUntouched {
			t.Fatalf("POST /api/v1/i18n/apply failed: code=%d act=%+v raw=%s", aCode, aAct, string(aRaw))
		}
		if len(cdp.RecordsForType("page")) == 0 || len(cdp.RecordsForType("service_worker")) != 0 {
			t.Fatalf("unexpected CDP target injection: page=%d sw=%d",
				len(cdp.RecordsForType("page")), len(cdp.RecordsForType("service_worker")))
		}
		if !t3HasHanRune(strings.Join(cdp.Scripts(), "\n")) {
			t.Fatalf("expected Chinese translation script injected via WebUI API")
		}

		beforeRev := len(cdp.Records())
		rCode, rAct, rRaw := sh.Client.I18nRevert(t, map[string]any{"target_id": "antigravity"})
		if rCode != http.StatusOK || rAct.Applied {
			t.Fatalf("POST /api/v1/i18n/revert failed: code=%d act=%+v raw=%s", rCode, rAct, string(rRaw))
		}
		recs := cdp.Records()
		if len(recs) <= beforeRev {
			t.Fatalf("expected MockCDPServer revert RPC after API revert")
		}
		var sawValidRev bool
		for _, rec := range recs[beforeRev:] {
			if rec.TargetType != "page" {
				t.Fatalf("API revert hit non-page target %q", rec.TargetType)
			}
			if t3IsValidCDPRevertRecord(rec) {
				sawValidRev = true
			}
		}
		if !sawValidRev {
			t.Fatalf("no valid revert RPC in %+v", recs[beforeRev:])
		}

		bCode, boundaries := sh.Client.I18nBoundaries(t)
		if bCode != http.StatusOK || len(boundaries.Targets) != 3 {
			t.Fatalf("GET /api/v1/i18n/boundaries failed: code=%d targets=%d", bCode, len(boundaries.Targets))
		}
		var deskB BoundaryReportDTO
		for _, b := range boundaries.Targets {
			if b.TargetID == "antigravity" {
				deskB = b
				break
			}
		}
		if deskB.ModificationLevel != "zero_install_mod" || !t3ContainsAnyFold(deskB.Mechanism+" "+strings.Join(deskB.SupportedScope, " "), "cdp", "dom") {
			t.Fatalf("desktop boundary inconsistent with CDP runtime mode: %+v", deskB)
		}
	})

	// T3-20 (F1 + F15): config init + set 与密码脱敏及源码路径/私人端口零泄漏核查
	t.Run("T3-20_F1_F15_PasswordMaskingAndSanitizedDiskConfig", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json"); r.ExitCode != 0 {
			t.Fatal(r.Stderr)
		}
		const testSecret = "test-dummy-secret-20"
		t3WriteGatewayConfig(t, sb, "127.0.0.1:0", "socks5", "127.0.0.1", 18299, "test-dummy-u20", testSecret)
		// 经 config set 更新 listen_addr 后落盘并复查脱敏
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "set", "--listen", "127.0.0.1:18298", "--json"); r.ExitCode != 0 {
			t.Fatalf("config set failed: %d %s", r.ExitCode, r.Stderr)
		}

		showRes := RunCLI(t, sb.Env(), 10*time.Second, "config", "show", "--json")
		if showRes.ExitCode != 0 {
			t.Fatalf("config show failed: %d %s", showRes.ExitCode, showRes.Stderr)
		}
		if strings.Contains(showRes.Stdout, testSecret) || strings.Contains(showRes.Stderr, testSecret) {
			t.Fatalf("config show leaked plaintext password!")
		}
		cfg := MustUnmarshalJSON[ConfigDTO](t, showRes.Stdout)
		if cfg.ListenAddr != "127.0.0.1:18298" || !cfg.Upstream.PasswordSet || cfg.Upstream.Password != "" {
			t.Fatalf("unexpected masked config DTO: %+v", cfg)
		}

		// 检查落盘 config.json 不含当前宿主机个人路径
		diskBytes, err := os.ReadFile(filepath.Join(sb.ConfigDir, "config.json"))
		if err != nil {
			t.Fatal(err)
		}
		curUser := strings.TrimSpace(os.Getenv("USERNAME"))
		if curUser != "" && len(curUser) >= 2 && strings.Contains(strings.ToLower(string(diskBytes)), `\users\`+strings.ToLower(curUser)) {
			t.Fatalf("disk config.json contains host personal user path")
		}

		// AST 核查 internal/config 与 cmd/ 不硬编码私人代理端口及真实用户路径
		forbiddenPorts := map[int]bool{
			7000 + 890:  true,
			7000 + 891:  true,
			7000 + 897:  true,
			10000 + 808: true,
			10000 + 809: true,
			10000 + 81:  true,
			20000 + 171: true,
		}
		winUserRe := regexp.MustCompile("(?i)[a-z]:[\\\\/]+users[\\\\/]+([^\\s\\\\/\"'\\x60<>()（）\\[\\]{},，。;；:：!！?？]+)")
		placeholderUsers := map[string]bool{
			"yourname": true, "your-user": true, "yourusername": true, "username": true,
			"user": true, "example": true, "administrator": true, "public": true,
			"default": true, "runneradmin": true, "admin": true, "test": true, "demo": true,
		}
		fset := token.NewFileSet()
		for _, dir := range []string{filepath.Join(repoRoot, "internal", "config"), filepath.Join(repoRoot, "cmd")} {
			if _, statErr := os.Stat(dir); os.IsNotExist(statErr) {
				continue
			}
			_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
				if walkErr != nil || d.IsDir() || !t3IsTextFileExt(path) || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
					return walkErr
				}
				raw, readErr := os.ReadFile(path)
				if readErr == nil {
					for _, m := range winUserRe.FindAllStringSubmatch(string(raw), -1) {
						if len(m) == 2 && !placeholderUsers[strings.ToLower(strings.TrimRight(m[1], "."))] {
							t.Errorf("non-placeholder user path %q in %s", m[0], path)
						}
					}
				}
				if af, parseErr := parser.ParseFile(fset, path, nil, 0); parseErr == nil {
					ast.Inspect(af, func(n ast.Node) bool {
						if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.INT {
							if v, convErr := strconv.Atoi(lit.Value); convErr == nil && forbiddenPorts[v] {
								t.Errorf("forbidden hardcoded port %d in %s", v, path)
							}
						}
						return true
					})
				}
				return nil
			})
		}
	})

	// T3-21 (F16 + F6): 多开专属上游端口分流与流量统计
	t.Run("T3-21_F16_F6_MultiProfileCustomUpstreamRoutingAndStats", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})

		upA := NewMockHTTPProxy(t, HTTPProxyOptions{})
		upB := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{
			RequireAuth: true,
			Username:    "test-dummy-pb",
			Password:    "test-dummy-pb-pass",
		})

		t3WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", upA.Host(), upA.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		// 将 StartServe 实际绑定的动态端口回写 config.json，避免独立 CLI 子进程读取到无效的 127.0.0.1:0
		t3WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", upA.Host(), upA.Port(), "", "")

		c1, _, raw1 := sh.Client.CreateProfile(t, map[string]any{
			"id":                   "prof-a",
			"name":                 "全局上游账号",
			"upstream_mode":        "global",
			"localization_enabled": false,
		})
		if c1 != http.StatusOK && c1 != http.StatusCreated {
			t.Fatalf("create prof-a failed: code=%d raw=%s", c1, string(raw1))
		}
		c2, _, raw2 := sh.Client.CreateProfile(t, map[string]any{
			"id":            "prof-b",
			"name":          "专属上游账号",
			"upstream_mode": "custom",
			"custom_upstream": map[string]any{
				"type":     "socks5",
				"host":     upB.Host(),
				"port":     upB.Port(),
				"username": "test-dummy-pb",
				"password": "test-dummy-pb-pass",
			},
			"localization_enabled": false,
		})
		if c2 != http.StatusOK && c2 != http.StatusCreated {
			t.Fatalf("create prof-b failed: code=%d raw=%s", c2, string(raw2))
		}

		pad1K := strings.Repeat("Z", 1024)
		repA := filepath.Join(sb.Root, "t3_21_a.json")
		repB := filepath.Join(sb.Root, "t3_21_b.json")

		var wg sync.WaitGroup
		var resA, resB CLIResult
		wg.Add(2)
		go func() {
			defer wg.Done()
			resA = RunCLI(t, sb.Env(), 20*time.Second,
				"launch", "--target", "agy", "--profile", "prof-a", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
				"--", "--report-file", repA,
				"--http-get", target.URLForProxy("/echo?prof=a&seq=1&pad="+pad1K),
				"--http-get", target.URLForProxy("/echo?prof=a&seq=2&pad="+pad1K),
				"--ca-file", caFile,
			)
		}()
		go func() {
			defer wg.Done()
			// prof-b 为 custom 上游模式：禁止传入全局网关 --proxy-addr，由独立 launch --wait 托管临时专属本地网关走 upB
			resB = RunCLI(t, sb.Env(), 20*time.Second,
				"launch", "--target", "agy", "--profile", "prof-b", "--wait",
				"--", "--report-file", repB,
				"--http-get", target.URLForProxy("/echo?prof=b&seq=1&pad="+pad1K),
				"--http-get", target.URLForProxy("/echo?prof=b&seq=2&pad="+pad1K),
				"--ca-file", caFile,
			)
		}()
		wg.Wait()

		if resA.ExitCode != 0 {
			t.Fatalf("prof-a launch failed: %d stdout=%s stderr=%s", resA.ExitCode, resA.Stdout, resA.Stderr)
		}
		if resB.ExitCode != 0 {
			t.Fatalf("prof-b launch failed: %d stdout=%s stderr=%s", resB.ExitCode, resB.Stdout, resB.Stderr)
		}

		for _, rp := range []string{repA, repB} {
			rep := t3ReadStubReportFile(t, rp)
			if rep.Error != "" {
				t.Fatalf("profile %s stub error: %s", rp, rep.Error)
			}
			if len(rep.HTTPResults) != 2 || rep.HTTPResults[0].StatusCode != http.StatusOK || rep.HTTPResults[1].StatusCode != http.StatusOK {
				t.Fatalf("profile %s HTTP failed: %+v", rp, rep.HTTPResults)
			}
		}

		if upA.HitCount() != 2 || upB.HitCount() != 2 || upB.AuthSuccessCount() < 2 {
			t.Fatalf("expected upA=2, upB=2 (auth>=2), got upA=%d upB=%d auth=%d",
				upA.HitCount(), upB.HitCount(), upB.AuthSuccessCount())
		}
		hits := target.Hits()
		t3AssertAllTargetHitsByQueryInEgress(t, hits, "prof=a", upA.EgressAddrs())
		t3AssertAllTargetHitsByQueryInEgress(t, hits, "prof=b", upB.EgressAddrs())

		// 主网关 sh 仅承载 prof-a（global）流量（prof-b 使用专属本地网关直连 upB，不经主网关），
		// 因此主网关统计反映 prof-a（TotalConns >= 2 && SuccessConns >= 2），
		// 配合上方 upA 命中 == 2、upB 命中 == 2 且 AuthSuccessCount >= 2，确认两条链路互不串流。
		sCode, stats := sh.Client.ProxyStats(t)
		if sCode != http.StatusOK || stats.TotalConns < 2 || stats.SuccessConns < 2 || stats.BytesSent <= 0 || stats.BytesRecv <= 0 {
			t.Fatalf("unexpected ProxyStats after dual-profile traffic: code=%d stats=%+v", sCode, stats)
		}
	})

	// T3-22 (F16 + F11/F12): 多开独立 CDP 与 IDE 汉化继承
	t.Run("T3-22_F16_F11_F12_MultiProfileIndependentCDPLocaleAndIDEInheritance", func(t *testing.T) {
		sb := NewFullSandbox(t)

		// 1. 桌面双开独立 CDP
		for _, id := range []string{"d1", "d2"} {
			r := RunCLI(t, sb.Env(), 10*time.Second,
				"profile", "create", "--id", id, "--name", "桌面-"+id, "--upstream-mode", "global", "--localization", "--json")
			if r.ExitCode != 0 {
				t.Fatalf("profile create %s failed: %d %s", id, r.ExitCode, r.Stderr)
			}
		}

		r1 := filepath.Join(sb.Root, "t3_22_d1_ready.json")
		r2 := filepath.Join(sb.Root, "t3_22_d2_ready.json")
		rep1Path := filepath.Join(sb.Root, "t3_22_d1_rep.json")
		rep2Path := filepath.Join(sb.Root, "t3_22_d2_rep.json")

		bin := ensureProxyBin(t)
		p1 := StartManagedProcess(t, bin, sb.Env(),
			"launch", "--target", "antigravity", "--profile", "d1", "--proxy-addr", "127.0.0.1:18194", "--cdp-port", "0", "--wait",
			"--", "--cdp-serve", "--ready-file", r1, "--report-file", rep1Path, "--sleep", "15s",
		)
		defer p1.KillAndWait()
		p2 := StartManagedProcess(t, bin, sb.Env(),
			"launch", "--target", "antigravity", "--profile", "d2", "--proxy-addr", "127.0.0.1:18194", "--cdp-port", "0", "--wait",
			"--", "--cdp-serve", "--ready-file", r2, "--report-file", rep2Path, "--sleep", "15s",
		)
		defer p2.KillAndWait()

		_ = t3WaitStubReady(t, r1, 15*time.Second)
		_ = t3WaitStubReady(t, r2, 15*time.Second)
		port1 := t3WaitActivePortFile(t, sb.ProfileDesktopActivePortPath("d1"), 12*time.Second)
		port2 := t3WaitActivePortFile(t, sb.ProfileDesktopActivePortPath("d2"), 12*time.Second)
		if port1 <= 0 || port2 <= 0 || port1 == port2 {
			t.Fatalf("expected two distinct positive CDP ports, got port1=%d port2=%d", port1, port2)
		}

		for _, port := range []int{port1, port2} {
			ap := RunCLI(t, sb.Env(), 10*time.Second,
				"i18n", "apply", "--target", "antigravity", "--cdp-port", strconv.Itoa(port), "--json")
			if ap.ExitCode != 0 {
				t.Fatalf("i18n apply on cdp port %d failed: %d %s", port, ap.ExitCode, ap.Stderr)
			}
			act := MustUnmarshalJSON[I18nActionDTO](t, ap.Stdout)
			if !act.Applied {
				t.Fatalf("expected Applied=true on port %d, got %+v", port, act)
			}
		}

		if err := p1.Wait(20 * time.Second); err != nil {
			t.Fatalf("wait d1 exit: %v", err)
		}
		if err := p2.Wait(20 * time.Second); err != nil {
			t.Fatalf("wait d2 exit: %v", err)
		}

		for idx, rp := range []string{rep1Path, rep2Path} {
			rep := t3WaitStubReportFile(t, rp, 3*time.Second)
			var pageScripts []string
			for _, capRec := range rep.CDPCaptures {
				if capRec.TargetType != "page" {
					t.Fatalf("desktop[%d] injected non-page target %q", idx+1, capRec.TargetType)
				}
				if capRec.ScriptText != "" {
					pageScripts = append(pageScripts, capRec.ScriptText)
				}
			}
			if len(pageScripts) == 0 || !t3HasHanRune(strings.Join(pageScripts, "\n")) {
				t.Fatalf("desktop[%d] missing Chinese CDP script in %+v", idx+1, rep.CDPCaptures)
			}
		}

		// 2. IDE 双开汉化继承与扩展共享
		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
			t.Fatalf("host ide i18n apply failed: %d %s", r.ExitCode, r.Stderr)
		}
		sb.EnsureHostIDEExtensionSentinel(t, "test-langpack-shared", "sentinel.txt", "shared-ext")

		for _, id := range []string{"i1", "i2"} {
			r := RunCLI(t, sb.Env(), 10*time.Second,
				"profile", "create", "--id", id, "--name", "IDE-"+id, "--upstream-mode", "global", "--localization", "--json")
			if r.ExitCode != 0 {
				t.Fatalf("profile create %s failed: %d %s", id, r.ExitCode, r.Stderr)
			}
		}

		ideRep1 := filepath.Join(sb.Root, "t3_22_i1.json")
		ideRep2 := filepath.Join(sb.Root, "t3_22_i2.json")
		var wg sync.WaitGroup
		var ideRes1, ideRes2 CLIResult
		wg.Add(2)
		go func() {
			defer wg.Done()
			ideRes1 = RunCLI(t, sb.Env(), 15*time.Second,
				"launch", "--target", "antigravity_ide", "--profile", "i1", "--proxy-addr", "127.0.0.1:18194", "--wait",
				"--", "--report-file", ideRep1, "--profile-token-check", "--profile-token-write", "test-dummy-ide-1",
			)
		}()
		go func() {
			defer wg.Done()
			ideRes2 = RunCLI(t, sb.Env(), 15*time.Second,
				"launch", "--target", "antigravity_ide", "--profile", "i2", "--proxy-addr", "127.0.0.1:18194", "--wait",
				"--", "--report-file", ideRep2, "--profile-token-check", "--profile-token-write", "test-dummy-ide-2",
			)
		}()
		wg.Wait()
		if ideRes1.ExitCode != 0 || ideRes2.ExitCode != 0 {
			t.Fatalf("IDE dual launch failed: i1=%d(%s) i2=%d(%s)", ideRes1.ExitCode, ideRes1.Stderr, ideRes2.ExitCode, ideRes2.Stderr)
		}

		expectedCLIHash := FileSHA256(t, sb.CLIExe)
		for _, pair := range []struct {
			id      string
			repPath string
			tok     string
		}{
			{id: "i1", repPath: ideRep1, tok: "test-dummy-ide-1"},
			{id: "i2", repPath: ideRep2, tok: "test-dummy-ide-2"},
		} {
			rep := t3ReadStubReportFile(t, pair.repPath)
			if rep.ProfileCheck == nil || !rep.ProfileCheck.ForceFileTokenStorage || !rep.ProfileCheck.TokenFileWritten {
				t.Fatalf("IDE %s profile check invalid: %+v", pair.id, rep.ProfileCheck)
			}
			if rep.ProfileCheck.TokenFileContent != pair.tok {
				t.Fatalf("IDE %s token=%q, want %q", pair.id, rep.ProfileCheck.TokenFileContent, pair.tok)
			}
			if !rep.ProfileCheck.PrelinkedCLIExists || rep.ProfileCheck.PrelinkedCLISHA256 != expectedCLIHash {
				t.Fatalf("IDE %s prelinked agy.exe mismatch: %+v wantSHA=%s", pair.id, rep.ProfileCheck, expectedCLIHash)
			}
			if !t3ContainsFoldSubstr(rep.Args, "--user-data-dir="+sb.ProfileIDEDataDir(pair.id)) {
				t.Fatalf("IDE %s missing isolated --user-data-dir: %v", pair.id, rep.Args)
			}
			if !t3ContainsFoldSubstr(rep.Args, "--extensions-dir="+sb.IDEUserExtensionsDir()) {
				t.Fatalf("IDE %s missing shared --extensions-dir: %v", pair.id, rep.Args)
			}
			var argvMap map[string]any
			if err := json.Unmarshal([]byte(rep.ProfileCheck.IDEArgvContent), &argvMap); err != nil || argvMap["locale"] != "zh-cn" {
				t.Fatalf("IDE %s argv.json missing locale zh-cn: %q err=%v", pair.id, rep.ProfileCheck.IDEArgvContent, err)
			}
		}
	})

	// T3-23 (F16 + F4): 多开全流程三端运行+预链接+汉化+删 Profile -> integrity verify + FileSHA256 100% 不变
	t.Run("T3-23_F16_F4_MultiProfileFullLifecycleAndSHA256Integrity", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
			t.Fatalf("host i18n apply failed: %d %s", r.ExitCode, r.Stderr)
		}

		tracked := []string{
			sb.DesktopExe,
			sb.DesktopAsar,
			sb.LangSrvExe,
			sb.IDEExe,
			sb.CLIExe,
			sb.CLIVersionLog,
		}
		beforeSHA := make(map[string]string, len(tracked))
		for _, p := range tracked {
			beforeSHA[p] = FileSHA256(t, p)
		}

		basePath := filepath.Join(sb.Root, "t3_23_base.json")
		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json"); r.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}

		t3WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		for _, id := range []string{"p-life-1", "p-life-2"} {
			r := RunCLI(t, sb.Env(), 10*time.Second,
				"profile", "create", "--id", id, "--name", "全周期-"+id, "--upstream-mode", "global", "--localization", "--json")
			if r.ExitCode != 0 {
				t.Fatalf("profile create %s failed: %d %s", id, r.ExitCode, r.Stderr)
			}
		}

		var wg sync.WaitGroup
		type launchSpec struct {
			target  string
			profile string
			tok     string
			repPath string
		}
		specs := []launchSpec{
			// 同一 Profile 下仅让 agy CLI 桩执行 --profile-token-write，桌面/IDE 桩仅传 --profile-token-check 只读检查，
			// 避免双进程并发 os.Rename 同一 token 文件路径产生 Windows 文件锁争用。
			{target: "antigravity", profile: "p-life-1", tok: "", repPath: filepath.Join(sb.Root, "t3_23_1d.json")},
			{target: "antigravity_ide", profile: "p-life-2", tok: "", repPath: filepath.Join(sb.Root, "t3_23_2i.json")},
			{target: "agy", profile: "p-life-1", tok: "test-dummy-life-1c", repPath: filepath.Join(sb.Root, "t3_23_1c.json")},
			{target: "agy", profile: "p-life-2", tok: "test-dummy-life-2c", repPath: filepath.Join(sb.Root, "t3_23_2c.json")},
		}
		results := make([]CLIResult, len(specs))
		for i, sp := range specs {
			idx := i
			spec := sp
			wg.Add(1)
			go func() {
				defer wg.Done()
				args := []string{
					"launch", "--target", spec.target, "--profile", spec.profile, "--proxy-addr", sh.Ready.ListenAddr, "--wait",
					"--", "--report-file", spec.repPath, "--profile-token-check",
				}
				if spec.tok != "" {
					args = append(args, "--profile-token-write", spec.tok)
				}
				args = append(args, "--http-get", target.URLForProxy("/ping?life="+spec.profile+"_"+spec.target), "--ca-file", caFile)
				results[idx] = RunCLI(t, sb.Env(), 20*time.Second, args...)
			}()
		}
		wg.Wait()

		for i, res := range results {
			if res.ExitCode != 0 {
				t.Fatalf("launch %s(%s) failed: %d stdout=%s stderr=%s",
					specs[i].target, specs[i].profile, res.ExitCode, res.Stdout, res.Stderr)
			}
			rep := t3ReadStubReportFile(t, specs[i].repPath)
			if rep.Error != "" {
				t.Fatalf("stub report error for %s(%s): %s", specs[i].target, specs[i].profile, rep.Error)
			}
			if rep.ProfileCheck == nil || !rep.ProfileCheck.ForceFileTokenStorage {
				t.Fatalf("profile check missing ForceFileTokenStorage for %s(%s): %+v", specs[i].target, specs[i].profile, rep.ProfileCheck)
			}
			if specs[i].tok != "" && (!rep.ProfileCheck.TokenFileWritten || rep.ProfileCheck.TokenFileContent != specs[i].tok) {
				t.Fatalf("expected written token %q for %s(%s), got %+v", specs[i].tok, specs[i].target, specs[i].profile, rep.ProfileCheck)
			}
			if len(rep.HTTPResults) != 1 || rep.HTTPResults[0].StatusCode != http.StatusOK {
				t.Fatalf("HTTP failed for %s(%s): %+v", specs[i].target, specs[i].profile, rep.HTTPResults)
			}
		}

		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
		if _, err := os.Stat(sb.HostTokenPath()); !os.IsNotExist(err) {
			t.Fatalf("host token file unexpectedly created at %s", sb.HostTokenPath())
		}

		// 删除 p-life-1，验证不影响安装目录完整性
		if del := RunCLI(t, sb.Env(), 10*time.Second, "profile", "delete", "--id", "p-life-1", "--json"); del.ExitCode != 0 {
			t.Fatalf("profile delete p-life-1 failed: %d %s", del.ExitCode, del.Stderr)
		}
		if _, err := os.Stat(sb.ProfileDir("p-life-1")); !os.IsNotExist(err) {
			t.Fatalf("p-life-1 dir still exists after delete")
		}

		verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
		if verRes.ExitCode != 0 {
			t.Fatalf("integrity verify failed: %d %s", verRes.ExitCode, verRes.Stderr)
		}
		vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout)
		if !vr.AllIntact {
			t.Fatalf("expected AllIntact=true after multi-profile lifecycle, got %+v", vr)
		}
		for _, p := range tracked {
			if got := FileSHA256(t, p); got != beforeSHA[p] {
				t.Fatalf("file %s SHA-256 mutated: before=%s after=%s", p, beforeSHA[p], got)
			}
		}
	})

	// T3-24 (F16 + F14): WebUI Profile API CRUD、启动与 CSRF/Token 防护闭环
	t.Run("T3-24_F16_F14_WebUIProfileCRUDLaunchAndCSRF", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t3WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		// 1. 无 Token / 错误 Token / 跨站 Origin 拦截验证
		for _, tokOpt := range []WebUIReqOption{WithToken(""), WithToken("wrong-t3-token")} {
			cGet, _, _ := sh.Client.Do(t, http.MethodGet, "/api/v1/profiles", nil, tokOpt)
			if cGet != http.StatusUnauthorized && cGet != http.StatusForbidden {
				t.Fatalf("expected 401/403 on GET /api/v1/profiles with bad token, got %d", cGet)
			}
			cPost, _, _ := sh.Client.CreateProfile(t, map[string]any{"id": "x", "name": "x"}, tokOpt)
			if cPost != http.StatusUnauthorized && cPost != http.StatusForbidden {
				t.Fatalf("expected 401/403 on POST /api/v1/profiles with bad token, got %d", cPost)
			}
			cDel, _ := sh.Client.DeleteProfile(t, "x", tokOpt)
			if cDel != http.StatusUnauthorized && cDel != http.StatusForbidden {
				t.Fatalf("expected 401/403 on DELETE /api/v1/profiles/x with bad token, got %d", cDel)
			}
		}

		for _, badOrigin := range []string{"https://evil.example.com", "null"} {
			cPost, _, _ := sh.Client.CreateProfile(t, map[string]any{"id": "x", "name": "x"}, WithOrigin(badOrigin))
			if cPost != http.StatusForbidden {
				t.Fatalf("expected 403 CSRF block on POST /api/v1/profiles Origin=%q, got %d", badOrigin, cPost)
			}
			cDel, _ := sh.Client.DeleteProfile(t, "x", WithOrigin(badOrigin))
			if cDel != http.StatusForbidden {
				t.Fatalf("expected 403 CSRF block on DELETE /api/v1/profiles/x Origin=%q, got %d", badOrigin, cDel)
			}
		}
		if _, err := os.Stat(sb.ProfileDir("x")); !os.IsNotExist(err) {
			t.Fatalf("blocked CSRF request unexpectedly created profile x")
		}

		// 2. 合法 CreateProfile -> ListProfiles -> Launch(profile_id) -> DeleteProfile -> ListProfiles
		cCode, created, cRaw := sh.Client.CreateProfile(t, map[string]any{
			"id":                   "web-p1",
			"name":                 "WebUI测试账号",
			"note":                 "test-note",
			"upstream_mode":        "global",
			"localization_enabled": true,
		})
		if (cCode != http.StatusOK && cCode != http.StatusCreated) || created.ID != "web-p1" {
			t.Fatalf("CreateProfile failed: code=%d dto=%+v raw=%s", cCode, created, string(cRaw))
		}

		lCode, list1, lRaw := sh.Client.ListProfiles(t)
		if lCode != http.StatusOK || len(list1) != 1 || list1[0].ID != "web-p1" {
			t.Fatalf("ListProfiles mismatch: code=%d list=%+v raw=%s", lCode, list1, string(lRaw))
		}

		repPath := filepath.Join(sb.Root, "t3_24_web_launch.json")
		launchCode, lr, launchRaw := sh.Client.Launch(t, map[string]any{
			"target_id":  "agy",
			"profile_id": "web-p1",
			"args": []string{
				"--report-file", repPath,
				"--profile-token-check",
				"--profile-token-write", "test-dummy-web-tok",
				"--http-get", target.URLForProxy("/ping?via=webui_p"),
				"--ca-file", caFile,
			},
		})
		if launchCode != http.StatusOK || lr.TargetID != "agy" || lr.PID <= 0 {
			t.Fatalf("POST /api/v1/launch with profile_id failed: code=%d dto=%+v raw=%s", launchCode, lr, string(launchRaw))
		}

		rep := t3WaitStubReportFile(t, repPath, 10*time.Second)
		if rep.ProfileCheck == nil || !rep.ProfileCheck.ForceFileTokenStorage || rep.ProfileCheck.TokenFileContent != "test-dummy-web-tok" {
			t.Fatalf("WebUI profile launch isolation failed: %+v", rep.ProfileCheck)
		}
		if len(rep.HTTPResults) != 1 || rep.HTTPResults[0].StatusCode != http.StatusOK {
			t.Fatalf("WebUI profile launch HTTP failed: %+v", rep.HTTPResults)
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())

		// 等待短寿命桩进程彻底释放文件句柄后再删除 Profile
		var dCode int
		var dRaw []byte
		delDeadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(delDeadline) {
			dCode, dRaw = sh.Client.DeleteProfile(t, "web-p1")
			if dCode == http.StatusOK || dCode == http.StatusNoContent {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if dCode != http.StatusOK && dCode != http.StatusNoContent {
			t.Fatalf("DeleteProfile failed: code=%d raw=%s", dCode, string(dRaw))
		}

		lCode2, list2, _ := sh.Client.ListProfiles(t)
		if lCode2 != http.StatusOK || len(list2) != 0 {
			t.Fatalf("expected empty profile list after delete, got code=%d list=%+v", lCode2, list2)
		}
		if _, err := os.Stat(sb.ProfileDir("web-p1")); !os.IsNotExist(err) {
			t.Fatalf("profile dir web-p1 still exists after API delete")
		}
	})
}
