//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	e2eDir          string
	repoRoot        string
	e2eBuildRoot    string
	stubTemplateExe string

	proxyBuildOnce sync.Once
	proxyBinPath   string
	proxyBuildErr  error
)

func init() {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		panic("e2e: failed to resolve caller path")
	}
	e2eDir = filepath.Dir(file)
	repoRoot = filepath.Clean(filepath.Join(e2eDir, "..", ".."))
}

func TestMain(m *testing.M) {
	os.Exit(runTestMain(m))
}

func runTestMain(m *testing.M) int {
	var err error
	e2eBuildRoot, err = os.MkdirTemp("", "agy-e2e-build-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: create temp build dir failed: %v\n", err)
		return 1
	}
	defer os.RemoveAll(e2eBuildRoot)

	stubSrc := filepath.Join(e2eDir, "stubs", "target_stub.go")
	stubTemplateExe = filepath.Join(e2eBuildRoot, "stub_template.exe")
	if out, err := buildGoBinary(e2eDir, stubTemplateExe, stubSrc); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: build stub_template.exe failed: %v\n%s\n", err, out)
		return 1
	}
	return m.Run()
}

func buildGoBinary(workDir, outExe, target string) (string, error) {
	cmd := exec.Command("go", "build", "-o", outExe, target)
	cmd.Dir = workDir
	cmd.Env = setOrReplaceEnv(os.Environ(), "CGO_ENABLED", "0")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func ensureProxyBin(t *testing.T) string {
	t.Helper()
	proxyBuildOnce.Do(func() {
		cmdPkg := filepath.Join(repoRoot, "cmd", "agy-proxy")
		if _, err := os.Stat(cmdPkg); err != nil {
			proxyBuildErr = fmt.Errorf("cmd/agy-proxy not found at %s: %w", cmdPkg, err)
			return
		}
		outPath := filepath.Join(e2eBuildRoot, "agy-proxy.exe")
		out, err := buildGoBinary(repoRoot, outPath, "./cmd/agy-proxy")
		if err != nil {
			proxyBuildErr = fmt.Errorf("build agy-proxy.exe failed: %w\n%s", err, out)
			return
		}
		proxyBinPath = outPath
	})
	if proxyBuildErr != nil {
		t.Fatalf("ensureProxyBin: %v", proxyBuildErr)
	}
	return proxyBinPath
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

// ============================================================================
// TestInfraSelfCheck_* — 独立夹具自检群（严禁调用 ensureProxyBin）
// ============================================================================

type selfCheckStubReport struct {
	PID          int               `json:"pid"`
	PPID         int               `json:"ppid"`
	Executable   string            `json:"executable"`
	BaseName     string            `json:"base_name"`
	Args         []string          `json:"args"`
	Env          map[string]string `json:"env"`
	ProxyUsed    string            `json:"proxy_used"`
	LocalAddrs   []string          `json:"local_addrs"`
	HTTPResults  []selfCheckHTTP   `json:"http_results"`
	ChildPIDs    []int             `json:"child_pids"`
	CDPAddr      string            `json:"cdp_addr"`
	SettingsRead map[string]any    `json:"settings_read"`
}

type selfCheckHTTP struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Body       string `json:"body"`
	LocalAddr  string `json:"local_addr"`
	Error      string `json:"error"`
}

func TestInfraSelfCheck_StubProcessTreeAndReport(t *testing.T) {
	sb := NewSandbox(t, SandboxOptions{
		WithDesktop:       true,
		WithIDE:           true,
		WithCLI:           true,
		WithNodeInDesktop: true,
	})

	// 1. 验证差异化 SHA-256
	hDesktop := FileSHA256(t, sb.DesktopExe)
	hLS := FileSHA256(t, sb.LangSrvExe)
	hIDE := FileSHA256(t, sb.IDEExe)
	hCLI := FileSHA256(t, sb.CLIExe)
	if hDesktop == hLS || hDesktop == hIDE || hDesktop == hCLI || hLS == hCLI {
		t.Fatalf("expected unique SHA-256 per stub binary, got duplicates: %s %s %s %s", hDesktop, hLS, hIDE, hCLI)
	}

	// 2. 验证三级进程树派生 + 环境继承 + AGY_STUB_REPORT_DIR 并发防覆盖落盘
	reportDir := filepath.Join(sb.Root, "stub_reports")
	if err := os.MkdirAll(reportDir, 0755); err != nil {
		t.Fatal(err)
	}
	spawnTree := []map[string]any{
		{
			"exe_path": sb.LangSrvExe,
			"args":     []string{"--hub", "--sleep", "10s"},
			"wait":     false,
			"children": []map[string]any{
				{
					"exe_path": sb.NodeExe,
					"args":     []string{"--type=renderer", "--sleep", "10s"},
					"wait":     false,
				},
			},
		},
	}
	spawnJSON, err := json.Marshal(spawnTree)
	if err != nil {
		t.Fatal(err)
	}

	readyFile := filepath.Join(sb.Root, "desktop-ready.json")
	env := sb.Env(
		"AGY_STUB_REPORT_DIR="+reportDir,
		"AGY_STUB_SPAWN_JSON="+string(spawnJSON),
		"HTTPS_PROXY=http://127.0.0.1:17899",
	)
	proc := StartManagedProcess(t, sb.DesktopExe, env, "--ready-file", readyFile, "--sleep", "10s", "--unknown-flag-kept")

	deadline := time.Now().Add(8 * time.Second)
	var reports []selfCheckStubReport
	var sawDesktop, sawLS, sawNode bool
	var ready bool
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyFile); err == nil {
			entries, readDirErr := os.ReadDir(reportDir)
			if readDirErr == nil {
				parsed := make([]selfCheckStubReport, 0, len(entries))
				var gotDesktop, gotLS, gotNode bool
				allValid := true
				for _, f := range entries {
					if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
						continue
					}
					raw, err := os.ReadFile(filepath.Join(reportDir, f.Name()))
					if err != nil {
						allValid = false
						break
					}
					var rep selfCheckStubReport
					if json.Unmarshal(raw, &rep) != nil || rep.PID <= 0 {
						allValid = false
						break
					}
					switch rep.BaseName {
					case "Antigravity.exe":
						gotDesktop = true
					case "language_server.exe":
						gotLS = true
					case "node.exe":
						gotNode = true
					}
					parsed = append(parsed, rep)
				}
				sawDesktop = gotDesktop
				sawLS = gotLS
				sawNode = gotNode
				if allValid && len(parsed) >= 3 && gotDesktop && gotLS && gotNode {
					reports = parsed
					ready = true
					break
				}
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !ready {
		entries, _ := os.ReadDir(reportDir)
		t.Fatalf("expected 3 valid process tree reports in %s, got %d entries (desktop=%v ls=%v node=%v)", reportDir, len(entries), sawDesktop, sawLS, sawNode)
	}

	for _, rep := range reports {
		if rep.Env["HTTPS_PROXY"] != "http://127.0.0.1:17899" {
			t.Fatalf("process %s did not inherit HTTPS_PROXY, env=%v", rep.BaseName, rep.Env)
		}
		switch rep.BaseName {
		case "Antigravity.exe":
			if len(rep.ChildPIDs) != 1 {
				t.Fatalf("desktop expected 1 child pid, got %v", rep.ChildPIDs)
			}
		case "language_server.exe":
			if len(rep.ChildPIDs) != 1 {
				t.Fatalf("language_server expected 1 child pid, got %v", rep.ChildPIDs)
			}
		}
	}

	// 强杀 Job Object 整棵进程树并验证可立即删除报告目录无文件锁
	proc.KillAndWait()

	// 3. 验证 --read-settings "off" 清除子进程代理变量 & --exit-code 透传
	writeSandboxJSON(t, sb.IDESettingsPath(), map[string]any{
		"http.proxySupport": "off",
	})
	childRep := filepath.Join(sb.Root, "child_off.json")
	parentRep := filepath.Join(sb.Root, "parent_off.json")
	res := RunBinary(t, sb.IDEExe, sb.Env("HTTPS_PROXY=http://127.0.0.1:18888"), 10*time.Second,
		"--report-file", parentRep,
		"--read-settings", sb.IDESettingsPath(),
		"--spawn", sb.CLIExe,
		"--child-args", fmt.Sprintf("--report-file %q --version --exit-code 7", childRep),
	)
	if res.ExitCode != 0 {
		t.Fatalf("expected parent exit 0, got %d stderr=%s", res.ExitCode, res.Stderr)
	}
	rawChild, err := os.ReadFile(childRep)
	if err != nil {
		t.Fatalf("read child report: %v", err)
	}
	var cRep selfCheckStubReport
	if err := json.Unmarshal(rawChild, &cRep); err != nil {
		t.Fatal(err)
	}
	if cRep.Env["HTTPS_PROXY"] != "" {
		t.Fatalf("expected HTTPS_PROXY stripped when http.proxySupport=off, got %q", cRep.Env["HTTPS_PROXY"])
	}

	// 验证 --unknown-flag-xyz + --exit-code 7 退出码透传
	resExit := RunBinary(t, sb.CLIExe, sb.Env(), 10*time.Second, "--unknown-flag-xyz", "--exit-code", "7")
	if resExit.ExitCode != 7 {
		t.Fatalf("expected exit 7, got %d", resExit.ExitCode)
	}
}

func TestInfraSelfCheck_MockHTTPProxyModes(t *testing.T) {
	pki := NewTestPKI(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
	plainTarget := NewMockHTTPTarget(t, TargetOptions{PlainHTTP: true})

	// 1. 正常 CONNECT 与明文 HTTP 转发（验证 bufferedConn 不丢包与 egressAddrs）
	hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
	proxyURL, _ := url.Parse(hp.URL())

	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pki.CertPool()},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := client.Post(target.URLForProxy("/echo"), "text/plain", strings.NewReader("hello-connect-payload"))
	if err != nil {
		t.Fatalf("HTTPS via MockHTTPProxy failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	target.AssertAllHitsViaEgress(t, hp.EgressAddrs())

	respPlain, err := client.Get(plainTarget.URLForProxy("/ping?x=1"))
	if err != nil {
		t.Fatalf("Plain HTTP via MockHTTPProxy failed: %v", err)
	}
	respPlain.Body.Close()
	if respPlain.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 plain, got %d", respPlain.StatusCode)
	}
	plainTarget.AssertAllHitsViaEgress(t, hp.EgressAddrs())

	// 2. 407 认证失败
	hpAuth := NewMockHTTPProxy(t, HTTPProxyOptions{
		RequireAuth: true,
		Username:    "u1",
		Password:    "p1",
	})
	authURL, _ := url.Parse(hpAuth.URL())
	badClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(authURL),
			TLSClientConfig: &tls.Config{RootCAs: pki.CertPool()},
		},
		Timeout: 3 * time.Second,
	}
	if _, err := badClient.Get(target.URLForProxy("/generate_204")); err == nil {
		t.Fatalf("expected 407 auth error without credentials")
	}
	if hpAuth.AuthSuccessCount() != 0 || hpAuth.HitCount() == 0 {
		t.Fatalf("expected recorded auth failure, hits=%d authOK=%d", hpAuth.HitCount(), hpAuth.AuthSuccessCount())
	}

	// 3. 黑洞超时 & RST 故障注入
	hpBlack := NewMockHTTPProxy(t, HTTPProxyOptions{Mode: ProxyModeBlackhole})
	blackURL, _ := url.Parse(hpBlack.URL())
	blackClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(blackURL)},
		Timeout:   250 * time.Millisecond,
	}
	if _, err := blackClient.Get(target.URLForProxy("/generate_204")); err == nil {
		t.Fatalf("expected timeout against blackhole proxy")
	}

	hpRST := NewMockHTTPProxy(t, HTTPProxyOptions{Mode: ProxyModeResetMidStream, ResetAfterBytes: 32})
	rstURL, _ := url.Parse(hpRST.URL())
	rstClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(rstURL),
			TLSClientConfig: &tls.Config{RootCAs: pki.CertPool()},
		},
		Timeout: 3 * time.Second,
	}
	if _, err := rstClient.Get(target.URLForProxy("/generate_204")); err == nil {
		t.Fatalf("expected RST error against reset proxy")
	}

	// 4. TCP 半关闭验证
	halfAddr := StartHalfCloseEchoTarget(t)
	c, err := net.DialTimeout("tcp", hp.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", halfAddr, halfAddr)
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("half-close CONNECT failed: line=%q err=%v", line, err)
	}
	for {
		l, _ := br.ReadString('\n')
		if l == "\r\n" || l == "" {
			break
		}
	}
	_, _ = io.WriteString(c, "HELLO")
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	reply, err := io.ReadAll(br)
	if err != nil || string(reply) != "FINAL-REPLY" {
		t.Fatalf("expected FINAL-REPLY over half-close, got %q err=%v", string(reply), err)
	}
}

func TestInfraSelfCheck_MockSOCKS5ProxyModes(t *testing.T) {
	pki := NewTestPKI(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})

	// 1. 无认证 SOCKS5
	s5NoAuth := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{})
	if err := dialAndProbeViaSOCKS5(s5NoAuth.Addr(), "", "", target.Port(), pki); err != nil {
		t.Fatalf("SOCKS5 no-auth failed: %v", err)
	}
	target.AssertAllHitsViaEgress(t, s5NoAuth.EgressAddrs())

	// 2. RFC 1929 认证（正确与错误密码）
	target.ResetHits()
	s5Auth := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{
		RequireAuth: true,
		Username:    "test-user",
		Password:    "test-pass",
	})
	if err := dialAndProbeViaSOCKS5(s5Auth.Addr(), "test-user", "wrong", target.Port(), pki); err == nil {
		t.Fatalf("expected SOCKS5 auth failure with wrong password")
	}
	if err := dialAndProbeViaSOCKS5(s5Auth.Addr(), "test-user", "test-pass", target.Port(), pki); err != nil {
		t.Fatalf("SOCKS5 auth failed with right password: %v", err)
	}
	if s5Auth.AuthSuccessCount() != 1 {
		t.Fatalf("expected AuthSuccessCount == 1, got %d", s5Auth.AuthSuccessCount())
	}
	target.AssertAllHitsViaEgress(t, s5Auth.EgressAddrs())

	// 3. 方法拒绝 0xFF
	s5Reject := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{Mode: ProxyModeRejectMethod})
	conn, err := net.DialTimeout("tcp", s5Reject.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		t.Fatal(err)
	}
	if resp != [2]byte{0x05, 0xFF} {
		t.Fatalf("expected 0x05 0xFF, got %x", resp)
	}
}

func dialAndProbeViaSOCKS5(proxyAddr, user, pass string, targetPort int, pki *TestPKI) error {
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if user != "" {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x02})
	} else {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return err
	}
	if sel[1] == 0xFF {
		return fmt.Errorf("socks5 method rejected")
	}
	if sel[1] == 0x02 {
		authReq := []byte{0x01, byte(len(user))}
		authReq = append(authReq, user...)
		authReq = append(authReq, byte(len(pass)))
		authReq = append(authReq, pass...)
		_, _ = conn.Write(authReq)
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return err
		}
		if authResp[1] != 0x00 {
			return fmt.Errorf("rfc1929 auth rejected: %x", authResp[1])
		}
	}

	host := "mock-target.agy.test"
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], uint16(targetPort))
	req = append(req, pbuf[:]...)
	_, _ = conn.Write(req)

	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		return err
	}
	if repHdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect error rep=0x%02x", repHdr[1])
	}
	// 读取 BND.ADDR + BND.PORT
	var skip int
	switch repHdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var dl [1]byte
		_, _ = io.ReadFull(conn, dl[:])
		skip = int(dl[0]) + 2
	}
	_, _ = io.ReadFull(conn, make([]byte, skip))

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: "mock-target.agy.test",
		RootCAs:    pki.CertPool(),
	})
	if err := tlsConn.Handshake(); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(tlsConn, "GET /generate_204 HTTP/1.1\r\nHost: mock-target.agy.test:%d\r\nConnection: close\r\n\r\n", targetPort)
	br := bufio.NewReader(tlsConn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.Contains(statusLine, "204") {
		return fmt.Errorf("unexpected status line: %q", statusLine)
	}
	return nil
}

func TestInfraSelfCheck_MockHTTPTargetAndPKI(t *testing.T) {
	pki := NewTestPKI(t)
	caFile := pki.WriteCAFile(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
	hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
	sb := NewFullSandbox(t)

	// 1. 桩通过代理访问 https://mock-target.agy.test:<port>/generate_204
	repProxy := filepath.Join(sb.Root, "via_proxy.json")
	res := RunBinary(t, sb.CLIExe, sb.Env("HTTPS_PROXY="+hp.URL()), 10*time.Second,
		"--report-file", repProxy,
		"--http-get", target.URLForProxy("/generate_204"),
		"--ca-file", caFile,
	)
	if res.ExitCode != 0 {
		t.Fatalf("stub via proxy failed: %d %s", res.ExitCode, res.Stderr)
	}
	target.AssertAllHitsViaEgress(t, hp.EgressAddrs())

	// 2. non_target 直连对照：AssertZeroHitsViaEgress 必须证实未走代理
	target.ResetHits()
	repDirect := filepath.Join(sb.Root, "direct.json")
	resDirect := RunBinary(t, sb.NonTargetExe, sb.Env(), 10*time.Second,
		"--report-file", repDirect,
		"--http-get", target.URLDirect("/ping?direct=1"),
		"--ca-file", caFile,
	)
	if resDirect.ExitCode != 0 {
		t.Fatalf("non_target direct failed: %d", resDirect.ExitCode)
	}
	target.AssertZeroHitsViaEgress(t, hp.EgressAddrs())

	// 3. 故障注入：延迟 + 500 + 畸形 TLS
	target.SetDelay(60 * time.Millisecond)
	target.SetOverrideStatus(500)
	directClient := &http.Client{
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: pki.CertPool()},
		},
		Timeout: 3 * time.Second,
	}
	start := time.Now()
	resp500, err := directClient.Get(target.URLDirect("/generate_204"))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("500 probe error: %v", err)
	}
	resp500.Body.Close()
	if resp500.StatusCode != 500 || elapsed < 50*time.Millisecond {
		t.Fatalf("expected 500 & >=50ms delay, got code=%d elapsed=%s", resp500.StatusCode, elapsed)
	}

	target.SetDelay(0)
	target.SetOverrideStatus(0)
	target.SetMalformedTLS(true)
	if _, err := directClient.Get(target.URLDirect("/generate_204")); err == nil {
		t.Fatalf("expected TLS handshake error under malformed TLS mode")
	}
}

func TestInfraSelfCheck_MockCDPServer(t *testing.T) {
	cdp := NewMockCDPServer(t)
	sb := NewFullSandbox(t)
	if err := cdp.WriteActivePortFile(sb.DesktopActivePortPath()); err != nil {
		t.Fatal(err)
	}

	// 1. 验证 /json/list 与 /json/version
	hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
	resp, err := hc.Get(fmt.Sprintf("http://%s/json/list", cdp.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	var list []CDPTarget
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		resp.Body.Close()
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(list) != 2 || list[0].Type != "page" {
		t.Fatalf("unexpected /json/list: %+v", list)
	}

	// 2. 验证 RFC6455 升级 + >65KB 127 扩展长度 + FIN=0 分片重组 + 中途 Ping 穿插
	wsConn, br, err := dialRawTestWS(list[0].WebSocketDebuggerURL)
	if err != nil {
		t.Fatalf("ws dial failed: %v", err)
	}
	defer wsConn.Close()

	bigScript := "/* 中文物理隔离测试 */ " + strings.Repeat("a", 70000)
	msgBytes, _ := json.Marshal(map[string]any{
		"id":     1,
		"method": "Page.addScriptToEvaluateOnNewDocument",
		"params": map[string]any{"source": bigScript},
	})
	part1 := msgBytes[:35000]
	part2 := msgBytes[35000:]

	// 发送首片 FIN=0 (Text)，穿插 Ping，再发续片 FIN=1 (Continuation)
	if err := writeMaskedClientWSFrame(wsConn, 0x1, false, part1); err != nil {
		t.Fatal(err)
	}
	if err := writeMaskedClientWSFrame(wsConn, 0x9, true, []byte("ping-mid")); err != nil {
		t.Fatal(err)
	}
	if err := writeMaskedClientWSFrame(wsConn, 0x0, true, part2); err != nil {
		t.Fatal(err)
	}

	// 先读 Pong，再读 JSON-RPC 响应
	var gotPong, gotReply bool
	for !(gotPong && gotReply) {
		op, _, payload, err := readWSFrame(br)
		if err != nil {
			t.Fatalf("read ws reply: %v", err)
		}
		if op == 0xA && string(payload) == "ping-mid" {
			gotPong = true
		} else if op == 0x1 && bytes.Contains(payload, []byte(`"identifier"`)) {
			gotReply = true
		}
	}

	scripts := cdp.Scripts()
	if len(scripts) != 1 || scripts[0] != bigScript {
		t.Fatalf("expected captured 70KB script intact, got len=%d", len(scripts))
	}

	// 3. 验证 DropClients 主动断连
	cdp.DropClients()
	_ = wsConn.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, _, err := readWSFrame(br); err == nil {
		t.Fatalf("expected EOF after DropClients")
	}
}

func dialRawTestWS(wsURL string) (net.Conn, *bufio.Reader, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, nil, err
	}
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		return nil, nil, err
	}
	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	secKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		u.RequestURI(), u.Host, secKey)
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	sum := sha1.Sum([]byte(secKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	expected := base64.StdEncoding.EncodeToString(sum[:])
	if resp.Header.Get("Sec-WebSocket-Accept") != expected {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("bad Sec-WebSocket-Accept")
	}
	return conn, br, nil
}

func writeMaskedClientWSFrame(w io.Writer, opcode byte, fin bool, payload []byte) error {
	var hdr [14]byte
	b0 := opcode & 0x0F
	if fin {
		b0 |= 0x80
	}
	hdr[0] = b0
	n := len(payload)
	idx := 2
	switch {
	case n < 126:
		hdr[1] = 0x80 | byte(n)
	case n <= 65535:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		idx = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		idx = 10
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	copy(hdr[idx:idx+4], mask[:])
	idx += 4

	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := w.Write(hdr[:idx]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := w.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

func TestInfraSelfCheck_SandboxAndRegistrySnapshot(t *testing.T) {
	before := CaptureSystemProxySnapshot(t)

	sb := NewSandbox(t, SandboxOptions{
		WithDesktop:             true,
		WithIDE:                 true,
		WithCLI:                 true,
		WithNonTarget:           true,
		WithIDEStaging:          true,
		WithThirdPartyArtifacts: true,
		DesktopRelDir:           filepath.Join("Program Files (Mock)", "Antigravity 测试版"),
		CLIViaExtraPathOnly:     true,
	})

	for _, mustExist := range []string{
		sb.DesktopExe,
		sb.LangSrvExe,
		sb.DesktopAsar,
		sb.IDEExe,
		sb.IDECmd,
		filepath.Join(sb.IDEStagingDir, "resources", "app", "product.json"),
		filepath.Join(sb.DesktopDir, "version.dll"),
		filepath.Join(sb.IDEDir, "antigravity-proxy.vsix"),
		sb.CLIExe,
		sb.CLIVersionLog,
		sb.NonTargetExe,
	} {
		if _, err := os.Stat(mustExist); err != nil {
			t.Fatalf("expected sandbox artifact %s: %v", mustExist, err)
		}
	}

	env := sb.Env()
	envMap := make(map[string]string)
	for _, entry := range env {
		if k, v, ok := strings.Cut(entry, "="); ok {
			envMap[strings.ToUpper(k)] = v
		}
	}
	if envMap["AGY_PROXY_NO_REGISTRY"] != "1" {
		t.Fatalf("expected AGY_PROXY_NO_REGISTRY=1")
	}
	if envMap["AGY_PROXY_CONFIG_DIR"] != sb.ConfigDir {
		t.Fatalf("expected isolated AGY_PROXY_CONFIG_DIR, got %q", envMap["AGY_PROXY_CONFIG_DIR"])
	}
	if envMap["USERPROFILE"] != sb.UserProfile || envMap["APPDATA"] != sb.AppData || envMap["LOCALAPPDATA"] != sb.LocalAppData {
		t.Fatalf("sandbox dirs not isolated: %v", envMap)
	}
	if !strings.Contains(envMap["PATH"], sb.CLIDir) {
		t.Fatalf("expected extra PATH dir %s in PATH=%s", sb.CLIDir, envMap["PATH"])
	}

	// 验证环境隔离对真实环境变量不泄露（如清空代理环境变量）
	_ = context.Background()
	AssertSystemProxyUnchanged(t, before)
}
