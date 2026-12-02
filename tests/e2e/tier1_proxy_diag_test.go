//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func t1WriteGatewayConfig(t *testing.T, sb *Sandbox, listenAddr, upType, upHost string, upPort int, upUser, upPass string) {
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

func t1NewProxyHTTPClient(t *testing.T, gwAddr string, pki *TestPKI) *http.Client {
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

func t1HTTPSGetViaSOCKS5(proxyAddr string, targetPort int, pathAndQuery string, pki *TestPKI) (int, string, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 4*time.Second)
	if err != nil {
		return 0, "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))

	// Greeting: NO AUTH (0x00)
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

	// CONNECT mock-target.agy.test:<targetPort>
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

func t1ReadStubReportFile(t *testing.T, path string) t1StubReport {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read stub report %s: %v", path, err)
	}
	return MustUnmarshalJSON[t1StubReport](t, string(raw))
}

func t1GetEnvCI(env map[string]string, key string) string {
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

// ============================================================================
// F5: 本地 HTTP/HTTPS CONNECT & SOCKS5 混合代理监听网关 (T1-F05-01 .. T1-F05-05)
// ============================================================================

func TestT1_F05_HybridProxyGateway(t *testing.T) {
	t.Run("T1-F05-01_RandomPortStartupAndReadyOutput", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		_, lPortStr, err := net.SplitHostPort(sh.Ready.ListenAddr)
		if err != nil || lPortStr == "0" || lPortStr == "" {
			t.Fatalf("invalid ready ListenAddr %q: %v", sh.Ready.ListenAddr, err)
		}
		_, wPortStr, err := net.SplitHostPort(sh.Ready.WebUIAddr)
		if err != nil || wPortStr == "0" || wPortStr == "" {
			t.Fatalf("invalid ready WebUIAddr %q: %v", sh.Ready.WebUIAddr, err)
		}
		if sh.Ready.Token == "" || sh.Ready.PID <= 0 {
			t.Fatalf("invalid ready metadata: %+v", sh.Ready)
		}

		var firstLine string
		stdoutDeadline := time.Now().Add(time.Second)
		for time.Now().Before(stdoutDeadline) {
			if line, _, hasNL := strings.Cut(sh.Stdout.String(), "\n"); hasNL && strings.TrimSpace(line) != "" {
				firstLine = line
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if firstLine == "" {
			firstLine, _, _ = strings.Cut(sh.Stdout.String(), "\n")
		}
		stdoutReady := MustUnmarshalJSON[ServeReadyDTO](t, firstLine)
		if stdoutReady.ListenAddr != sh.Ready.ListenAddr || stdoutReady.WebUIAddr != sh.Ready.WebUIAddr || stdoutReady.Token != sh.Ready.Token {
			t.Fatalf("stdout ready mismatch with ready-file: stdout=%+v file=%+v", stdoutReady, sh.Ready)
		}

		conn, err := net.DialTimeout("tcp", sh.Ready.ListenAddr, time.Second)
		if err != nil {
			t.Fatalf("dial gateway listen addr %s failed: %v", sh.Ready.ListenAddr, err)
		}
		_ = conn.Close()
	})

	t.Run("T1-F05-02_PlainHTTPProxyRouting", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		plainTarget := NewMockHTTPTarget(t, TargetOptions{PlainHTTP: true})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")

		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		client := t1NewProxyHTTPClient(t, sh.Ready.ListenAddr, nil)

		resp, err := client.Get(plainTarget.URLForProxy("/ping?nonce=n1"))
		if err != nil {
			t.Fatalf("plain HTTP GET via gateway failed: %v", err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "nonce=n1") {
			t.Fatalf("unexpected plain response: code=%d body=%s", resp.StatusCode, string(bodyBytes))
		}
		if hp.HitCount() < 1 || plainTarget.HitCount() != 1 {
			t.Fatalf("expected hp hits>=1 & target hits==1, got hp=%d target=%d", hp.HitCount(), plainTarget.HitCount())
		}
		plainTarget.AssertAllHitsViaEgress(t, hp.EgressAddrs())
	})

	t.Run("T1-F05-03_HTTPSConnectTunnelAndTLS", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")

		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		client := t1NewProxyHTTPClient(t, sh.Ready.ListenAddr, pki)

		nonce := make([]byte, 128)
		if _, err := rand.Read(nonce); err != nil {
			t.Fatal(err)
		}
		wantSum := sha256.Sum256(nonce)
		wantHex := hex.EncodeToString(wantSum[:])

		resp, err := client.Post(target.URLForProxy("/echo"), "application/octet-stream", bytes.NewReader(nonce))
		if err != nil {
			t.Fatalf("HTTPS POST via gateway failed: %v", err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d body=%s", resp.StatusCode, string(bodyBytes))
		}

		var echo map[string]any
		if err := json.Unmarshal(bodyBytes, &echo); err != nil {
			t.Fatalf("decode echo json: %v", err)
		}
		if int(echo["body_len"].(float64)) != 128 || echo["body_sha256"] != wantHex {
			t.Fatalf("echo payload mismatch: %+v wantSha=%s", echo, wantHex)
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
	})

	t.Run("T1-F05-04_SamePortSOCKS5NoAuthTunnel", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")

		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		code, body, err := t1HTTPSGetViaSOCKS5(sh.Ready.ListenAddr, target.Port(), "/ping?nonce=s5", pki)
		if err != nil {
			t.Fatalf("SOCKS5 tunnel via gateway failed: %v", err)
		}
		if code != http.StatusOK || !strings.Contains(body, "nonce=s5") {
			t.Fatalf("unexpected SOCKS5 response: code=%d body=%s", code, body)
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
	})

	t.Run("T1-F05-05_GracefulShutdownReleasesPort", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		listenAddr := sh.Ready.ListenAddr

		code, _ := sh.Client.Shutdown(t)
		if code != http.StatusOK {
			t.Fatalf("expected shutdown 200 OK, got %d", code)
		}
		exitCode := sh.Stop(t)
		if exitCode != 0 {
			t.Fatalf("expected serve exit code 0 after graceful shutdown, got %d", exitCode)
		}

		conn, err := net.DialTimeout("tcp", listenAddr, 300*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("expected listen port %s to be closed after shutdown, but dial succeeded", listenAddr)
		}
	})
}

// ============================================================================
// F6: 上游转发与实时流量统计日志 (T1-F06-01 .. T1-F06-05)
// ============================================================================

func TestT1_F06_UpstreamForwardAndTelemetry(t *testing.T) {
	t.Run("T1-F06-01_HTTPUpstreamForward", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")

		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		client := t1NewProxyHTTPClient(t, sh.Ready.ListenAddr, pki)

		resp, err := client.Get(target.URLForProxy("/ping?via=http_up"))
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if hp.HitCount() != 1 || target.HitCount() != 1 {
			t.Fatalf("expected hp=1 target=1, got hp=%d target=%d", hp.HitCount(), target.HitCount())
		}
		if target.LastSourceAddr() != hp.LastEgressLocalAddr() {
			t.Fatalf("target source %q != mock HTTP upstream egress %q", target.LastSourceAddr(), hp.LastEgressLocalAddr())
		}
	})

	t.Run("T1-F06-02_SOCKS5NoAuthUpstreamBothInbounds", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		s5 := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{})
		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "socks5", s5.Host(), s5.Port(), "", "")

		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		// 1. HTTP CONNECT 入站
		client := t1NewProxyHTTPClient(t, sh.Ready.ListenAddr, pki)
		resp, err := client.Get(target.URLForProxy("/ping?in=http"))
		if err != nil {
			t.Fatalf("HTTP CONNECT via SOCKS5 upstream failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}

		// 2. SOCKS5 入站
		code, _, err := t1HTTPSGetViaSOCKS5(sh.Ready.ListenAddr, target.Port(), "/ping?in=socks5", pki)
		if err != nil || code != http.StatusOK {
			t.Fatalf("SOCKS5 inbound via SOCKS5 upstream failed: code=%d err=%v", code, err)
		}

		if s5.HitCount() != 2 || target.HitCount() != 2 {
			t.Fatalf("expected s5=2 target=2, got s5=%d target=%d", s5.HitCount(), target.HitCount())
		}
		target.AssertAllHitsViaEgress(t, s5.EgressAddrs())
	})

	t.Run("T1-F06-03_SOCKS5RFC1929AuthUpstream", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		const user, pass = "test-dummy-user", "test-dummy-pass"
		s5 := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{
			RequireAuth: true,
			Username:    user,
			Password:    pass,
		})
		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "socks5", s5.Host(), s5.Port(), user, pass)

		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		client := t1NewProxyHTTPClient(t, sh.Ready.ListenAddr, pki)

		resp, err := client.Get(target.URLForProxy("/ping?auth=rfc1929"))
		if err != nil {
			t.Fatalf("request through auth socks5 upstream failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if s5.AuthSuccessCount() != 1 {
			t.Fatalf("expected RFC1929 AuthSuccessCount == 1, got %d", s5.AuthSuccessCount())
		}
		recs := s5.Records()
		if len(recs) == 0 || recs[0].Username != user || recs[0].Password != pass {
			t.Fatalf("RFC1929 credentials mismatch: %+v", recs)
		}
		target.AssertAllHitsViaEgress(t, s5.EgressAddrs())
	})

	t.Run("T1-F06-04_RealtimeTrafficStatsAccuracy", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		// 启动精确返回 8192 字节响应体的本地 HTTPS 靶标
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		targetPort := rawLn.Addr().(*net.TCPAddr).Port
		payload8K := bytes.Repeat([]byte("R"), 8192)
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.ReadAll(r.Body)
				w.Header().Set("Content-Length", "8192")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(payload8K)
			}),
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{pki.ServerCert}, MinVersion: tls.VersionTLS12},
		}
		tlsLn := tls.NewListener(rawLn, srv.TLSConfig)
		go func() { _ = srv.Serve(tlsLn) }()
		t.Cleanup(func() { _ = srv.Close() })

		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		client := t1NewProxyHTTPClient(t, sh.Ready.ListenAddr, pki)

		reqBody := bytes.Repeat([]byte("S"), 4096)
		resp, err := client.Post(fmt.Sprintf("https://mock-target.agy.test:%d/sized", targetPort), "application/octet-stream", bytes.NewReader(reqBody))
		if err != nil {
			t.Fatalf("sized POST failed: %v", err)
		}
		gotBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(gotBody) != 8192 {
			t.Fatalf("unexpected response: code=%d len=%d", resp.StatusCode, len(gotBody))
		}

		// 等待统计刷新
		var stats ProxyStatsDTO
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			code, st := sh.Client.ProxyStats(t)
			if code == http.StatusOK && st.TotalConns >= 1 && st.SuccessConns >= 1 && st.BytesSent >= 4096 && st.BytesRecv >= 8192 {
				stats = st
				break
			}
			stats = st
			time.Sleep(25 * time.Millisecond)
		}
		if stats.TotalConns < 1 || stats.SuccessConns < 1 || stats.BytesSent < 4096 || stats.BytesRecv < 8192 {
			t.Fatalf("stats inaccurate (expected total>=1, succ>=1, tx>=4096, rx>=8192): %+v", stats)
		}
	})

	t.Run("T1-F06-05_RecentProxyLogs", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")

		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		client := t1NewProxyHTTPClient(t, sh.Ready.ListenAddr, pki)

		resp, err := client.Get(target.URLForProxy("/ping?log=http"))
		if err != nil {
			t.Fatalf("HTTP CONNECT log request failed: %v", err)
		}
		resp.Body.Close()

		code, _, err := t1HTTPSGetViaSOCKS5(sh.Ready.ListenAddr, target.Port(), "/ping?log=s5", pki)
		if err != nil || code != http.StatusOK {
			t.Fatalf("SOCKS5 log request failed: code=%d err=%v", code, err)
		}

		portStr := fmt.Sprintf(":%d", target.Port())
		var logs []ProxyLogEntryDTO
		var sawHTTP, sawS5 bool
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			statusCode, got, _ := sh.Client.ProxyLogs(t, 10)
			if statusCode != http.StatusOK {
				t.Fatalf("GET /api/v1/proxy/logs failed: %d", statusCode)
			}
			logs = got
			sawHTTP, sawS5 = false, false
			for _, l := range logs {
				if !strings.Contains(l.TargetHost, portStr) || l.BytesTx <= 0 || l.BytesRx <= 0 {
					continue
				}
				lp := strings.ToLower(l.Protocol)
				if strings.Contains(lp, "http") || strings.Contains(lp, "connect") {
					sawHTTP = true
				}
				if strings.Contains(lp, "socks5") {
					sawS5 = true
				}
			}
			if len(logs) >= 2 && sawHTTP && sawS5 {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if len(logs) < 2 || !sawHTTP || !sawS5 {
			t.Fatalf("expected >=2 logs covering HTTP/CONNECT and SOCKS5 for %s, got %+v", portStr, logs)
		}
	})
}

// ============================================================================
// F7: 上游端口只读扫描与四级诊断流水线 (T1-F07-01 .. T1-F07-05)
// ============================================================================

func TestT1_F07_UpstreamScanAndDiagnostics(t *testing.T) {
	t.Run("T1-F07-01_FullHealthyDiagnosticsCLI", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		// 对齐契约核查 #4：写入实际监听端口供独立 diag CLI 探测 Level 1
		t1WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", hp.Host(), hp.Port(), "", "")

		targetHitsBefore := target.HitCount()
		hpHitsBefore := hp.HitCount()
		env := sb.Env(
			"AGY_PROXY_PROBE_URL="+target.URLForProxy("/generate_204"),
			"AGY_PROXY_PROBE_CA_FILE="+caFile,
		)
		res := RunCLI(t, env, 15*time.Second, "diag", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("diag failed: exit=%d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		rep := MustUnmarshalJSON[DiagReportDTO](t, res.Stdout)
		if rep.OverallStatus != "healthy" || len(rep.Checks) < 3 {
			t.Fatalf("expected healthy diag with >=3 checks, got %+v", rep)
		}
		for _, chk := range rep.Checks {
			if strings.EqualFold(chk.Status, "error") || strings.EqualFold(chk.Status, "fail") || chk.LatencyMs < 0 {
				t.Fatalf("unexpected failing/negative check: %+v", chk)
			}
		}
		if target.HitCount() < targetHitsBefore+1 || hp.HitCount() < hpHitsBefore+1 {
			t.Fatalf("diag probe did not traverse gateway and upstream to target: targetHits=%d (before=%d) hpHits=%d (before=%d)",
				target.HitCount(), targetHitsBefore, hp.HitCount(), hpHitsBefore)
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
	})

	t.Run("T1-F07-02_WebUIAPIDiagRun", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, []string{"AGY_PROXY_PROBE_CA_FILE=" + caFile}, ServeOptions{NoRegistry: true})

		targetHitsBefore := target.HitCount()
		hpHitsBefore := hp.HitCount()
		code, rep, raw := sh.Client.DiagRun(t, map[string]any{
			"probe_url":      target.URLForProxy("/generate_204"),
			"scan_upstreams": true,
		})
		if code != http.StatusOK {
			t.Fatalf("POST /api/v1/diag/run failed: code=%d raw=%s", code, string(raw))
		}
		if rep.OverallStatus != "healthy" || len(rep.Checks) < 3 {
			t.Fatalf("expected healthy report with >=3 checks, got %+v", rep)
		}
		for _, chk := range rep.Checks {
			if chk.Detail == "" {
				t.Fatalf("check %q missing detail: %+v", chk.Name, chk)
			}
		}
		if target.HitCount() < targetHitsBefore+1 || hp.HitCount() < hpHitsBefore+1 {
			t.Fatalf("webui diag probe did not traverse gateway and upstream to target: targetHits=%d (before=%d) hpHits=%d (before=%d)",
				target.HitCount(), targetHitsBefore, hp.HitCount(), hpHitsBefore)
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
	})

	// 严禁 t.Parallel()：读取与断言宿主机 Internet Settings 注册表快照不变
	t.Run("T1-F07-03_ReadOnlyUpstreamScanDoesNotMutateSystemProxy", func(t *testing.T) {
		before := CaptureSystemProxySnapshot(t)

		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		t1WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", hp.Host(), hp.Port(), "", "")

		env := sb.Env(
			"AGY_PROXY_PROBE_URL="+target.URLForProxy("/generate_204"),
			"AGY_PROXY_PROBE_CA_FILE="+caFile,
		)
		res := RunCLI(t, env, 15*time.Second, "diag", "--scan-upstreams", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("diag --scan-upstreams failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		rep := MustUnmarshalJSON[DiagReportDTO](t, res.Stdout)
		if rep.DiscoveredUpstreams == nil {
			t.Fatalf("expected discovered_upstreams to be non-nil JSON array, got nil")
		}
		AssertSystemProxyUnchanged(t, before)
	})

	t.Run("T1-F07-04_TargetLatencyAnd204Verification", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		target.SetDelay(65 * time.Millisecond)
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		t1WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", hp.Host(), hp.Port(), "", "")

		targetHitsBefore := target.HitCount()
		hpHitsBefore := hp.HitCount()
		env := sb.Env("AGY_PROXY_PROBE_CA_FILE=" + caFile)
		res := RunCLI(t, env, 15*time.Second, "diag", "--probe-url", target.URLForProxy("/generate_204"), "--json")
		if res.ExitCode != 0 {
			t.Fatalf("diag failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		rep := MustUnmarshalJSON[DiagReportDTO](t, res.Stdout)
		if rep.OverallStatus != "healthy" {
			t.Fatalf("expected healthy, got %+v", rep)
		}
		var maxLatency int64
		for _, chk := range rep.Checks {
			if chk.LatencyMs > maxLatency {
				maxLatency = chk.LatencyMs
			}
		}
		if maxLatency < 50 {
			t.Fatalf("expected target probe latency >= 50ms under 65ms delay, got checks=%+v", rep.Checks)
		}
		if target.HitCount() < targetHitsBefore+1 || hp.HitCount() < hpHitsBefore+1 {
			t.Fatalf("latency diag probe did not traverse gateway and upstream to target: targetHits=%d (before=%d) hpHits=%d (before=%d)",
				target.HitCount(), targetHitsBefore, hp.HitCount(), hpHitsBefore)
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
	})

	t.Run("T1-F07-05_DiagWithHTTPAndAuthSOCKS5Upstreams", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
		s5 := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{
			RequireAuth: true,
			Username:    "diag-user",
			Password:    "diag-pass",
		})

		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, []string{"AGY_PROXY_PROBE_CA_FILE=" + caFile}, ServeOptions{NoRegistry: true})

		// 1. HTTP 上游诊断
		targetHitsBefore1 := target.HitCount()
		hpHitsBefore1 := hp.HitCount()
		code1, rep1, raw1 := sh.Client.DiagRun(t, map[string]any{
			"probe_url": target.URLForProxy("/generate_204"),
		})
		if code1 != http.StatusOK || rep1.OverallStatus != "healthy" || hp.HitCount() < hpHitsBefore1+1 || target.HitCount() < targetHitsBefore1+1 {
			t.Fatalf("HTTP upstream diag failed: code=%d targetHits=%d (before=%d) hpHits=%d (before=%d) raw=%s",
				code1, target.HitCount(), targetHitsBefore1, hp.HitCount(), hpHitsBefore1, string(raw1))
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())

		// 2. 重置靶标命中统计并热更新为带认证 SOCKS5 上游后再次诊断
		target.ResetHits()
		targetHitsBefore2 := target.HitCount()
		s5HitsBefore2 := s5.HitCount()
		setCode, setRaw := sh.Client.SetConfig(t, map[string]any{
			"listen_addr": sh.Ready.ListenAddr,
			"upstream": map[string]any{
				"type":     "socks5",
				"host":     s5.Host(),
				"port":     s5.Port(),
				"username": "diag-user",
				"password": "diag-pass",
			},
		})
		if setCode != http.StatusOK {
			t.Fatalf("hot-update config failed: code=%d raw=%s", setCode, string(setRaw))
		}

		code2, rep2, raw2 := sh.Client.DiagRun(t, map[string]any{
			"probe_url": target.URLForProxy("/generate_204"),
		})
		if code2 != http.StatusOK || rep2.OverallStatus != "healthy" || s5.AuthSuccessCount() < 1 ||
			s5.HitCount() < s5HitsBefore2+1 || target.HitCount() < targetHitsBefore2+1 {
			t.Fatalf("Auth SOCKS5 upstream diag failed: code=%d s5Auth=%d s5Hits=%d (before=%d) targetHits=%d (before=%d) raw=%s",
				code2, s5.AuthSuccessCount(), s5.HitCount(), s5HitsBefore2, target.HitCount(), targetHitsBefore2, string(raw2))
		}
		target.AssertAllHitsViaEgress(t, s5.EgressAddrs())
	})
}

// ============================================================================
// F8: 进程环境隔离启动器与非目标进程直连对照 (T1-F08-01 .. T1-F08-05，严禁 t.Parallel())
// ============================================================================

func TestT1_F08_IsolatedLauncherAndDirectBaseline(t *testing.T) {
	t.Run("T1-F08-01_DryRunPreview", func(t *testing.T) {
		sb := NewFullSandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "launch", "--target", "antigravity", "--proxy-addr", "127.0.0.1:18080", "--dry-run", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("launch --dry-run failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		lr := MustUnmarshalJSON[LaunchResultDTO](t, res.Stdout)
		if !lr.SystemProxyUntouched || lr.TargetID != "antigravity" {
			t.Fatalf("unexpected dry-run result: %+v", lr)
		}
		for _, wantKey := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "NODE_USE_ENV_PROXY"} {
			if !t1ContainsFoldSubstr(lr.InjectedEnvKeys, wantKey) {
				t.Fatalf("InjectedEnvKeys missing %s: %v", wantKey, lr.InjectedEnvKeys)
			}
		}
		if !t1ContainsFoldSubstr(lr.Args, "--proxy-server=http://127.0.0.1:18080") {
			t.Fatalf("Args missing --proxy-server=http://127.0.0.1:18080: %v", lr.Args)
		}

		// 确认沙盒桌面版未真被拉起
		detRes := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity", "--json")
		if detRes.ExitCode != 0 {
			t.Fatalf("detect failed: %d", detRes.ExitCode)
		}
		det := MustUnmarshalJSON[DetectResponseDTO](t, detRes.Stdout)
		if t1FindTarget(t, det, "antigravity").Running {
			t.Fatalf("dry-run unexpectedly launched Antigravity.exe")
		}
	})

	t.Run("T1-F08-02_LaunchDesktopViaGatewayAndUpstream", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		repFile := filepath.Join(sb.Root, "desktop_launch.json")
		res := RunCLI(t, sb.Env(), 15*time.Second,
			"launch", "--target", "antigravity", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
			"--", "--report-file", repFile, "--http-get", target.URLForProxy("/ping?via=desktop"), "--ca-file", caFile,
		)
		if res.ExitCode != 0 {
			t.Fatalf("launch desktop failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}

		rep := t1ReadStubReportFile(t, repFile)
		wantProxy := "http://" + sh.Ready.ListenAddr
		if t1GetEnvCI(rep.Env, "HTTPS_PROXY") != wantProxy {
			t.Fatalf("stub HTTPS_PROXY=%q, want %q", t1GetEnvCI(rep.Env, "HTTPS_PROXY"), wantProxy)
		}
		if !t1ContainsFoldSubstr(rep.Args, "--proxy-server="+wantProxy) {
			t.Fatalf("stub Args missing --proxy-server=%s: %v", wantProxy, rep.Args)
		}
		if len(rep.HTTPResults) != 1 || rep.HTTPResults[0].StatusCode != http.StatusOK {
			t.Fatalf("stub HTTP request failed: %+v", rep.HTTPResults)
		}

		_, stats := sh.Client.ProxyStats(t)
		if stats.TotalConns < 1 || hp.HitCount() != 1 {
			t.Fatalf("expected gateway TotalConns>=1 & hp==1, got stats=%+v hp=%d", stats, hp.HitCount())
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
	})

	t.Run("T1-F08-03_ChildProcessTreeProxyInheritance", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		childRep := filepath.Join(sb.Root, "ls_child.json")
		childArgs := fmt.Sprintf("--report-file %q --http-get %s --ca-file %q", childRep, target.URLForProxy("/ping?via=ls"), caFile)
		res := RunCLI(t, sb.Env(), 15*time.Second,
			"launch", "--target", "antigravity", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
			"--", "--spawn", sb.LangSrvExe, "--child-args", childArgs,
		)
		if res.ExitCode != 0 {
			t.Fatalf("launch with child spawn failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}

		rep := t1ReadStubReportFile(t, childRep)
		wantProxy := "http://" + sh.Ready.ListenAddr
		if t1GetEnvCI(rep.Env, "HTTP_PROXY") != wantProxy || t1GetEnvCI(rep.Env, "HTTPS_PROXY") != wantProxy {
			t.Fatalf("child language_server did not inherit proxy env %q: %+v", wantProxy, rep.Env)
		}
		if len(rep.HTTPResults) != 1 || rep.HTTPResults[0].StatusCode != http.StatusOK {
			t.Fatalf("child HTTP request failed: %+v", rep.HTTPResults)
		}
		if hp.HitCount() < 1 {
			t.Fatalf("expected hp hits >= 1, got %d", hp.HitCount())
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
	})

	t.Run("T1-F08-04_NonTargetDirectBypassComparison", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		// 先用目标跑一次，确认网关/上游确实在工作，然后再重置遥测对照非目标
		warmRep := filepath.Join(sb.Root, "warm.json")
		if r := RunCLI(t, sb.Env(), 15*time.Second,
			"launch", "--target", "agy", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
			"--", "--report-file", warmRep, "--http-get", target.URLForProxy("/ping?via=agy"), "--ca-file", caFile,
		); r.ExitCode != 0 {
			t.Fatalf("warmup target launch failed: %d %s", r.ExitCode, r.Stderr)
		}
		target.ResetHits()
		hp.ResetRecords()

		_, gwBefore := sh.Client.ProxyStats(t)
		hpBefore := hp.HitCount()
		targetBefore := target.HitCount()

		ntRepFile := filepath.Join(sb.Root, "nontarget.json")
		cleanEnv := sb.Env("!HTTP_PROXY", "!HTTPS_PROXY", "!ALL_PROXY", "!http_proxy", "!https_proxy", "!all_proxy")
		ntRes := RunBinary(t, sb.NonTargetExe, cleanEnv, 10*time.Second,
			"--report-file", ntRepFile,
			"--http-get", target.URLDirect("/ping?via=nontarget"),
			"--ca-file", caFile,
		)
		if ntRes.ExitCode != 0 {
			t.Fatalf("non_target direct run failed: %d stderr=%s", ntRes.ExitCode, ntRes.Stderr)
		}

		ntRep := t1ReadStubReportFile(t, ntRepFile)
		if len(ntRep.HTTPResults) != 1 || ntRep.HTTPResults[0].StatusCode != http.StatusOK {
			t.Fatalf("non_target expected HTTP 200 direct, got %+v", ntRep.HTTPResults)
		}
		if len(ntRep.LocalAddrs) == 0 || target.LastSourceAddr() != ntRep.LocalAddrs[0] {
			t.Fatalf("non_target source addr mismatch: target=%q stub=%v", target.LastSourceAddr(), ntRep.LocalAddrs)
		}

		_, gwAfter := sh.Client.ProxyStats(t)
		if target.HitCount() != targetBefore+1 {
			t.Fatalf("expected target hits == %d, got %d", targetBefore+1, target.HitCount())
		}
		target.AssertZeroHitsViaEgress(t, hp.EgressAddrs())
		if gwAfter.TotalConns != gwBefore.TotalConns || hp.HitCount() != hpBefore {
			t.Fatalf("non_target leaked into proxy channel! gwBefore=%d gwAfter=%d hpBefore=%d hpAfter=%d",
				gwBefore.TotalConns, gwAfter.TotalConns, hpBefore, hp.HitCount())
		}
	})

	t.Run("T1-F08-05_ZeroGlobalProxyAndEnvPollution", func(t *testing.T) {
		beforeSnap := CaptureSystemProxySnapshot(t)
		beforeHTTP := os.Getenv("HTTP_PROXY")
		beforeHTTPS := os.Getenv("HTTPS_PROXY")
		beforeALL := os.Getenv("ALL_PROXY")

		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		for _, tgtID := range []string{"antigravity", "antigravity_ide", "agy"} {
			rep := filepath.Join(sb.Root, tgtID+"_env.json")
			r := RunCLI(t, sb.Env(), 15*time.Second,
				"launch", "--target", tgtID, "--proxy-addr", sh.Ready.ListenAddr, "--wait",
				"--", "--report-file", rep, "--http-get", target.URLForProxy("/ping?t="+tgtID), "--ca-file", caFile,
			)
			if r.ExitCode != 0 {
				t.Fatalf("launch %s failed: %d stderr=%s", tgtID, r.ExitCode, r.Stderr)
			}
		}

		AssertSystemProxyUnchanged(t, beforeSnap)
		if os.Getenv("HTTP_PROXY") != beforeHTTP || os.Getenv("HTTPS_PROXY") != beforeHTTPS || os.Getenv("ALL_PROXY") != beforeALL {
			t.Fatalf("parent test process proxy env mutated!")
		}
	})
}
