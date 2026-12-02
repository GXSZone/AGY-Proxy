package diag

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/proxy"
)

type diagTestPKI struct {
	ServerCert tls.Certificate
	CAFile     string
}

func newDiagTestPKI(t *testing.T) *diagTestPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "AGY-Diag-Test-CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(t.TempDir(), "test-root-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(20),
		Subject:      pkix.Name{CommonName: "mock-target.agy.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"mock-target.agy.test", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return &diagTestPKI{ServerCert: srvCert, CAFile: caFile}
}

type mockDiagHTTPProxy struct {
	ln           net.Listener
	requireAuth  bool
	user         string
	pass         string
	overrideCode int
	blackhole    bool
	hits         atomic.Int64
	mu           sync.Mutex
	egressAddrs  map[string]struct{}
}

func newMockDiagHTTPProxy(t *testing.T, requireAuth bool, user, pass string) *mockDiagHTTPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockDiagHTTPProxy{
		ln:          ln,
		requireAuth: requireAuth,
		user:        user,
		pass:        pass,
		egressAddrs: make(map[string]struct{}),
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.handle(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return m
}

func (m *mockDiagHTTPProxy) port() int { return m.ln.Addr().(*net.TCPAddr).Port }

func (m *mockDiagHTTPProxy) hasEgressAddr(addr string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.egressAddrs[addr]
	return ok
}

func (m *mockDiagHTTPProxy) handle(c net.Conn) {
	defer c.Close()
	if m.blackhole {
		time.Sleep(10 * time.Second)
		return
	}
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer req.Body.Close()
	m.hits.Add(1)

	if m.requireAuth {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte(m.user+":"+m.pass))
		if req.Header.Get("Proxy-Authorization") != want {
			_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"diag\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
	}
	if m.overrideCode != 0 {
		_, _ = fmt.Fprintf(c, "HTTP/1.1 %d Status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", m.overrideCode)
		return
	}
	if strings.EqualFold(req.Method, http.MethodConnect) {
		up, err := net.DialTimeout("tcp", req.RequestURI, 2*time.Second)
		if err != nil {
			_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		defer up.Close()
		m.mu.Lock()
		m.egressAddrs[up.LocalAddr().String()] = struct{}{}
		m.mu.Unlock()
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(up, &diagPeekReader{br: br})
			if cw, ok := up.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(c, up)
			if cw, ok := c.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		wg.Wait()
	}
}

type diagPeekReader struct{ br *bufio.Reader }

func (d *diagPeekReader) Read(b []byte) (int, error) { return d.br.Read(b) }

type mockDiagSOCKS5Proxy struct {
	ln          net.Listener
	requireAuth bool
	user        string
	pass        string
	rejectAll   bool
	forceRep    byte
	hits        atomic.Int64
}

func newMockDiagSOCKS5Proxy(t *testing.T, requireAuth bool, user, pass string) *mockDiagSOCKS5Proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockDiagSOCKS5Proxy{
		ln:          ln,
		requireAuth: requireAuth,
		user:        user,
		pass:        pass,
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.handle(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return m
}

func (m *mockDiagSOCKS5Proxy) port() int { return m.ln.Addr().(*net.TCPAddr).Port }

func (m *mockDiagSOCKS5Proxy) handle(c net.Conn) {
	defer c.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if m.rejectAll {
		_, _ = c.Write([]byte{0x05, 0xFF})
		return
	}
	if m.requireAuth {
		hasUP := false
		for _, mm := range methods {
			if mm == 0x02 {
				hasUP = true
				break
			}
		}
		if !hasUP {
			_, _ = c.Write([]byte{0x05, 0xFF})
			return
		}
		_, _ = c.Write([]byte{0x05, 0x02})
		var ah [2]byte
		if _, err := io.ReadFull(c, ah[:]); err != nil || ah[0] != 0x01 {
			return
		}
		u := make([]byte, ah[1])
		_, _ = io.ReadFull(c, u)
		var pl [1]byte
		_, _ = io.ReadFull(c, pl[:])
		p := make([]byte, pl[0])
		_, _ = io.ReadFull(c, p)
		if string(u) != m.user || string(p) != m.pass {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
	} else {
		_, _ = c.Write([]byte{0x05, 0x00})
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(c, reqHdr[:]); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
		return
	}
	var host string
	switch reqHdr[3] {
	case 0x01:
		var ip4 [4]byte
		_, _ = io.ReadFull(c, ip4[:])
		host = net.IP(ip4[:]).String()
	case 0x03:
		var l [1]byte
		_, _ = io.ReadFull(c, l[:])
		d := make([]byte, l[0])
		_, _ = io.ReadFull(c, d)
		host = string(d)
	case 0x04:
		var ip6 [16]byte
		_, _ = io.ReadFull(c, ip6[:])
		host = net.IP(ip6[:]).String()
	}
	var pb [2]byte
	_, _ = io.ReadFull(c, pb[:])
	port := binary.BigEndian.Uint16(pb[:])
	m.hits.Add(1)

	if m.forceRep != 0 {
		_, _ = c.Write([]byte{0x05, m.forceRep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 2*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(up, c) }()
	go func() { defer wg.Done(); _, _ = io.Copy(c, up) }()
	wg.Wait()
}

type mockProbeTarget struct {
	port           int
	hits           atomic.Int64
	overrideStatus atomic.Int32
	delay          atomic.Int64
	mu             sync.Mutex
	remoteAddrs    []string
}

func newMockProbeTarget(t *testing.T, pki *diagTestPKI) *mockProbeTarget {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mt := &mockProbeTarget{port: ln.Addr().(*net.TCPAddr).Port}
	mux := http.NewServeMux()
	mux.HandleFunc("/generate_204", func(w http.ResponseWriter, r *http.Request) {
		mt.hits.Add(1)
		mt.mu.Lock()
		mt.remoteAddrs = append(mt.remoteAddrs, r.RemoteAddr)
		mt.mu.Unlock()
		if d := time.Duration(mt.delay.Load()); d > 0 {
			time.Sleep(d)
		}
		if code := int(mt.overrideStatus.Load()); code != 0 {
			w.WriteHeader(code)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	srv := &http.Server{
		Handler: mux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{pki.ServerCert},
			MinVersion:   tls.VersionTLS12,
		},
	}
	tlsLn := tls.NewListener(ln, srv.TLSConfig)
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })
	return mt
}

func reserveDiagDeadAddr(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ta := ln.Addr().(*net.TCPAddr)
	_ = ln.Close()
	return "127.0.0.1", ta.Port
}

func TestParseWindowsProxyServer(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want []UpstreamCandidate
	}{
		{
			name: "plain_host_port",
			raw:  "127.0.0.1:7890",
			want: []UpstreamCandidate{{Type: "", Host: "127.0.0.1", Port: 7890, Source: "windows_system_proxy"}},
		},
		{
			name: "ipv6_host_port",
			raw:  "[::1]:7890",
			want: []UpstreamCandidate{{Type: "", Host: "::1", Port: 7890, Source: "windows_system_proxy"}},
		},
		{
			name: "scheme_socks5",
			raw:  "socks5://127.0.0.1:1080",
			want: []UpstreamCandidate{{Type: "socks5", Host: "127.0.0.1", Port: 1080, Source: "windows_system_proxy"}},
		},
		{
			name: "multi_proto_table_with_ftp_and_dedup",
			raw:  "http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891;ftp=127.0.0.1:2121",
			want: []UpstreamCandidate{
				{Type: "http", Host: "127.0.0.1", Port: 7890, Source: "windows_system_proxy"},
				{Type: "socks5", Host: "127.0.0.1", Port: 7891, Source: "windows_system_proxy"},
			},
		},
		{
			name: "invalid_ports",
			raw:  "127.0.0.1:0;127.0.0.1:70000;bad-entry",
			want: []UpstreamCandidate{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseWindowsProxyServer(tc.raw)
			if got == nil {
				t.Fatalf("expected non-nil slice")
			}
			if len(got) != len(tc.want) {
				t.Fatalf("len mismatch: got %+v, want %+v", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("item[%d] mismatch: got %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestScanLocalUpstreams_NoRegistryAndPortDiscovery(t *testing.T) {
	t.Setenv(NoRegistryEnvVar, "1")

	// 启动本地 mock HTTP 与 SOCKS5 端口，外加一个模拟自身网关端口（应被排除）
	hp := newMockDiagHTTPProxy(t, false, "", "")
	s5 := newMockDiagSOCKS5Proxy(t, false, "", "")
	selfLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer selfLn.Close()
	selfPort := selfLn.Addr().(*net.TCPAddr).Port
	_, deadPort := reserveDiagDeadAddr(t)

	found := ScanLocalUpstreamsWithOptions(context.Background(), ScanOptions{
		NoRegistry:  true,
		ExcludeAddr: selfLn.Addr().String(),
		ProbePorts:  []int{hp.port(), s5.port(), selfPort, deadPort},
	})
	if found == nil {
		t.Fatalf("expected non-nil slice")
	}
	if len(found) != 2 {
		t.Fatalf("expected 2 reachable candidates (excluding self & dead), got %+v", found)
	}

	var sawHTTP, sawS5 bool
	for _, c := range found {
		if c.Port == selfPort || c.Port == deadPort {
			t.Fatalf("unexpected excluded/dead port in scan: %+v", c)
		}
		if c.Port == hp.port() && c.Type == "http" && c.Reachable && c.Source == "local_port_scan" {
			sawHTTP = true
		}
		if c.Port == s5.port() && c.Type == "socks5" && c.Reachable && c.Source == "local_port_scan" {
			sawS5 = true
		}
	}
	if !sawHTTP || !sawS5 {
		t.Fatalf("expected both http and socks5 candidates identified accurately, got %+v", found)
	}

	// 空命中时仍返回非 nil 切片
	empty := ScanLocalUpstreamsWithOptions(context.Background(), ScanOptions{
		NoRegistry: true,
		ProbePorts: []int{deadPort},
	})
	if empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", empty)
	}
}

func TestRunDiagnostics_Level1GatewayStates(t *testing.T) {
	t.Setenv(NoRegistryEnvVar, "1")
	t.Setenv(ProbeURLEnvVar, "")

	// 1. gw == nil 且端口为 :0
	repZero := RunDiagnosticsWithOptions(context.Background(), nil, &config.Config{ListenAddr: "127.0.0.1:0"}, DiagOptions{NoRegistry: true})
	if repZero.Checks[0].Status != CheckStatusError {
		t.Fatalf("expected L1 error for :0 without gw, got %+v", repZero.Checks[0])
	}

	// 2. gw == nil 且死端口
	_, deadPort := reserveDiagDeadAddr(t)
	repDead := RunDiagnosticsWithOptions(context.Background(), nil, &config.Config{ListenAddr: fmt.Sprintf("127.0.0.1:%d", deadPort)}, DiagOptions{NoRegistry: true})
	if repDead.Checks[0].Status != CheckStatusError {
		t.Fatalf("expected L1 error for dead port, got %+v", repDead.Checks[0])
	}

	// 3. gw != nil 但未启动
	gw, err := proxy.NewGateway("127.0.0.1:0", config.UpstreamConfig{})
	if err != nil {
		t.Fatal(err)
	}
	repNotStarted := RunDiagnosticsWithOptions(context.Background(), gw, &config.Config{}, DiagOptions{NoRegistry: true})
	if repNotStarted.Checks[0].Status != CheckStatusError {
		t.Fatalf("expected L1 error when gw not started, got %+v", repNotStarted.Checks[0])
	}

	// 4. gw 运行中
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()
	repOK := RunDiagnosticsWithOptions(context.Background(), gw, &config.Config{}, DiagOptions{NoRegistry: true})
	if repOK.Checks[0].Status != CheckStatusOK || repOK.Checks[0].LatencyMs < 0 {
		t.Fatalf("expected L1 ok with non-negative latency, got %+v", repOK.Checks[0])
	}
}

func TestRunDiagnostics_Level2UpstreamFaultMatrix(t *testing.T) {
	t.Setenv(NoRegistryEnvVar, "1")
	t.Setenv(ProbeURLEnvVar, "")

	gw, err := proxy.NewGateway("127.0.0.1:0", config.UpstreamConfig{})
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gw: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	_, deadPort := reserveDiagDeadAddr(t)
	hpOK := newMockDiagHTTPProxy(t, false, "", "")
	hpAuth := newMockDiagHTTPProxy(t, true, "u1", "SecretPass407!")
	hp403 := newMockDiagHTTPProxy(t, false, "", "")
	hp403.overrideCode = 403
	hp502 := newMockDiagHTTPProxy(t, false, "", "")
	hp502.overrideCode = 502
	hpBlack := newMockDiagHTTPProxy(t, false, "", "")
	hpBlack.blackhole = true

	s5OK := newMockDiagSOCKS5Proxy(t, false, "", "")
	s5Auth := newMockDiagSOCKS5Proxy(t, true, "suser", "SecretSocksPass!")
	s5Reject := newMockDiagSOCKS5Proxy(t, false, "", "")
	s5Reject.rejectAll = true
	s5Rep5 := newMockDiagSOCKS5Proxy(t, false, "", "")
	s5Rep5.forceRep = 0x05

	cases := []struct {
		name           string
		up             config.UpstreamConfig
		timeout        time.Duration
		wantStatus     string
		wantKeywords   []string
		forbiddenWords []string
	}{
		{
			name:         "empty_upstream",
			up:           config.UpstreamConfig{},
			wantStatus:   CheckStatusError,
			wantKeywords: []string{"未配置", "upstream"},
		},
		{
			name:         "dead_port_refused",
			up:           config.UpstreamConfig{Type: "http", Host: "127.0.0.1", Port: deadPort},
			wantStatus:   CheckStatusError,
			wantKeywords: []string{"拒绝", "refused"},
		},
		{
			name:       "http_no_auth_ok",
			up:         config.UpstreamConfig{Type: "http", Host: "127.0.0.1", Port: hpOK.port()},
			wantStatus: CheckStatusOK,
		},
		{
			name:       "http_basic_auth_ok",
			up:         config.UpstreamConfig{Type: "http", Host: "127.0.0.1", Port: hpAuth.port(), Username: "u1", Password: "SecretPass407!"},
			wantStatus: CheckStatusOK,
		},
		{
			name:           "http_407_wrong_pass",
			up:             config.UpstreamConfig{Type: "http", Host: "127.0.0.1", Port: hpAuth.port(), Username: "u1", Password: "WrongSecretPassword!"},
			wantStatus:     CheckStatusError,
			wantKeywords:   []string{"407", "认证", "密码"},
			forbiddenWords: []string{"WrongSecretPassword!", "SecretPass407!"},
		},
		{
			name:         "http_403_loopback_policy_degraded",
			up:           config.UpstreamConfig{Type: "http", Host: "127.0.0.1", Port: hp403.port()},
			wantStatus:   CheckStatusDegraded,
			wantKeywords: []string{"403"},
		},
		{
			name:         "http_502_error",
			up:           config.UpstreamConfig{Type: "http", Host: "127.0.0.1", Port: hp502.port()},
			wantStatus:   CheckStatusError,
			wantKeywords: []string{"502"},
		},
		{
			name:       "socks5_no_auth_ok",
			up:         config.UpstreamConfig{Type: "socks5", Host: "127.0.0.1", Port: s5OK.port()},
			wantStatus: CheckStatusOK,
		},
		{
			name:       "socks5_rfc1929_ok",
			up:         config.UpstreamConfig{Type: "socks5", Host: "127.0.0.1", Port: s5Auth.port(), Username: "suser", Password: "SecretSocksPass!"},
			wantStatus: CheckStatusOK,
		},
		{
			name:           "socks5_rfc1929_wrong_pass",
			up:             config.UpstreamConfig{Type: "socks5", Host: "127.0.0.1", Port: s5Auth.port(), Username: "suser", Password: "BadSocksPassword!"},
			wantStatus:     CheckStatusError,
			wantKeywords:   []string{"RFC1929", "认证", "密码"},
			forbiddenWords: []string{"BadSocksPassword!", "SecretSocksPass!"},
		},
		{
			name:         "socks5_0xff_reject",
			up:           config.UpstreamConfig{Type: "socks5", Host: "127.0.0.1", Port: s5Reject.port()},
			wantStatus:   CheckStatusError,
			wantKeywords: []string{"0xFF"},
		},
		{
			name:         "socks5_rep_error",
			up:           config.UpstreamConfig{Type: "socks5", Host: "127.0.0.1", Port: s5Rep5.port()},
			wantStatus:   CheckStatusError,
			wantKeywords: []string{"REP=0x05"},
		},
		{
			name:         "protocol_mismatch_http_on_socks5",
			up:           config.UpstreamConfig{Type: "http", Host: "127.0.0.1", Port: s5OK.port()},
			wantStatus:   CheckStatusError,
			wantKeywords: []string{"协议"},
		},
		{
			name:         "protocol_mismatch_socks5_on_http",
			up:           config.UpstreamConfig{Type: "socks5", Host: "127.0.0.1", Port: hpOK.port()},
			wantStatus:   CheckStatusError,
			wantKeywords: []string{"协议"},
		},
		{
			name:         "blackhole_timeout",
			up:           config.UpstreamConfig{Type: "http", Host: "127.0.0.1", Port: hpBlack.port()},
			timeout:      300 * time.Millisecond,
			wantStatus:   CheckStatusError,
			wantKeywords: []string{"超时", "timeout"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				ListenAddr: gw.ListenAddr(),
				Upstream:   tc.up,
			}
			opts := DiagOptions{
				ScanUpstreams: false,
				NoRegistry:    true,
				Timeout:       tc.timeout,
			}
			start := time.Now()
			rep := RunDiagnosticsWithOptions(context.Background(), gw, cfg, opts)
			elapsed := time.Since(start)
			if tc.timeout > 0 && elapsed > 1200*time.Millisecond {
				t.Fatalf("expected timeout test to converge quickly, took %s", elapsed)
			}
			lvl2 := rep.Checks[1]
			if lvl2.Status != tc.wantStatus {
				t.Fatalf("status mismatch: got %q, want %q; check=%+v", lvl2.Status, tc.wantStatus, lvl2)
			}
			combined := lvl2.Detail + " " + lvl2.Suggestion
			for _, kw := range tc.wantKeywords {
				if !strings.Contains(strings.ToLower(combined), strings.ToLower(kw)) {
					t.Fatalf("expected keyword %q in %q", kw, combined)
				}
			}
			for _, fw := range tc.forbiddenWords {
				if strings.Contains(combined, fw) {
					t.Fatalf("SENSITIVE LEAK: forbidden password %q found in %q", fw, combined)
				}
			}
		})
	}
}

func TestRunDiagnostics_Level3ComplianceDefaultZeroNetwork(t *testing.T) {
	t.Setenv(NoRegistryEnvVar, "1")
	t.Setenv(ProbeURLEnvVar, "")

	pki := newDiagTestPKI(t)
	target := newMockProbeTarget(t, pki)
	hp := newMockDiagHTTPProxy(t, false, "", "")

	cfg := &config.Config{
		ListenAddr: "127.0.0.1:0",
		Upstream:   config.UpstreamConfig{Type: "http", Host: "127.0.0.1", Port: hp.port()},
	}
	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gw: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	rep := RunDiagnostics(context.Background(), gw, cfg, "")
	if rep.OverallStatus != OverallHealthy {
		t.Fatalf("expected healthy overall when L1/L2 ok & L3 skipped, got %+v", rep)
	}
	if len(rep.Checks) != 3 || rep.Checks[2].Status != CheckStatusSkipped {
		t.Fatalf("expected L3 skipped by default, got %+v", rep.Checks)
	}
	if !strings.Contains(rep.Checks[2].Detail, "Google") {
		t.Fatalf("expected compliance explanation in L3 detail, got %q", rep.Checks[2].Detail)
	}
	if target.hits.Load() != 0 {
		t.Fatalf("expected zero network hits on default skipped L3, got %d", target.hits.Load())
	}
}

func TestRunDiagnostics_Level3HTTPSProbeWithCustomCAAndProxyURL(t *testing.T) {
	t.Setenv(NoRegistryEnvVar, "1")
	pki := newDiagTestPKI(t)
	target := newMockProbeTarget(t, pki)
	target.delay.Store(int64(65 * time.Millisecond))

	hp := newMockDiagHTTPProxy(t, false, "", "")
	cfg := &config.Config{
		ListenAddr:  "127.0.0.1:0",
		Upstream:    config.UpstreamConfig{Type: "http", Host: "127.0.0.1", Port: hp.port()},
		BypassHosts: []string{"localhost", "127.0.0.1", "::1"},
	}
	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gw: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	// 测试 127.0.0.1 与 localhost 探针均必须强制经网关+上游（绝不因 ProxyFromEnvironment 绕过）
	for _, host := range []string{"127.0.0.1", "localhost"} {
		t.Run("probe_host_"+host, func(t *testing.T) {
			probeURL := fmt.Sprintf("https://%s:%d/generate_204", host, target.port)
			t.Setenv(ProbeURLEnvVar, probeURL)
			t.Setenv(ProbeCAFileEnvVar, pki.CAFile)

			gwBefore := gw.Stats().SuccessConns
			hpBefore := hp.hits.Load()
			tBefore := target.hits.Load()

			rep := RunDiagnostics(context.Background(), gw, cfg, "")
			if rep.OverallStatus != OverallHealthy {
				t.Fatalf("expected healthy report, got %+v", rep)
			}
			if rep.Checks[2].Status != CheckStatusOK || rep.Checks[2].LatencyMs < 50 {
				t.Fatalf("expected L3 ok with latency >= 50ms under 65ms delay, got %+v", rep.Checks[2])
			}
			// 等待网关异步隧道协程完成尾部关闭记账
			dl := time.Now().Add(2 * time.Second)
			for time.Now().Before(dl) && gw.Stats().SuccessConns <= gwBefore {
				time.Sleep(10 * time.Millisecond)
			}
			if gw.Stats().SuccessConns <= gwBefore || hp.hits.Load() <= hpBefore || target.hits.Load() <= tBefore {
				t.Fatalf("probe bypassed gateway/upstream! gw=%d->%d hp=%d->%d target=%d->%d",
					gwBefore, gw.Stats().SuccessConns, hpBefore, hp.hits.Load(), tBefore, target.hits.Load())
			}

			target.mu.Lock()
			lastRemote := target.remoteAddrs[len(target.remoteAddrs)-1]
			target.mu.Unlock()
			if !hp.hasEgressAddr(lastRemote) {
				t.Fatalf("target remote addr %q not from upstream egress", lastRemote)
			}
		})
	}
}

func TestRunDiagnostics_Level3ProbeFaults(t *testing.T) {
	t.Setenv(NoRegistryEnvVar, "1")
	pki := newDiagTestPKI(t)
	target := newMockProbeTarget(t, pki)
	hp := newMockDiagHTTPProxy(t, false, "", "")

	cfg := &config.Config{
		ListenAddr: "127.0.0.1:0",
		Upstream:   config.UpstreamConfig{Type: "http", Host: "127.0.0.1", Port: hp.port()},
	}
	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gw: %v", err)
	}

	probeURL := fmt.Sprintf("https://127.0.0.1:%d/generate_204", target.port)

	// 1. 未设 CA 文件访问自签靶标 -> TLS/x509 错误
	t.Setenv(ProbeCAFileEnvVar, "")
	repNoCA := RunDiagnosticsWithOptions(context.Background(), gw, cfg, DiagOptions{
		ProbeURL:      probeURL,
		ScanUpstreams: false,
		NoRegistry:    true,
	})
	if repNoCA.Checks[2].Status != CheckStatusError || !strings.Contains(strings.ToLower(repNoCA.Checks[2].Detail), "x509") && !strings.Contains(strings.ToLower(repNoCA.Checks[2].Detail), "tls") {
		t.Fatalf("expected L3 TLS/x509 error without CA, got %+v", repNoCA.Checks[2])
	}

	// 2. 无效 CA 文件
	repBadCA := RunDiagnosticsWithOptions(context.Background(), gw, cfg, DiagOptions{
		ProbeURL:      probeURL,
		ProbeCAFile:   filepath.Join(t.TempDir(), "missing.pem"),
		ScanUpstreams: false,
		NoRegistry:    true,
	})
	if repBadCA.Checks[2].Status != CheckStatusError {
		t.Fatalf("expected L3 error for missing CA file, got %+v", repBadCA.Checks[2])
	}

	// 3. 靶标返回 500 -> L1/L2 ok, L3 error 含 500
	target.overrideStatus.Store(500)
	rep500 := RunDiagnosticsWithOptions(context.Background(), gw, cfg, DiagOptions{
		ProbeURL:      probeURL,
		ProbeCAFile:   pki.CAFile,
		ScanUpstreams: false,
		NoRegistry:    true,
	})
	if rep500.Checks[0].Status != CheckStatusOK || rep500.Checks[1].Status != CheckStatusOK ||
		rep500.Checks[2].Status != CheckStatusError || !strings.Contains(rep500.Checks[2].Detail, "500") {
		t.Fatalf("expected L1/L2 ok and L3 error 500, got %+v", rep500.Checks)
	}

	// 4. 慢靶标超时
	target.overrideStatus.Store(0)
	target.delay.Store(int64(2 * time.Second))
	start := time.Now()
	repSlow := RunDiagnosticsWithOptions(context.Background(), gw, cfg, DiagOptions{
		ProbeURL:      probeURL,
		ProbeCAFile:   pki.CAFile,
		ScanUpstreams: false,
		NoRegistry:    true,
		Timeout:       300 * time.Millisecond,
	})
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("slow probe exceeded timeout bound")
	}
	if repSlow.Checks[2].Status != CheckStatusError || !strings.Contains(strings.ToLower(repSlow.Checks[2].Detail), "timeout") {
		t.Fatalf("expected L3 timeout error, got %+v", repSlow.Checks[2])
	}

	// 5. L1 失败时 L3 绝不绕过网关直连
	target.delay.Store(0)
	_ = gw.Stop(context.Background())
	hitsBefore := target.hits.Load()
	repNoGW := RunDiagnosticsWithOptions(context.Background(), gw, cfg, DiagOptions{
		ProbeURL:      probeURL,
		ProbeCAFile:   pki.CAFile,
		ScanUpstreams: false,
		NoRegistry:    true,
	})
	if repNoGW.Checks[0].Status != CheckStatusError || repNoGW.Checks[2].Status != CheckStatusError {
		t.Fatalf("expected L1 & L3 error when gw stopped, got %+v", repNoGW.Checks)
	}
	if target.hits.Load() != hitsBefore {
		t.Fatalf("BYPASS DETECTED: L3 contacted target directly while L1 failed!")
	}
}

func TestRunDiagnostics_Level4OverallStatusMatrixAndJSONContract(t *testing.T) {
	matrix := []struct {
		statuses []string
		want     string
	}{
		{[]string{CheckStatusOK, CheckStatusOK, CheckStatusSkipped}, OverallHealthy},
		{[]string{CheckStatusOK, CheckStatusOK, CheckStatusOK}, OverallHealthy},
		{[]string{CheckStatusOK, CheckStatusDegraded, CheckStatusSkipped}, OverallDegraded},
		{[]string{CheckStatusOK, CheckStatusDegraded, CheckStatusOK}, OverallDegraded},
		{[]string{CheckStatusError, CheckStatusOK, CheckStatusSkipped}, OverallError},
		{[]string{CheckStatusOK, CheckStatusError, CheckStatusOK}, OverallError},
		{[]string{CheckStatusOK, CheckStatusDegraded, CheckStatusError}, OverallError},
	}
	for _, m := range matrix {
		checks := []CheckItem{
			{Name: "local_gateway", Status: m.statuses[0]},
			{Name: "upstream_handshake", Status: m.statuses[1]},
			{Name: "e2e_probe", Status: m.statuses[2]},
		}
		if got := aggregateOverallStatus(checks); got != m.want {
			t.Fatalf("statuses=%v got %q, want %q", m.statuses, got, m.want)
		}
	}

	// JSON snake_case 与非 nil 空切片断言
	t.Setenv(NoRegistryEnvVar, "1")
	t.Setenv(ProbeURLEnvVar, "")
	rep := RunDiagnosticsWithOptions(context.Background(), nil, &config.Config{ListenAddr: "127.0.0.1:0"}, DiagOptions{
		ScanUpstreams: false,
		NoRegistry:    true,
	})
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"timestamp", "overall_status", "checks", "discovered_upstreams"} {
		if _, ok := parsed[key]; !ok {
			t.Fatalf("missing key %q in DiagReport JSON: %s", key, string(raw))
		}
	}
	if !strings.Contains(string(raw), `"discovered_upstreams":[]`) {
		t.Fatalf("expected non-null empty array for discovered_upstreams, got: %s", string(raw))
	}
}

func TestRunDiagnostics_Level2SlowSOCKS5WithinBudget(t *testing.T) {
	t.Setenv(NoRegistryEnvVar, "1")
	t.Setenv(ProbeURLEnvVar, "")

	// 模拟一个慢速真实 SOCKS5 上游（420ms 后回复 {0x05, 0x00}，且 CONNECT 返回域名类型 BND.ADDR=0x03）
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				time.Sleep(420 * time.Millisecond)
				_, _ = conn.Write([]byte{0x05, 0x00})

				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[0] != 0x05 {
					return
				}
				var ip4 [4]byte
				var pb [2]byte
				_, _ = io.ReadFull(conn, ip4[:])
				_, _ = io.ReadFull(conn, pb[:])

				targetAddr := net.JoinHostPort(net.IP(ip4[:]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(pb[:]))))
				up, err := net.DialTimeout("tcp", targetAddr, time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				// 回复 ATYP=0x03 域名形式 BND.ADDR 验证协议字节完整消费
				bndDomain := "slow.socks5.local"
				rep := []byte{0x05, 0x00, 0x00, 0x03, byte(len(bndDomain))}
				rep = append(rep, bndDomain...)
				rep = append(rep, 0x00, 0x00)
				_, _ = conn.Write(rep)
			}(c)
		}
	}()

	s5Port := ln.Addr().(*net.TCPAddr).Port
	cfg := &config.Config{
		ListenAddr: "127.0.0.1:0",
		Upstream: config.UpstreamConfig{
			Type: config.UpstreamTypeSOCKS5,
			Host: "127.0.0.1",
			Port: s5Port,
		},
	}

	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gw: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	rep := RunDiagnosticsWithOptions(context.Background(), gw, cfg, DiagOptions{
		ScanUpstreams: false,
		NoRegistry:    true,
		Timeout:       2 * time.Second,
	})
	lvl2 := rep.Checks[1]
	if lvl2.Status != CheckStatusOK {
		t.Fatalf("expected slow SOCKS5 (420ms within 2s budget) L2 check to pass, got %+v", lvl2)
	}
	if rep.OverallStatus != OverallHealthy {
		t.Fatalf("expected overall healthy, got %+v", rep)
	}

	// 验证纯黑洞 SOCKS5 超时不误报 HTTP 协议错配
	bhLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bhLn.Close()
	go func() {
		for {
			c, err := bhLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				time.Sleep(5 * time.Second)
			}(c)
		}
	}()
	bhCfg := &config.Config{
		ListenAddr: gw.ListenAddr(),
		Upstream: config.UpstreamConfig{
			Type: config.UpstreamTypeSOCKS5,
			Host: "127.0.0.1",
			Port: bhLn.Addr().(*net.TCPAddr).Port,
		},
	}
	repBH := RunDiagnosticsWithOptions(context.Background(), gw, bhCfg, DiagOptions{
		ScanUpstreams: false,
		NoRegistry:    true,
		Timeout:       300 * time.Millisecond,
	})
	if repBH.Checks[1].Status != CheckStatusError || !strings.Contains(strings.ToLower(repBH.Checks[1].Detail), "timeout") {
		t.Fatalf("expected blackhole SOCKS5 timeout error, got %+v", repBH.Checks[1])
	}
	if strings.Contains(repBH.Checks[1].Detail, "HTTP 代理") {
		t.Fatalf("blackhole SOCKS5 must not misreport HTTP proxy mismatch, got %+v", repBH.Checks[1])
	}
}

func TestRunDiagnostics_Level3HTTPS407AndShortTimeoutSystemProxy(t *testing.T) {
	t.Setenv(NoRegistryEnvVar, "1")
	pki := newDiagTestPKI(t)
	target := newMockProbeTarget(t, pki)

	// 1. HTTPS 探针遇到上游 HTTP 407 认证失败，必须准确归类到 407 专属诊断
	hpAuth := newMockDiagHTTPProxy(t, true, "user", "correct-pass")
	cfg := &config.Config{
		ListenAddr: "127.0.0.1:0",
		Upstream: config.UpstreamConfig{
			Type:     "http",
			Host:     "127.0.0.1",
			Port:     hpAuth.port(),
			Username: "user",
			Password: "wrong-pass",
		},
	}
	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gw: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	probeURL := fmt.Sprintf("https://127.0.0.1:%d/generate_204", target.port)
	rep := RunDiagnosticsWithOptions(context.Background(), gw, cfg, DiagOptions{
		ProbeURL:      probeURL,
		ProbeCAFile:   pki.CAFile,
		ScanUpstreams: false,
		NoRegistry:    true,
	})
	if len(rep.Checks) != 3 || rep.Checks[2].Status != CheckStatusError {
		t.Fatalf("expected L3 error, got %+v", rep.Checks)
	}
	if !strings.Contains(rep.Checks[2].Detail, "407") {
		t.Fatalf("expected HTTPS 407 classified into dedicated 407 detail, got: %+v", rep.Checks[2])
	}

	// 2. probeSOCKS5Greeting 在极短 ctx 下立即被中断而不阻塞
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stallLn.Close()
	go func() {
		for {
			c, err := stallLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				time.Sleep(2 * time.Second)
			}(c)
		}
	}()
	c, err := net.DialTimeout("tcp", stallLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	shortCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	if got := probeSOCKS5Greeting(shortCtx, c, 2*time.Second); got != "" {
		t.Fatalf("expected empty protocol on canceled ctx, got %q", got)
	}
	if time.Since(t0) > 400*time.Millisecond {
		t.Fatalf("probeSOCKS5Greeting ignored ctx cancellation and blocked for %v", time.Since(t0))
	}
}

func TestRunDiagnostics_Level2BracketedIPv6Upstream(t *testing.T) {
	t.Setenv(NoRegistryEnvVar, "1")
	t.Setenv(ProbeURLEnvVar, "")

	// 1. [::1] HTTP 上游 L2 握手（含带前后空白形式）
	lnHTTP6, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("listen tcp6 [::1]:0 failed: %v", err)
	}
	defer lnHTTP6.Close()
	srv6 := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			dst, err := net.DialTimeout("tcp", r.Host, time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj := w.(http.Hijacker)
			c, _, _ := hj.Hijack()
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
			go func() { _, _ = io.Copy(dst, c); _ = dst.Close() }()
			go func() { _, _ = io.Copy(c, dst); _ = c.Close() }()
		}),
	}
	go func() { _ = srv6.Serve(lnHTTP6) }()
	defer srv6.Close()

	http6Port := lnHTTP6.Addr().(*net.TCPAddr).Port
	gw, err := proxy.NewGateway("127.0.0.1:0", config.UpstreamConfig{
		Type: config.UpstreamTypeHTTP,
		Host: "[::1]",
		Port: http6Port,
	})
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gw for [::1]: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	for _, host := range []string{"[::1]", " [::1] "} {
		cfg := &config.Config{
			ListenAddr: gw.ListenAddr(),
			Upstream: config.UpstreamConfig{
				Type: config.UpstreamTypeHTTP,
				Host: host,
				Port: http6Port,
			},
		}
		rep := RunDiagnosticsWithOptions(context.Background(), gw, cfg, DiagOptions{
			ScanUpstreams: false,
			NoRegistry:    true,
			Timeout:       2 * time.Second,
		})

		if len(rep.Checks) < 2 || rep.Checks[1].Status != CheckStatusOK {
			t.Fatalf("L2 diag for %q failed: %+v", host, rep.Checks)
		}
		if strings.Contains(rep.Checks[1].Detail, "[[") {
			t.Fatalf("L2 diag detail contains double brackets: %q", rep.Checks[1].Detail)
		}
		if rep.OverallStatus != OverallHealthy {
			t.Fatalf("expected OverallHealthy for %q, got %+v", host, rep)
		}
	}

	// 2. [::1] SOCKS5 上游 L2 握手
	lnS5, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("listen tcp6 [::1]:0 socks5 failed: %v", err)
	}
	defer lnS5.Close()
	go func() {
		for {
			c, err := lnS5.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
					return
				}
				var ip4 [4]byte
				var pb [2]byte
				_, _ = io.ReadFull(conn, ip4[:])
				_, _ = io.ReadFull(conn, pb[:])
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
			}(c)
		}
	}()

	s5Cfg := &config.Config{
		ListenAddr: "127.0.0.1:0",
		Upstream: config.UpstreamConfig{
			Type: config.UpstreamTypeSOCKS5,
			Host: "[::1]",
			Port: lnS5.Addr().(*net.TCPAddr).Port,
		},
	}
	gwS5, err := proxy.NewGateway("127.0.0.1:0", s5Cfg.Upstream)
	if err != nil || gwS5.Start() != nil {
		t.Fatalf("start s5 gw: %v", err)
	}
	defer func() { _ = gwS5.Stop(context.Background()) }()
	repS5 := RunDiagnosticsWithOptions(context.Background(), gwS5, s5Cfg, DiagOptions{
		ScanUpstreams: false,
		NoRegistry:    true,
		Timeout:       2 * time.Second,
	})
	if repS5.Checks[1].Status != CheckStatusOK || repS5.OverallStatus != OverallHealthy {
		t.Fatalf("L2 SOCKS5 [::1] diag failed: %+v", repS5)
	}

	// 3. 带 zone 标识的 [fe80::1%eth0] 在 L2 中规范化为 [fe80::1%eth0]:port，绝不拼出 [[...]]
	zoneItem := runLevel2UpstreamHandshake(context.Background(), &config.Config{
		Upstream: config.UpstreamConfig{
			Type: config.UpstreamTypeHTTP,
			Host: "[fe80::1%eth0]",
			Port: 65432,
		},
	})
	if strings.Contains(zoneItem.Detail, "[[") || !strings.Contains(zoneItem.Detail, "[fe80::1%eth0]:65432") {
		t.Fatalf("unexpected zone IPv6 L2 address formatting in detail: %q", zoneItem.Detail)
	}
}
