package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

type testPKI struct {
	RootCert   *x509.Certificate
	RootPool   *x509.CertPool
	ServerCert tls.Certificate
	LeafDER    []byte
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "AGY-Proxy-Test-Root-CA"},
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
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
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

	return &testPKI{
		RootCert:   caCert,
		RootPool:   pool,
		ServerCert: srvCert,
		LeafDER:    srvDER,
	}
}

type mockHTTPUpstream struct {
	ln              net.Listener
	requireAuth     bool
	username        string
	password        string
	mode            atomic.Value // "normal" | "blackhole" | "force_502" | "rst_midstream"
	rstAfterBytes   int64
	hits            atomic.Int64
	egressMu        sync.Mutex
	egressAddrs     map[string]struct{}
	lastHeaderAudit atomic.Value
}

func newMockHTTPUpstream(t *testing.T, requireAuth bool, user, pass string) *mockHTTPUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockHTTPUpstream{
		ln:            ln,
		requireAuth:   requireAuth,
		username:      user,
		password:      pass,
		rstAfterBytes: 64,
		egressAddrs:   make(map[string]struct{}),
	}
	m.mode.Store("normal")
	go m.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return m
}

func (m *mockHTTPUpstream) setMode(mode string) { m.mode.Store(mode) }
func (m *mockHTTPUpstream) hostPort() (string, int) {
	ta := m.ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", ta.Port
}
func (m *mockHTTPUpstream) addr() string { return m.ln.Addr().String() }

func (m *mockHTTPUpstream) serve() {
	for {
		c, err := m.ln.Accept()
		if err != nil {
			return
		}
		go m.handle(c)
	}
}

func (m *mockHTTPUpstream) handle(c net.Conn) {
	defer c.Close()
	mode, _ := m.mode.Load().(string)
	if mode == "blackhole" {
		time.Sleep(15 * time.Second)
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
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte(m.username+":"+m.password))
		if req.Header.Get("Proxy-Authorization") != want {
			_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"mock\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
	}
	if mode == "force_502" {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	if strings.EqualFold(req.Method, http.MethodConnect) {
		dialTarget := req.RequestURI
		if h, p, err := net.SplitHostPort(dialTarget); err == nil && strings.EqualFold(h, "mock-target.agy.test") {
			dialTarget = net.JoinHostPort("127.0.0.1", p)
		}
		up, err := net.DialTimeout("tcp", dialTarget, 3*time.Second)
		if err != nil {
			_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		defer up.Close()
		m.egressMu.Lock()
		m.egressAddrs[up.LocalAddr().String()] = struct{}{}
		m.egressMu.Unlock()

		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if mode == "rst_midstream" {
			buf := make([]byte, m.rstAfterBytes)
			_, _ = io.ReadFull(&peekReader{br: br, c: c}, buf)
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			return
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(up, &peekReader{br: br, c: c})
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
		return
	}

	// 明文 HTTP 代理请求
	m.lastHeaderAudit.Store(req.Header.Get("X-Custom-Header"))
	req.RequestURI = ""
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	tr := &http.Transport{
		DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer resp.Body.Close()
	_ = resp.Write(c)
}

type peekReader struct {
	br *bufio.Reader
	c  net.Conn
}

func (p *peekReader) Read(b []byte) (int, error) {
	return p.br.Read(b)
}

type mockSOCKS5Upstream struct {
	ln          net.Listener
	requireAuth bool
	username    string
	password    string
	rejectAll   bool
	forceRep    byte
	hits        atomic.Int64
	authOK      atomic.Int64
}

func newMockSOCKS5Upstream(t *testing.T, requireAuth bool, user, pass string) *mockSOCKS5Upstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockSOCKS5Upstream{
		ln:          ln,
		requireAuth: requireAuth,
		username:    user,
		password:    pass,
	}
	go m.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return m
}

func (m *mockSOCKS5Upstream) hostPort() (string, int) {
	ta := m.ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", ta.Port
}
func (m *mockSOCKS5Upstream) addr() string { return m.ln.Addr().String() }

func (m *mockSOCKS5Upstream) serve() {
	for {
		c, err := m.ln.Accept()
		if err != nil {
			return
		}
		go m.handle(c)
	}
}

func (m *mockSOCKS5Upstream) handle(c net.Conn) {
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
		hasUserPass := false
		for _, mm := range methods {
			if mm == 0x02 {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			_, _ = c.Write([]byte{0x05, 0xFF})
			return
		}
		_, _ = c.Write([]byte{0x05, 0x02})
		var ah [2]byte
		if _, err := io.ReadFull(c, ah[:]); err != nil || ah[0] != 0x01 {
			return
		}
		u := make([]byte, ah[1])
		if _, err := io.ReadFull(c, u); err != nil {
			return
		}
		var pl [1]byte
		if _, err := io.ReadFull(c, pl[:]); err != nil {
			return
		}
		p := make([]byte, pl[0])
		if _, err := io.ReadFull(c, p); err != nil {
			return
		}
		if string(u) != m.username || string(p) != m.password {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		m.authOK.Add(1)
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
		if _, err := io.ReadFull(c, ip4[:]); err != nil {
			return
		}
		host = net.IP(ip4[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		d := make([]byte, l[0])
		if _, err := io.ReadFull(c, d); err != nil {
			return
		}
		host = string(d)
	case 0x04:
		var ip6 [16]byte
		if _, err := io.ReadFull(c, ip6[:]); err != nil {
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb[:])

	m.hits.Add(1)
	if m.forceRep != 0 {
		_, _ = c.Write([]byte{0x05, m.forceRep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	up, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, c)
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

type mockTarget struct {
	ln          net.Listener
	hits        atomic.Int64
	lastHeader  atomic.Value
	srv         *http.Server
	port        int
	isHTTPS     bool
	customReply []byte
}

func newMockTarget(t *testing.T, pki *testPKI) *mockTarget {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mt := &mockTarget{
		ln:      ln,
		port:    ln.Addr().(*net.TCPAddr).Port,
		isHTTPS: pki != nil,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		mt.hits.Add(1)
		mt.lastHeader.Store(r.Header.Get("X-Trace-Header"))
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "pong:%s", r.URL.RawQuery)
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		mt.hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"len":%d,"sha256":"%s"}`, len(body), hex.EncodeToString(sum[:]))
	})
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		mt.hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})

	mt.srv = &http.Server{Handler: mux}
	if pki != nil {
		mt.srv.TLSConfig = &tls.Config{
			Certificates: []tls.Certificate{pki.ServerCert},
			MinVersion:   tls.VersionTLS12,
		}
		tlsLn := tls.NewListener(ln, mt.srv.TLSConfig)
		go func() { _ = mt.srv.Serve(tlsLn) }()
	} else {
		go func() { _ = mt.srv.Serve(ln) }()
	}
	t.Cleanup(func() { _ = mt.srv.Close() })
	return mt
}

func (m *mockTarget) url(path string) string {
	scheme := "http"
	if m.isHTTPS {
		scheme = "https"
	}
	return fmt.Sprintf("%s://127.0.0.1:%d%s", scheme, m.port, path)
}

func newHTTPProxyClient(proxyAddr string, pki *testPKI) *http.Client {
	u, _ := url.Parse("http://" + proxyAddr)
	tr := &http.Transport{
		Proxy:             http.ProxyURL(u),
		DisableKeepAlives: true,
	}
	if pki != nil {
		tr.TLSClientConfig = &tls.Config{
			RootCAs:    pki.RootPool,
			MinVersion: tls.VersionTLS12,
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
	}
}

func dialSOCKS5Raw(proxyAddr string, atyp byte, host string, port int) (net.Conn, byte, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return nil, 0, err
	}
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = c.Close()
		return nil, 0, err
	}
	var sel [2]byte
	if _, err := io.ReadFull(c, sel[:]); err != nil || sel != [2]byte{0x05, 0x00} {
		_ = c.Close()
		return nil, 0, fmt.Errorf("greeting failed: sel=%x err=%v", sel, err)
	}
	pkt := []byte{0x05, 0x01, 0x00, atyp}
	switch atyp {
	case 0x01:
		pkt = append(pkt, net.ParseIP(host).To4()...)
	case 0x03:
		pkt = append(pkt, byte(len(host)))
		pkt = append(pkt, host...)
	case 0x04:
		pkt = append(pkt, net.ParseIP(host).To16()...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	pkt = append(pkt, pb[:]...)
	if _, err := c.Write(pkt); err != nil {
		_ = c.Close()
		return nil, 0, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		_ = c.Close()
		return nil, 0, err
	}
	switch hdr[3] {
	case 0x01:
		_, _ = io.ReadFull(c, make([]byte, 6))
	case 0x04:
		_, _ = io.ReadFull(c, make([]byte, 18))
	case 0x03:
		var dl [1]byte
		_, _ = io.ReadFull(c, dl[:])
		_, _ = io.ReadFull(c, make([]byte, int(dl[0])+2))
	}
	if hdr[1] != 0x00 {
		_ = c.Close()
		return nil, hdr[1], nil
	}
	_ = c.SetDeadline(time.Time{})
	return c, 0x00, nil
}

func reserveDeadAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestGateway_LifecycleAndHotReload(t *testing.T) {
	pki := newTestPKI(t)
	target := newMockTarget(t, pki)

	hp := newMockHTTPUpstream(t, false, "", "")
	hpHost, hpPort := hp.hostPort()

	s5 := newMockSOCKS5Upstream(t, true, "u-hot", "p-hot")
	s5Host, s5Port := s5.hostPort()

	baseGoroutines := runtime.NumGoroutine()

	gw1, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
		Type: config.UpstreamTypeHTTP,
		Host: hpHost,
		Port: hpPort,
	})
	if err != nil {
		t.Fatalf("NewGateway failed: %v", err)
	}
	if gw1.ListenAddr() != "" {
		t.Fatalf("expected empty ListenAddr before Start, got %q", gw1.ListenAddr())
	}
	if err := gw1.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if err := gw1.Start(); err != ErrGatewayAlreadyRunning {
		t.Fatalf("expected ErrGatewayAlreadyRunning on double Start, got %v", err)
	}

	addr1 := gw1.ListenAddr()
	_, p1, err := net.SplitHostPort(addr1)
	if err != nil || p1 == "0" || p1 == "" {
		t.Fatalf("expected ephemeral non-zero port, got %q err=%v", addr1, err)
	}

	// 端口冲突检测 + 多实例并存
	gwConflict, err := NewGateway(addr1, config.UpstreamConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := gwConflict.Start(); err == nil {
		_ = gwConflict.Stop(context.Background())
		t.Fatalf("expected port conflict error starting second gateway on %s", addr1)
	}

	gw2, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
		Type: config.UpstreamTypeHTTP,
		Host: hpHost,
		Port: hpPort,
	})
	if err != nil || gw2.Start() != nil {
		t.Fatalf("second independent gateway failed: %v", err)
	}
	defer func() {
		_ = gw2.Stop(context.Background())
	}()
	if gw2.ListenAddr() == addr1 {
		t.Fatalf("expected distinct ports for multi-instance gateways")
	}

	// 1. 经 HTTP 上游请求
	client1 := newHTTPProxyClient(addr1, pki)
	resp, err := client1.Get(target.url("/ping?step=1"))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("step1 via HTTP upstream failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()
	if hp.hits.Load() != 1 {
		t.Fatalf("expected hp hits=1, got %d", hp.hits.Load())
	}

	// 2. 运行期拒绝非法配置（含控制字符），且原配置不受破坏
	if err := gw1.SetUpstream(config.UpstreamConfig{
		Type:     "socks5",
		Host:     s5Host,
		Port:     s5Port,
		Username: "bad\r\nuser",
	}); err == nil {
		t.Fatalf("expected SetUpstream to reject control characters")
	}
	if gw1.Upstream().Type != config.UpstreamTypeHTTP {
		t.Fatalf("upstream mutated after invalid SetUpstream")
	}

	// 3. 热更新为带认证的 SOCKS5 上游
	if err := gw1.SetUpstream(config.UpstreamConfig{
		Type:     config.UpstreamTypeSOCKS5,
		Host:     s5Host,
		Port:     s5Port,
		Username: "u-hot",
		Password: "p-hot",
	}); err != nil {
		t.Fatalf("SetUpstream valid socks5 failed: %v", err)
	}

	resp2, err := client1.Get(target.url("/ping?step=2"))
	if err != nil || resp2.StatusCode != 200 {
		t.Fatalf("step2 via hot-reloaded SOCKS5 upstream failed: resp=%v err=%v", resp2, err)
	}
	resp2.Body.Close()
	if s5.hits.Load() != 1 || s5.authOK.Load() != 1 {
		t.Fatalf("expected socks5 hits=1 authOK=1, got hits=%d auth=%d", s5.hits.Load(), s5.authOK.Load())
	}

	// 4. Stop(ctx) 释放端口及挂起连接，零 goroutine 泄漏
	hangConn, err := net.Dial("tcp", addr1)
	if err == nil {
		// 故意挂起半个连接验证 Stop 强关
		_, _ = hangConn.Write([]byte("CONNECT "))
		defer hangConn.Close()
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := gw1.Stop(stopCtx); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if err := gw1.Stop(stopCtx); err != nil {
		t.Fatalf("idempotent Stop failed: %v", err)
	}
	if gw1.Stats().Running || gw1.ListenAddr() != "" {
		t.Fatalf("expected stopped state, got stats=%+v addr=%q", gw1.Stats(), gw1.ListenAddr())
	}
	if c, err := net.DialTimeout("tcp", addr1, 200*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatalf("port %s still accepting after Stop", addr1)
	}

	_ = gw2.Stop(stopCtx)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if cur := runtime.NumGoroutine(); cur > baseGoroutines+6 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, cur)
	}
}

func TestGateway_ProtocolSniffAndMalformed(t *testing.T) {
	pki := newTestPKI(t)
	httpsTarget := newMockTarget(t, pki)
	plainTarget := newMockTarget(t, nil)

	s5 := newMockSOCKS5Upstream(t, false, "", "")
	s5Host, s5Port := s5.hostPort()

	gw, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
		Type: config.UpstreamTypeSOCKS5,
		Host: s5Host,
		Port: s5Port,
	}, WithHandshakeTimeout(time.Second))
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gateway failed: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()
	addr := gw.ListenAddr()

	// 1. 明文 HTTP 经 SOCKS5 上游转发
	plainClient := newHTTPProxyClient(addr, nil)
	resp, err := plainClient.Get(plainTarget.url("/ping?plain=1"))
	if err != nil {
		t.Fatalf("plain HTTP via SOCKS5 upstream failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "pong:plain=1" {
		t.Fatalf("unexpected plain response: code=%d body=%q", resp.StatusCode, string(body))
	}

	// 2. HTTPS CONNECT 经 SOCKS5 上游转发
	httpsClient := newHTTPProxyClient(addr, pki)
	respH, err := httpsClient.Get(httpsTarget.url("/ping?tls=1"))
	if err != nil || respH.StatusCode != 200 {
		t.Fatalf("HTTPS CONNECT via SOCKS5 upstream failed: %v", err)
	}
	respH.Body.Close()

	// 3. SOCKS5 入站 IPv4 (0x01), Domain (0x03), IPv6 (0x04)
	for _, tc := range []struct {
		name string
		atyp byte
		host string
	}{
		{"IPv4", 0x01, "127.0.0.1"},
		{"Domain", 0x03, "localhost"},
	} {
		t.Run("SOCKS5_"+tc.name, func(t *testing.T) {
			c, rep, err := dialSOCKS5Raw(addr, tc.atyp, tc.host, plainTarget.port)
			if err != nil || rep != 0x00 {
				t.Fatalf("socks5 %s failed: rep=0x%02x err=%v", tc.name, rep, err)
			}
			defer c.Close()
			_, _ = fmt.Fprintf(c, "GET /ping?s5=%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n", tc.name, plainTarget.port)
			r, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			if !strings.Contains(string(b), "s5="+tc.name) {
				t.Fatalf("unexpected body: %q", string(b))
			}
		})
	}

	// IPv6 ATYP 0x04 监听回环测试
	if ln6, err := net.Listen("tcp", "[::1]:0"); err == nil {
		port6 := ln6.Addr().(*net.TCPAddr).Port
		go func() {
			for {
				c, err := ln6.Accept()
				if err != nil {
					return
				}
				_, _ = io.WriteString(c, "V6OK")
				_ = c.Close()
			}
		}()
		t.Cleanup(func() { _ = ln6.Close() })

		c6, rep6, err := dialSOCKS5Raw(addr, 0x04, "::1", port6)
		if err != nil || rep6 != 0x00 {
			t.Fatalf("socks5 IPv6 failed: rep=0x%02x err=%v", rep6, err)
		}
		got, _ := io.ReadAll(c6)
		_ = c6.Close()
		if string(got) != "V6OK" {
			t.Fatalf("expected V6OK, got %q", string(got))
		}
	}

	// 4. 非法首字节 (0xFF, 0x04, 0x16) 快速断开
	for _, garbage := range [][]byte{
		{0xFF, 0x00, 0xAA, 0x55},
		{0x04, 0x01, 0x00, 0x50},
		{0x16, 0x03, 0x01, 0x00},
	} {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write(garbage)
		_, readErr := io.ReadAll(c)
		_ = c.Close()
		if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("garbage bytes %x hung instead of closing promptly", garbage)
		}
	}

	// 5. SOCKS5 拒绝非 0x00 认证方法 -> 0x05 0xFF
	{
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write([]byte{0x05, 0x01, 0x01})
		var rep [2]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			_ = c.Close()
			t.Fatal(err)
		}
		_ = c.Close()
		if rep != [2]byte{0x05, 0xFF} {
			t.Fatalf("expected 0x05 0xFF, got %x", rep)
		}
	}

	// 6. SOCKS5 拒绝 BIND (0x02) & UDP (0x03) -> REP 0x07；未知 ATYP -> REP 0x08
	for _, cmd := range []byte{0x02, 0x03} {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var sel [2]byte
		_, _ = io.ReadFull(c, sel[:])
		_, _ = c.Write([]byte{0x05, cmd, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
		var rep [4]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			_ = c.Close()
			t.Fatal(err)
		}
		_ = c.Close()
		if rep[1] != 0x07 {
			t.Fatalf("cmd=0x%02x expected REP=0x07, got 0x%02x", cmd, rep[1])
		}
	}
	{
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var sel [2]byte
		_, _ = io.ReadFull(c, sel[:])
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x09, 127, 0, 0, 1, 0, 80})
		var rep [4]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			_ = c.Close()
			t.Fatal(err)
		}
		_ = c.Close()
		if rep[1] != 0x08 {
			t.Fatalf("unknown ATYP expected REP=0x08, got 0x%02x", rep[1])
		}
	}

	// 7. 畸形 HTTP 请求 -> 400 Bad Request
	{
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(c, "GET BADREQUESTLINE\r\n\r\n")
		respRaw, _ := io.ReadAll(c)
		_ = c.Close()
		if !strings.Contains(string(respRaw), "400 Bad Request") {
			t.Fatalf("expected 400 Bad Request, got %q", string(respRaw))
		}
	}
}

func TestGateway_NoSilentDirect_ErrorMapping(t *testing.T) {
	pki := newTestPKI(t)
	target := newMockTarget(t, pki)
	plainTarget := newMockTarget(t, nil)
	targetAddr := fmt.Sprintf("127.0.0.1:%d", target.port)

	gw, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{},
		WithDialTimeout(250*time.Millisecond),
		WithHandshakeTimeout(500*time.Millisecond),
	)
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gateway failed: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()
	addr := gw.ListenAddr()

	sendRawHTTP := func(rawReq string) string {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c, rawReq)
		b, _ := io.ReadAll(c)
		return string(b)
	}

	// 1. 空上游：即使目标为 127.0.0.1（在默认 BypassHosts 中）也必须拦截返回 503 / 0x02，绝不静默直连！
	resConnect := sendRawHTTP(fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr))
	if !strings.HasPrefix(resConnect, "HTTP/1.1 503 ") {
		t.Fatalf("empty upstream CONNECT expected 503, got %q", resConnect)
	}
	resPlain := sendRawHTTP(fmt.Sprintf("GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", plainTarget.url("/ping"), plainTarget.port))
	if !strings.HasPrefix(resPlain, "HTTP/1.1 503 ") {
		t.Fatalf("empty upstream plain HTTP expected 503, got %q", resPlain)
	}
	if _, rep, err := dialSOCKS5Raw(addr, 0x01, "127.0.0.1", target.port); err != nil || rep != 0x02 {
		t.Fatalf("empty upstream SOCKS5 expected REP=0x02, got rep=0x%02x err=%v", rep, err)
	}
	if target.hits.Load() != 0 || plainTarget.hits.Load() != 0 {
		t.Fatalf("SILENT DIRECT LEAK: hits target=%d plain=%d", target.hits.Load(), plainTarget.hits.Load())
	}

	// 2. 上游拒连（死端口）-> HTTP 502, SOCKS5 0x05
	deadAddr := reserveDeadAddr(t)
	dHost, dPortStr, _ := net.SplitHostPort(deadAddr)
	dPort, _ := strconv.Atoi(dPortStr)
	_ = gw.SetUpstream(config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: dHost, Port: dPort})
	if res := sendRawHTTP(fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)); !strings.HasPrefix(res, "HTTP/1.1 502 ") {
		t.Fatalf("refused upstream expected 502, got %q", res)
	}
	if _, rep, err := dialSOCKS5Raw(addr, 0x01, "127.0.0.1", target.port); err != nil || rep != 0x05 {
		t.Fatalf("refused upstream SOCKS5 expected REP=0x05, got rep=0x%02x err=%v", rep, err)
	}

	// 3. HTTP 上游 407 认证失败 -> HTTP 407, SOCKS5 0x02
	hpAuth := newMockHTTPUpstream(t, true, "alice", "secret-pass-407")
	hpHost, hpPort := hpAuth.hostPort()
	_ = gw.SetUpstream(config.UpstreamConfig{
		Type:     config.UpstreamTypeHTTP,
		Host:     hpHost,
		Port:     hpPort,
		Username: "alice",
		Password: "wrong-secret-password",
	})
	if res := sendRawHTTP(fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)); !strings.HasPrefix(res, "HTTP/1.1 407 ") {
		t.Fatalf("407 upstream CONNECT expected 407, got %q", res)
	}
	if res := sendRawHTTP(fmt.Sprintf("GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", plainTarget.url("/ping"), plainTarget.port)); !strings.HasPrefix(res, "HTTP/1.1 407 ") {
		t.Fatalf("407 upstream plain HTTP expected 407, got %q", res)
	}
	if _, rep, err := dialSOCKS5Raw(addr, 0x01, "127.0.0.1", target.port); err != nil || rep != 0x02 {
		t.Fatalf("407 upstream SOCKS5 expected REP=0x02, got rep=0x%02x err=%v", rep, err)
	}

	// 4. SOCKS5 上游 RFC1929 认证失败 -> HTTP 407, SOCKS5 0x02
	s5Auth := newMockSOCKS5Upstream(t, true, "bob", "bob-pass-ok")
	s5Host, s5Port := s5Auth.hostPort()
	_ = gw.SetUpstream(config.UpstreamConfig{
		Type:     config.UpstreamTypeSOCKS5,
		Host:     s5Host,
		Port:     s5Port,
		Username: "bob",
		Password: "bad-bob-password",
	})
	if res := sendRawHTTP(fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)); !strings.HasPrefix(res, "HTTP/1.1 407 ") {
		t.Fatalf("RFC1929 fail CONNECT expected 407, got %q", res)
	}
	if _, rep, err := dialSOCKS5Raw(addr, 0x01, "127.0.0.1", target.port); err != nil || rep != 0x02 {
		t.Fatalf("RFC1929 fail SOCKS5 expected REP=0x02, got rep=0x%02x err=%v", rep, err)
	}

	// 5. 上游黑洞超时 -> HTTP 504, SOCKS5 0x06
	hpBlack := newMockHTTPUpstream(t, false, "", "")
	hpBlack.setMode("blackhole")
	bhHost, bhPort := hpBlack.hostPort()
	_ = gw.SetUpstream(config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: bhHost, Port: bhPort})
	if res := sendRawHTTP(fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)); !strings.HasPrefix(res, "HTTP/1.1 504 ") {
		t.Fatalf("blackhole upstream expected 504, got %q", res)
	}
	if _, rep, err := dialSOCKS5Raw(addr, 0x01, "127.0.0.1", target.port); err != nil || rep != 0x06 {
		t.Fatalf("blackhole upstream SOCKS5 expected REP=0x06, got rep=0x%02x err=%v", rep, err)
	}

	// 6. 上游返回 502 / 协议错配 -> HTTP 502, SOCKS5 0x01
	hpBlack.setMode("force_502")
	if res := sendRawHTTP(fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)); !strings.HasPrefix(res, "HTTP/1.1 502 ") {
		t.Fatalf("502 upstream expected 502, got %q", res)
	}
	if _, rep, err := dialSOCKS5Raw(addr, 0x01, "127.0.0.1", target.port); err != nil || rep != 0x01 {
		t.Fatalf("502 upstream SOCKS5 expected REP=0x01, got rep=0x%02x err=%v", rep, err)
	}

	// 确保全程没有任何直连泄露到达靶标
	if target.hits.Load() != 0 || plainTarget.hits.Load() != 0 {
		t.Fatalf("SILENT DIRECT LEAK: hits target=%d plain=%d", target.hits.Load(), plainTarget.hits.Load())
	}

	// 7. 上游中流 RST 恢复性验证
	hpRST := newMockHTTPUpstream(t, false, "", "")
	hpRST.setMode("rst_midstream")
	rstHost, rstPort := hpRST.hostPort()
	_ = gw.SetUpstream(config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: rstHost, Port: rstPort})
	client := newHTTPProxyClient(addr, pki)
	if resp, err := client.Post(target.url("/echo"), "text/plain", strings.NewReader(strings.Repeat("Z", 512))); err == nil {
		resp.Body.Close()
		t.Fatalf("expected error on mid-stream RST")
	}
	hpRST.setMode("normal")
	respOK, err := client.Get(target.url("/ping?recovered=yes"))
	if err != nil || respOK.StatusCode != 200 {
		t.Fatalf("gateway did not recover after RST: resp=%v err=%v", respOK, err)
	}
	respOK.Body.Close()
}

func TestGateway_TransparentTunnelAndHalfClose(t *testing.T) {
	pki := newTestPKI(t)
	target := newMockTarget(t, pki)
	hp := newMockHTTPUpstream(t, false, "", "")
	hpHost, hpPort := hp.hostPort()

	gw, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
		Type: config.UpstreamTypeHTTP,
		Host: hpHost,
		Port: hpPort,
	})
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gateway failed: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()
	addr := gw.ListenAddr()

	// 1. 严格透明隧道校验（绝无 TLS MITM / 头篡改）
	var observedLeaf []byte
	u, _ := url.Parse("http://" + addr)
	tr := &http.Transport{
		Proxy:             http.ProxyURL(u),
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			RootCAs:    pki.RootPool,
			MinVersion: tls.VersionTLS12,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) > 0 {
					observedLeaf = append([]byte(nil), rawCerts[0]...)
				}
				return nil
			},
		},
	}
	client := &http.Client{Transport: tr, Timeout: 8 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, target.url("/ping?mitm=check"), nil)
	req.Header.Set("X-Trace-Header", "untouched-token-123")
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("transparent TLS check failed: %v", err)
	}
	resp.Body.Close()
	if !bytes.Equal(observedLeaf, pki.LeafDER) {
		t.Fatalf("TLS MITM DETECTED: peer certificate leaf bytes differ from target server")
	}
	if v, _ := target.lastHeader.Load().(string); v != "untouched-token-123" {
		t.Fatalf("header tampered across tunnel: got %q", v)
	}

	// 2. TCP CloseWrite 半关闭透传测试
	halfLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer halfLn.Close()
	go func() {
		c, err := halfLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		if string(b) == "HELLO" {
			_, _ = io.WriteString(c, "FINAL-REPLY")
		}
	}()

	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	halfAddr := halfLn.Addr().String()
	_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", halfAddr, halfAddr)
	br := bufio.NewReader(c)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("CONNECT half-close target failed: line=%q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" || line == "" {
			break
		}
	}
	if _, err := io.WriteString(c, "HELLO"); err != nil {
		t.Fatal(err)
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Fatal("net.Conn missing CloseWrite")
	}
	reply, err := io.ReadAll(br)
	if err != nil || string(reply) != "FINAL-REPLY" {
		t.Fatalf("expected FINAL-REPLY across half-close tunnel, got %q err=%v", string(reply), err)
	}

	// 3. 大流 4MB 双向 SHA-256 与统计精度
	const streamSize = 4 * 1024 * 1024
	bigPayload := make([]byte, streamSize)
	if _, err := rand.Read(bigPayload); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(bigPayload)

	beforeStats := gw.Stats()
	respBig, err := client.Post(target.url("/stream"), "application/octet-stream", bytes.NewReader(bigPayload))
	if err != nil {
		t.Fatalf("4MB stream failed: %v", err)
	}
	gotBig, err := io.ReadAll(respBig.Body)
	respBig.Body.Close()
	if err != nil {
		t.Fatalf("read 4MB response failed: %v", err)
	}
	gotSum := sha256.Sum256(gotBig)
	if gotSum != wantSum {
		t.Fatalf("4MB SHA-256 mismatch")
	}

	var afterStats ProxyStats
	dl := time.Now().Add(2 * time.Second)
	for time.Now().Before(dl) {
		afterStats = gw.Stats()
		if afterStats.BytesSent-beforeStats.BytesSent >= streamSize &&
			afterStats.BytesRecv-beforeStats.BytesRecv >= streamSize {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if afterStats.BytesSent-beforeStats.BytesSent < streamSize || afterStats.BytesRecv-beforeStats.BytesRecv < streamSize {
		t.Fatalf("4MB traffic counters inaccurate: before=%+v after=%+v", beforeStats, afterStats)
	}
}

func TestGateway_ConcurrencyRaceAndRingLogRedaction(t *testing.T) {
	pki := newTestPKI(t)
	target := newMockTarget(t, pki)

	const secretUser = "sensitive-user"
	const secretPass = "SuperSecretPassword!99"
	hp := newMockHTTPUpstream(t, true, secretUser, secretPass)
	hpHost, hpPort := hp.hostPort()

	gw, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
		Type:     config.UpstreamTypeHTTP,
		Host:     hpHost,
		Port:     hpPort,
		Username: secretUser,
		Password: secretPass,
	})
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gateway failed: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()
	addr := gw.ListenAddr()

	// 1. 100 并发混合（50 HTTP CONNECT + 50 SOCKS5）+ 并发 Stats / RecentLogs / SetUpstream
	client := newHTTPProxyClient(addr, pki)
	const half = 50
	var wg sync.WaitGroup
	errCh := make(chan error, half*2)

	for i := 0; i < half; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload := bytes.Repeat([]byte{byte('A' + idx%26)}, 1024)
			sum := sha256.Sum256(payload)
			wantHex := hex.EncodeToString(sum[:])

			resp, err := client.Post(target.url(fmt.Sprintf("/echo?h=%d", idx)), "application/octet-stream", bytes.NewReader(payload))
			if err != nil {
				errCh <- fmt.Errorf("http[%d]: %w", idx, err)
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || !strings.Contains(string(b), wantHex) {
				errCh <- fmt.Errorf("http[%d] mismatch code=%d body=%s", idx, resp.StatusCode, string(b))
			}
		}()
	}

	for i := 0; i < half; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, rep, err := dialSOCKS5Raw(addr, 0x03, "mock-target.agy.test", target.port)
			if err != nil || rep != 0x00 {
				errCh <- fmt.Errorf("s5[%d] dial: rep=0x%02x err=%v", idx, rep, err)
				return
			}
			defer c.Close()
			tlsC := tls.Client(c, &tls.Config{
				ServerName: "mock-target.agy.test",
				RootCAs:    pki.RootPool,
				MinVersion: tls.VersionTLS12,
			})
			if err := tlsC.Handshake(); err != nil {
				errCh <- fmt.Errorf("s5[%d] tls: %w", idx, err)
				return
			}
			defer tlsC.Close()
			_, _ = fmt.Fprintf(tlsC, "GET /ping?s=%d HTTP/1.1\r\nHost: mock-target.agy.test:%d\r\nConnection: close\r\n\r\n", idx, target.port)
			resp, err := http.ReadResponse(bufio.NewReader(tlsC), &http.Request{Method: http.MethodGet})
			if err != nil {
				errCh <- fmt.Errorf("s5[%d] resp: %w", idx, err)
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || !strings.Contains(string(b), fmt.Sprintf("s=%d", idx)) {
				errCh <- fmt.Errorf("s5[%d] body=%q", idx, string(b))
			}
		}()
	}

	// 并发读写状态与日志以及同配置热更新
	stopMonitor := make(chan struct{})
	var monWG sync.WaitGroup
	monWG.Add(1)
	go func() {
		defer monWG.Done()
		for {
			select {
			case <-stopMonitor:
				return
			default:
				_ = gw.Stats()
				_ = gw.RecentLogs(10)
				_ = gw.SetUpstream(gw.Upstream())
				time.Sleep(5 * time.Millisecond)
			}
		}
	}()

	wg.Wait()
	close(stopMonitor)
	monWG.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrency error: %v", e)
	}

	var st ProxyStats
	dl := time.Now().Add(2 * time.Second)
	for time.Now().Before(dl) {
		st = gw.Stats()
		if st.ActiveConns == 0 && st.SuccessConns >= 100 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if st.ActiveConns != 0 || st.TotalConns < 100 || st.SuccessConns < 100 || st.FailedConns != 0 {
		t.Fatalf("unexpected concurrent stats: %+v logs=%+v", st, gw.RecentLogs(20))
	}

	// 2. JSON snake_case 契约核对
	statsJSON, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var statsMap map[string]any
	_ = json.Unmarshal(statsJSON, &statsMap)
	for _, key := range []string{"active_conns", "total_conns", "success_conns", "failed_conns", "bytes_sent", "bytes_recv", "uptime_seconds", "running", "listen_addr"} {
		if _, ok := statsMap[key]; !ok {
			t.Fatalf("ProxyStats JSON missing snake_case key %q: %s", key, string(statsJSON))
		}
	}

	// 3. 环状日志容量 (默认 256) 与脱敏校验
	wrongUp := config.UpstreamConfig{
		Type:     config.UpstreamTypeHTTP,
		Host:     hpHost,
		Port:     hpPort,
		Username: secretUser,
		Password: secretPass + "-wrong",
	}
	rawMsg := fmt.Sprintf("auth failed with Basic %s and http://%s:%s@%s:%d",
		base64.StdEncoding.EncodeToString([]byte(wrongUp.Username+":"+wrongUp.Password)),
		wrongUp.Username, wrongUp.Password, hpHost, hpPort)
	sanitized := sanitizeLogString(rawMsg, wrongUp)
	if strings.Contains(sanitized, wrongUp.Password) || strings.Contains(sanitized, secretPass) || !strings.Contains(sanitized, "[REDACTED]") {
		t.Fatalf("sanitizeLogString leaked credentials: %q", sanitized)
	}

	for i := 0; i < 300; i++ {
		gw.recordEvent("http_connect", fmt.Sprintf("host-%03d.example:443", i), time.Now(), 10, 20, fmt.Errorf("err %s", rawMsg), wrongUp)
	}
	allLogs := gw.RecentLogs(0)
	if len(allLogs) != defaultLogCapacity {
		t.Fatalf("expected ring logger capacity %d, got %d", defaultLogCapacity, len(allLogs))
	}
	if allLogs[0].TargetHost != "host-299.example:443" {
		t.Fatalf("expected newest log first, got %+v", allLogs[0])
	}
	logsJSON, _ := json.Marshal(allLogs)
	logsText := string(logsJSON)
	if strings.Contains(logsText, secretPass) || strings.Contains(logsText, base64.StdEncoding.EncodeToString([]byte(wrongUp.Username+":"+wrongUp.Password))) {
		t.Fatalf("logs JSON leaked secret password/base64: %s", logsText)
	}
}

func TestGateway_PlainHTTPBlackholeUpstreamTimeout(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	hpBlack := newMockHTTPUpstream(t, false, "", "")
	hpBlack.setMode("blackhole")
	bhHost, bhPort := hpBlack.hostPort()

	gw, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
		Type: config.UpstreamTypeHTTP,
		Host: bhHost,
		Port: bhPort,
	}, WithDialTimeout(220*time.Millisecond), WithHandshakeTimeout(time.Second))
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gateway failed: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()
	addr := gw.ListenAddr()

	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	start := time.Now()
	_, _ = io.WriteString(c, "GET http://example.invalid/ping HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n")
	rawResp, readErr := io.ReadAll(c)
	elapsed := time.Since(start)

	if readErr != nil {
		t.Fatalf("expected clean 504 response instead of read error after %s: %v", elapsed, readErr)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("blackhole plain HTTP request took too long (%s), dialTimeout not enforced", elapsed)
	}
	if !strings.HasPrefix(string(rawResp), "HTTP/1.1 504 ") {
		t.Fatalf("expected HTTP/1.1 504 Gateway Timeout, got %q", string(rawResp))
	}

	var st ProxyStats
	dl := time.Now().Add(time.Second)
	for time.Now().Before(dl) {
		st = gw.Stats()
		if st.ActiveConns == 0 && st.FailedConns >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if st.FailedConns != 1 || st.SuccessConns != 0 || st.ActiveConns != 0 {
		t.Fatalf("unexpected stats after blackhole plain HTTP timeout: %+v", st)
	}
	logs := gw.RecentLogs(1)
	if len(logs) != 1 || logs[0].ErrorKind != ErrKindTimeout || logs[0].Status != "failed" {
		t.Fatalf("expected timeout failed log event, got %+v", logs)
	}

	// 验证读取响应头后已清除 deadline：慢速响应体(> dialTimeout)流式回写不被误砍
	slowLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer slowLn.Close()
	go func() {
		for {
			conn, err := slowLn.Accept()
			if err != nil {
				return
			}
			go func(uc net.Conn) {
				defer uc.Close()
				br := bufio.NewReader(uc)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_, _ = io.WriteString(uc, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n")
				_, _ = io.WriteString(uc, "PART1")
				time.Sleep(350 * time.Millisecond) // > 220ms dialTimeout
				_, _ = io.WriteString(uc, "PART2")
			}(conn)
		}
	}()
	sHost, sPortStr, _ := net.SplitHostPort(slowLn.Addr().String())
	sPort, _ := strconv.Atoi(sPortStr)
	if err := gw.SetUpstream(config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: sHost, Port: sPort}); err != nil {
		t.Fatal(err)
	}
	c2, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c2, "GET http://example.invalid/stream HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n")
	resp2, err := http.ReadResponse(bufio.NewReader(c2), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("slow-body plain HTTP failed: %v", err)
	}
	body2, err := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if err != nil || string(body2) != "PART1PART2" {
		t.Fatalf("expected full slow body PART1PART2, got %q err=%v", string(body2), err)
	}

	_ = gw.Stop(context.Background())
	leakDL := time.Now().Add(time.Second)
	for time.Now().Before(leakDL) && runtime.NumGoroutine() > baseGoroutines+4 {
		time.Sleep(20 * time.Millisecond)
	}
	if cur := runtime.NumGoroutine(); cur > baseGoroutines+6 {
		t.Fatalf("possible goroutine leak after blackhole plain HTTP: before=%d after=%d", baseGoroutines, cur)
	}
}

func TestGateway_MidstreamRSTAndZeroRxRST_MustFail(t *testing.T) {
	startScriptedUpstream := func(handler func(c net.Conn)) (string, int) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go handler(c)
			}
		}()
		ta := ln.Addr().(*net.TCPAddr)
		return "127.0.0.1", ta.Port
	}

	t.Run("MidstreamRST_PartialBody_rxGT0", func(t *testing.T) {
		uHost, uPort := startScriptedUpstream(func(c net.Conn) {
			defer c.Close()
			br := bufio.NewReader(c)
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			req.Body.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
			buf := make([]byte, 17)
			_, _ = io.ReadFull(br, buf)
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\nPARTIAL_BODY")
			time.Sleep(20 * time.Millisecond)
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
		})

		gw, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
			Type: config.UpstreamTypeHTTP,
			Host: uHost,
			Port: uPort,
		})
		if err != nil || gw.Start() != nil {
			t.Fatalf("start gateway failed: %v", err)
		}
		defer func() { _ = gw.Stop(context.Background()) }()

		c, err := net.DialTimeout("tcp", gw.ListenAddr(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(c, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\n\r")
		_, _ = io.ReadAll(br)

		var st ProxyStats
		dl := time.Now().Add(2 * time.Second)
		for time.Now().Before(dl) {
			st = gw.Stats()
			if st.ActiveConns == 0 && (st.FailedConns+st.SuccessConns) >= 1 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if st.FailedConns != 1 || st.SuccessConns != 0 {
			t.Fatalf("midstream RST with rx>0 must count as failed: stats=%+v logs=%+v", st, gw.RecentLogs(5))
		}
		logs := gw.RecentLogs(1)
		if len(logs) != 1 || logs[0].Status != "failed" || logs[0].BytesRx < 54 {
			t.Fatalf("expected failed log with BytesRx>=54, got %+v", logs)
		}
	})

	t.Run("ZeroRxRST_AfterClientCloseWrite", func(t *testing.T) {
		uHost, uPort := startScriptedUpstream(func(c net.Conn) {
			defer c.Close()
			br := bufio.NewReader(c)
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			req.Body.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
			_, _ = io.ReadAll(br) // 等待客户端 CloseWrite EOF
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0) // 零响应直接 RST
			}
		})

		gw, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
			Type: config.UpstreamTypeHTTP,
			Host: uHost,
			Port: uPort,
		})
		if err != nil || gw.Start() != nil {
			t.Fatalf("start gateway failed: %v", err)
		}
		defer func() { _ = gw.Stop(context.Background()) }()

		c, err := net.DialTimeout("tcp", gw.ListenAddr(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(c, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\n\r\n")
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		_, _ = io.ReadAll(br)

		var st ProxyStats
		dl := time.Now().Add(2 * time.Second)
		for time.Now().Before(dl) {
			st = gw.Stats()
			if st.ActiveConns == 0 && (st.FailedConns+st.SuccessConns) >= 1 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if st.FailedConns != 1 || st.SuccessConns != 0 {
			t.Fatalf("zero-rx RST after client CloseWrite must count as failed: stats=%+v logs=%+v", st, gw.RecentLogs(5))
		}
		logs := gw.RecentLogs(1)
		if len(logs) != 1 || logs[0].Status != "failed" || logs[0].BytesRx != 0 {
			t.Fatalf("expected failed log with BytesRx==0, got %+v", logs)
		}
	})
}

func TestGateway_StopInterruptsIdleHandshakeConnAndRestart(t *testing.T) {
	hp := newMockHTTPUpstream(t, false, "", "")
	hpHost, hpPort := hp.hostPort()

	gw, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
		Type: config.UpstreamTypeHTTP,
		Host: hpHost,
		Port: hpPort,
	}, WithHandshakeTimeout(10*time.Second))
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gateway failed: %v", err)
	}
	addr := gw.ListenAddr()

	// 建连后不发送任何字节（完全空闲阻塞在首字节 Peek(1) 与部分 HTTP 握手读）
	idle1, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer idle1.Close()

	idle2, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer idle2.Close()
	_, _ = io.WriteString(idle2, "GET ")

	dl := time.Now().Add(time.Second)
	for time.Now().Before(dl) && gw.Stats().ActiveConns < 2 {
		time.Sleep(10 * time.Millisecond)
	}

	stopStart := time.Now()
	stopCtx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	if err := gw.Stop(stopCtx); err != nil {
		t.Fatalf("Stop should interrupt idle handshake connections immediately, got err=%v (elapsed=%s)", err, time.Since(stopStart))
	}
	if elapsed := time.Since(stopStart); elapsed > 700*time.Millisecond {
		t.Fatalf("Stop took too long (%s) instead of interrupting idle connections promptly", elapsed)
	}
	if gw.Stats().ActiveConns != 0 || gw.Stats().Running {
		t.Fatalf("expected clean stopped state, got %+v", gw.Stats())
	}

	// 验证 Stop 后可安全重新 Start 并正常处理请求（无 WaitGroup 重用 panic）
	if err := gw.Start(); err != nil {
		t.Fatalf("restart gateway failed: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	plainTarget := newMockTarget(t, nil)
	client := newHTTPProxyClient(gw.ListenAddr(), nil)
	resp, err := client.Get(plainTarget.url("/ping?restarted=1"))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("restarted gateway request failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()
}

func TestGateway_InvalidHostPortAndListenAddrValidation(t *testing.T) {
	hp := newMockHTTPUpstream(t, false, "", "")
	hpHost, hpPort := hp.hostPort()

	gw, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
		Type: config.UpstreamTypeHTTP,
		Host: hpHost,
		Port: hpPort,
	})
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gateway failed: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()
	addr := gw.ListenAddr()

	badHosts := []string{
		"127.0.0.1:",
		":8080",
		"127.0.0.1:0",
		"127.0.0.1:70000",
		"127.0.0.1:+80",
		"127.0.0.1:abc",
	}
	for _, bh := range badHosts {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = fmt.Fprintf(c, "GET /ping HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", bh)
		raw, _ := io.ReadAll(c)
		_ = c.Close()
		if !strings.HasPrefix(string(raw), "HTTP/1.1 400 ") {
			t.Fatalf("host %q expected 400 Bad Request, got %q", bh, string(raw))
		}
	}
	if hp.hits.Load() != 0 {
		t.Fatalf("invalid Host requests must be rejected before touching upstream, got hits=%d", hp.hits.Load())
	}

	invalidAddrs := []string{
		"",
		"   ",
		"127.0.0.1:17890\n",
		" 127.0.0.1:17890",
		"127.0.0.1:+80",
		"127.0.0.1:-1",
		"127.0.0.1:",
		"127.0.0.1:65536",
	}
	for _, a := range invalidAddrs {
		if err := ValidateListenAddr(a); err == nil {
			t.Fatalf("expected ValidateListenAddr(%q) to fail", a)
		}
	}
	validAddrs := []string{
		"127.0.0.1:0",
		"127.0.0.1:17890",
		"localhost:17890",
		"[::1]:17890",
		":17890",
	}
	for _, a := range validAddrs {
		if err := ValidateListenAddr(a); err != nil {
			t.Fatalf("expected ValidateListenAddr(%q) to pass, got %v", a, err)
		}
	}
}

func TestGateway_SelfLoopGuardOptionsDialAndMalformedCONNECT(t *testing.T) {
	// 1. NewGateway 拒绝指向自身监听地址的自环配置
	for _, tc := range []struct {
		listen string
		up     config.UpstreamConfig
	}{
		{"127.0.0.1:18765", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "127.0.0.1", Port: 18765}},
		{"0.0.0.0:18766", config.UpstreamConfig{Type: config.UpstreamTypeSOCKS5, Host: "localhost", Port: 18766}},
		{"127.0.0.1:18768", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "localhost.", Port: 18768}},
		{"0.0.0.0:18769", config.UpstreamConfig{Type: config.UpstreamTypeSOCKS5, Host: "LOCALHOST.", Port: 18769}},
		{"[::]:18767", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "::1", Port: 18767}},
		{"127.0.0.1:18770", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "::0", Port: 18770}},
		{"localhost:18771", config.UpstreamConfig{Type: config.UpstreamTypeSOCKS5, Host: "[::0]", Port: 18771}},
		{"[::1]:18772", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "0:0:0:0:0:0:0:0", Port: 18772}},
		{"127.0.0.1:18773", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "::ffff:0.0.0.0", Port: 18773}},
		{"[::0]:18774", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "127.0.0.1", Port: 18774}},
		{"127.0.0.1:18775", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "::%1", Port: 18775}},
		{"127.0.0.1:18776", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "[::%1]", Port: 18776}},
		{"127.0.0.1:18777", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "::0%1", Port: 18777}},
		{"127.0.0.1:18778", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "0:0:0:0:0:0:0:0%1", Port: 18778}},
		{"127.0.0.1:18779", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "::1%lo0", Port: 18779}},
		{"127.0.0.1:18780", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "::1%1", Port: 18780}},
		{"127.0.0.1:18781", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "::ffff:0.0.0.0%1", Port: 18781}},
		{"127.0.0.1:18782", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "::ffff:127.0.0.1%1", Port: 18782}},
		{"[::]:18783", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "::1%lo0", Port: 18783}},
		{"[::]:18784", config.UpstreamConfig{Type: config.UpstreamTypeSOCKS5, Host: "[::1%lo0]", Port: 18784}},
		{"[::]:18785", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "::ffff:0.0.0.0%1", Port: 18785}},
	} {
		if _, err := NewGateway(tc.listen, tc.up); err == nil {
			t.Fatalf("expected NewGateway(%q, %+v) to reject self-loop", tc.listen, tc.up)
		}
	}

	// 2. 运行期 SetUpstream 拒绝指向实际 ListenAddr (包括 :0 动态端口与 IPv6 Zone ID 变体)
	hp := newMockHTTPUpstream(t, false, "", "")
	hpHost, hpPort := hp.hostPort()
	gw, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
		Type: config.UpstreamTypeHTTP,
		Host: hpHost,
		Port: hpPort,
	}, WithHalfCloseTimeout(200*time.Millisecond), WithLogCapacity(8))
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gateway failed: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	_, portStr, _ := net.SplitHostPort(gw.ListenAddr())
	selfPort, _ := strconv.Atoi(portStr)
	for _, selfHost := range []string{
		"127.0.0.1", "localhost", "localhost.", "LOCALHOST.", "::1", "0.0.0.0", "::",
		"::0", "[::0]", "0:0:0:0:0:0:0:0", "::ffff:0.0.0.0",
		"::%1", "[::%1]", "::0%1", "0:0:0:0:0:0:0:0%1", "::1%lo0", "::1%1",
		"::ffff:0.0.0.0%1", "::ffff:127.0.0.1%1", "[::1%lo0]",
	} {
		if err := gw.SetUpstream(config.UpstreamConfig{
			Type: config.UpstreamTypeHTTP,
			Host: selfHost,
			Port: selfPort,
		}); err == nil {
			t.Fatalf("SetUpstream(%s:%d) must fail when pointing to active gateway %s", selfHost, selfPort, gw.ListenAddr())
		}
	}
	// 非自环链路本地 IPv6（含 Zone ID）允许配置
	if err := gw.SetUpstream(config.UpstreamConfig{
		Type: config.UpstreamTypeHTTP,
		Host: "fe80::1%eth0",
		Port: selfPort,
	}); err != nil {
		t.Fatalf("SetUpstream non-loopback link-local IPv6 must succeed, got %v", err)
	}
	if err := gw.SetUpstream(config.UpstreamConfig{
		Type: config.UpstreamTypeHTTP,
		Host: hpHost,
		Port: hpPort,
	}); err != nil {
		t.Fatalf("restore valid upstream failed: %v", err)
	}
	// 原有效上游未被破坏
	if got := gw.Upstream(); got.Port != hpPort {
		t.Fatalf("failed SetUpstream mutated active upstream: %+v", got)
	}

	// 3. DialViaUpstream 复用网关当前上游状态机建立隧道
	plainTarget := newMockTarget(t, nil)
	targetAddr := fmt.Sprintf("127.0.0.1:%d", plainTarget.port)
	upConn, err := gw.DialViaUpstream(context.Background(), targetAddr)
	if err != nil {
		t.Fatalf("DialViaUpstream failed: %v", err)
	}
	_, _ = fmt.Fprintf(upConn, "GET /ping?via=dial HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetAddr)
	respBytes, _ := io.ReadAll(upConn)
	_ = upConn.Close()
	if !strings.Contains(string(respBytes), "200 OK") || !strings.Contains(string(respBytes), "via=dial") {
		t.Fatalf("DialViaUpstream response unexpected: %q", string(respBytes))
	}

	// 4. WithLogCapacity(8) 环状覆盖验证
	for i := 0; i < 12; i++ {
		gw.recordEvent("http_connect", fmt.Sprintf("cap-%d.local:443", i), time.Now(), 1, 1, nil, gw.Upstream())
	}
	if logs := gw.RecentLogs(0); len(logs) != 8 || logs[0].TargetHost != "cap-11.local:443" {
		t.Fatalf("WithLogCapacity(8) mismatch: len=%d logs=%+v", len(logs), logs)
	}

	// 5. mapSOCKS5ReplyToError 全分支覆盖
	repCases := []struct {
		rep  byte
		kind ErrorKind
	}{
		{0x02, ErrKindRejected},
		{0x03, ErrKindUnreachable},
		{0x04, ErrKindUnreachable},
		{0x05, ErrKindRefused},
		{0x06, ErrKindTimeout},
		{0x01, ErrKindRejected},
	}
	for _, rc := range repCases {
		e := mapSOCKS5ReplyToError(rc.rep)
		if got := ClassifyError(e); got != rc.kind {
			t.Fatalf("mapSOCKS5ReplyToError(0x%02x) = %q, want %q", rc.rep, got, rc.kind)
		}
	}

	// 6. handleHTTPConnect 畸形 host/port（@ userinfo、超长域名、非数字端口、0、65536）
	badTargets := []string{
		"user@127.0.0.1:443",
		strings.Repeat("a", 300) + ".example:443",
		"127.0.0.1:abc",
		"example.com:+443",
		"example.com:-1",
		"127.0.0.1:0",
		"127.0.0.1:65536",
		"missingport",
	}
	for _, bt := range badTargets {
		c, err := net.DialTimeout("tcp", gw.ListenAddr(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", bt, bt)
		raw, _ := io.ReadAll(c)
		_ = c.Close()
		if !strings.HasPrefix(string(raw), "HTTP/1.1 400 ") {
			t.Fatalf("malformed CONNECT %q expected 400, got %q", bt, string(raw))
		}
	}
}

func TestGateway_SelfLoopLocalhostTrailingDotNoAmplification(t *testing.T) {
	hp := newMockHTTPUpstream(t, false, "", "")
	hpHost, hpPort := hp.hostPort()
	gw, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
		Type: config.UpstreamTypeHTTP,
		Host: hpHost,
		Port: hpPort,
	})
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gateway failed: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	_, portStr, _ := net.SplitHostPort(gw.ListenAddr())
	selfPort, _ := strconv.Atoi(portStr)

	// 即使绕过 SetUpstream 直接验证底层 dialUpstream（模拟配置加载或内部热更新兜底），localhost. 亦不得引发连接放大
	gw.mu.Lock()
	gw.upstream = config.UpstreamConfig{
		Type: config.UpstreamTypeHTTP,
		Host: "localhost.",
		Port: selfPort,
	}
	gw.mu.Unlock()

	c, err := net.DialTimeout("tcp", gw.ListenAddr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = fmt.Fprintf(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	raw, _ := io.ReadAll(c)
	_ = c.Close()
	if !strings.HasPrefix(string(raw), "HTTP/1.1 400 ") {
		t.Fatalf("expected 400 Bad Request for self-loop localhost.:%d, got %q", selfPort, string(raw))
	}
	if st := gw.Stats(); st.TotalConns != 1 {
		t.Fatalf("expected exactly 1 connection (no self-loop amplification), got TotalConns=%d", st.TotalConns)
	}
}

func TestGateway_SelfLoopIPv6UnspecifiedVariantsNoAmplification(t *testing.T) {
	hp := newMockHTTPUpstream(t, false, "", "")
	hpHost, hpPort := hp.hostPort()

	variants := []string{
		"::0", "[::0]", "0:0:0:0:0:0:0:0", "::ffff:0.0.0.0", "::", "0.0.0.0",
		"::%1", "[::%1]", "::0%1", "0:0:0:0:0:0:0:0%1",
		"::1%lo0", "::1%1", "[::1%lo0]",
		"::ffff:0.0.0.0%1", "::ffff:127.0.0.1%1",
	}
	for _, host := range variants {
		t.Run("127_"+host, func(t *testing.T) {
			gw, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
				Type: config.UpstreamTypeHTTP,
				Host: hpHost,
				Port: hpPort,
			})
			if err != nil || gw.Start() != nil {
				t.Fatalf("start gateway failed: %v", err)
			}
			defer func() { _ = gw.Stop(context.Background()) }()

			_, portStr, _ := net.SplitHostPort(gw.ListenAddr())
			selfPort, _ := strconv.Atoi(portStr)

			// 即使绕过 SetUpstream 直接验证底层 dialUpstream，未指定/回环 IPv6 及 Zone ID 变体亦不得触发连接放大
			gw.mu.Lock()
			gw.upstream = config.UpstreamConfig{
				Type: config.UpstreamTypeHTTP,
				Host: host,
				Port: selfPort,
			}
			gw.mu.Unlock()

			c, err := net.DialTimeout("tcp", gw.ListenAddr(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = fmt.Fprintf(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
			raw, _ := io.ReadAll(c)
			_ = c.Close()
			if !strings.HasPrefix(string(raw), "HTTP/1.1 400 ") {
				t.Fatalf("expected 400 Bad Request for self-loop %s:%d, got %q", host, selfPort, string(raw))
			}
			if st := gw.Stats(); st.TotalConns != 1 {
				t.Fatalf("expected exactly 1 connection (no self-loop amplification) for %s, got TotalConns=%d", host, st.TotalConns)
			}
		})
	}

	// 验证 [::]:0 监听下 SetUpstream 与绕过直触 dialUpstream 均拦截 Zone ID 变体（无连接放大）
	for _, host := range []string{"::%1", "::0%1", "::1%lo0", "::1%1", "::ffff:0.0.0.0%1", "::ffff:127.0.0.1%1"} {
		t.Run("any6_"+host, func(t *testing.T) {
			gw, err := NewGateway("[::]:0", config.UpstreamConfig{
				Type: config.UpstreamTypeHTTP,
				Host: hpHost,
				Port: hpPort,
			})
			if err != nil {
				t.Fatalf("NewGateway([::]:0) failed: %v", err)
			}
			if err := gw.Start(); err != nil {
				// 仅当系统未启用 IPv6 协议栈时忽略 Listen 错误，但仍测试未启动时的 SetUpstream 校验
				if err := gw.SetUpstream(config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: host, Port: 17890}); err != nil {
					t.Fatalf("unexpected error before port check: %v", err)
				}
				return
			}
			defer func() { _ = gw.Stop(context.Background()) }()

			_, portStr, _ := net.SplitHostPort(gw.ListenAddr())
			selfPort, _ := strconv.Atoi(portStr)

			if err := gw.SetUpstream(config.UpstreamConfig{
				Type: config.UpstreamTypeHTTP,
				Host: host,
				Port: selfPort,
			}); err == nil {
				t.Fatalf("SetUpstream(%s:%d) must fail on [::]:%d", host, selfPort, selfPort)
			}

			gw.mu.Lock()
			gw.upstream = config.UpstreamConfig{
				Type: config.UpstreamTypeHTTP,
				Host: host,
				Port: selfPort,
			}
			gw.mu.Unlock()

			c, err := net.DialTimeout("tcp", net.JoinHostPort("::1", portStr), time.Second)
			if err != nil {
				c, err = net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", portStr), time.Second)
			}
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = fmt.Fprintf(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
			raw, _ := io.ReadAll(c)
			_ = c.Close()
			if !strings.HasPrefix(string(raw), "HTTP/1.1 400 ") {
				t.Fatalf("expected 400 Bad Request on [::]:%d for self-loop %s, got %q", selfPort, host, string(raw))
			}
			if st := gw.Stats(); st.TotalConns != 1 {
				t.Fatalf("expected exactly 1 connection on [::]:%d for %s, got TotalConns=%d", selfPort, host, st.TotalConns)
			}
		})
	}
}

func TestBracketedIPv6UpstreamDialAndTunnel(t *testing.T) {
	// 1. NormalizeHostForDial 与校验/自环拦截一致性
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"[::1]", "::1"},
		{" [2001:db8::1] ", "2001:db8::1"},
		{"[fe80::1%eth0]", "fe80::1%eth0"},
		{"127.0.0.1", "127.0.0.1"},
	} {
		if got := NormalizeHostForDial(tc.raw); got != tc.want {
			t.Fatalf("NormalizeHostForDial(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	zoneUp := config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "[fe80::1%eth0]", Port: 17890}
	if err := ValidateUpstream(&zoneUp); err != nil {
		t.Fatalf("ValidateUpstream rejected valid bracketed zone IPv6: %v", err)
	}
	if err := CheckUpstreamSelfLoop("127.0.0.1:17890", zoneUp); err != nil {
		t.Fatalf("CheckUpstreamSelfLoop falsely rejected link-local zone IPv6: %v", err)
	}
	if got := net.JoinHostPort(NormalizeHostForDial(zoneUp.Host), strconv.Itoa(zoneUp.Port)); got != "[fe80::1%eth0]:17890" {
		t.Fatalf("joined zone addr mismatch: %q", got)
	}
	if err := CheckUpstreamSelfLoop("127.0.0.1:17890", config.UpstreamConfig{Type: config.UpstreamTypeHTTP, Host: "[::1]", Port: 17890}); err == nil {
		t.Fatalf("CheckUpstreamSelfLoop must still reject bracketed loopback [::1]")
	}

	// 2. 启动真实 IPv6 [::1] 测试靶标、HTTP 上游与 SOCKS5 上游，验证带方括号 [::1] 隧道转发
	pki := newTestPKI(t)
	rawTargetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	targetLn := tls.NewListener(rawTargetLn, &tls.Config{Certificates: []tls.Certificate{pki.ServerCert}})
	targetSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "tls-target-ok")
		}),
	}
	go func() { _ = targetSrv.Serve(targetLn) }()
	defer func() { _ = targetSrv.Close(); _ = targetLn.Close() }()
	targetAddr := rawTargetLn.Addr().String()

	lnHTTP6, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("listen tcp6 [::1]:0 failed: %v", err)
	}
	http6Port := lnHTTP6.Addr().(*net.TCPAddr).Port
	srvHTTP6 := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				dst, err := net.DialTimeout("tcp", r.Host, 3*time.Second)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				hj := w.(http.Hijacker)
				c, _, _ := hj.Hijack()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(dst, c); _ = dst.Close() }()
				go func() { _, _ = io.Copy(c, dst); _ = c.Close() }()
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "plain-v6-ok")
		}),
	}
	go func() { _ = srvHTTP6.Serve(lnHTTP6) }()
	defer func() { _ = srvHTTP6.Close(); _ = lnHTTP6.Close() }()

	gwHTTP, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
		Type: config.UpstreamTypeHTTP,
		Host: "[::1]",
		Port: http6Port,
	})
	if err != nil || gwHTTP.Start() != nil {
		t.Fatalf("start gateway with bracketed [::1] HTTP upstream failed: %v", err)
	}
	defer func() { _ = gwHTTP.Stop(context.Background()) }()

	gwURL, _ := url.Parse("http://" + gwHTTP.ListenAddr())
	clientHTTP := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(gwURL),
			TLSClientConfig: &tls.Config{RootCAs: pki.RootPool},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := clientHTTP.Get("https://" + targetAddr + "/v6-http-connect")
	if err != nil {
		t.Fatalf("HTTPS CONNECT via bracketed [::1] HTTP upstream failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected HTTPS status via [::1] HTTP upstream: %d", resp.StatusCode)
	}
	plainResp, err := clientHTTP.Get("http://plain.example.test/ping")
	if err != nil {
		t.Fatalf("plain HTTP via bracketed [::1] HTTP upstream failed: %v", err)
	}
	plainBody, _ := io.ReadAll(plainResp.Body)
	_ = plainResp.Body.Close()
	if plainResp.StatusCode != http.StatusOK || string(plainBody) != "plain-v6-ok" {
		t.Fatalf("unexpected plain HTTP response via [::1]: code=%d body=%q", plainResp.StatusCode, string(plainBody))
	}

	// 3. SOCKS5 上游带方括号且带首尾空白（绕过 Validate 直接进入网关拨号规范化）
	lnS5, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("listen tcp6 [::1]:0 socks5 failed: %v", err)
	}
	mS5 := &mockSOCKS5Upstream{ln: lnS5}
	go mS5.serve()
	defer lnS5.Close()
	s5Port := lnS5.Addr().(*net.TCPAddr).Port

	gwS5, err := NewGateway("127.0.0.1:0", config.UpstreamConfig{
		Type: config.UpstreamTypeSOCKS5,
		Host: "[::1]",
		Port: s5Port,
	})
	if err != nil || gwS5.Start() != nil {
		t.Fatalf("start gateway with bracketed [::1] SOCKS5 upstream failed: %v", err)
	}
	defer func() { _ = gwS5.Stop(context.Background()) }()
	// 验证绕过 ValidateUpstream 直接写入带前后空白与方括号的主机时，拨号规范化仍能正常连通
	gwS5.mu.Lock()
	gwS5.upstream.Host = " [::1] "
	gwS5.mu.Unlock()

	gwS5URL, _ := url.Parse("http://" + gwS5.ListenAddr())
	clientS5 := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(gwS5URL),
			TLSClientConfig: &tls.Config{RootCAs: pki.RootPool},
		},
		Timeout: 5 * time.Second,
	}
	respS5, err := clientS5.Get("https://" + targetAddr + "/v6-socks5")
	if err != nil {
		t.Fatalf("HTTPS via bracketed [::1] SOCKS5 upstream failed: %v", err)
	}
	_ = respS5.Body.Close()
	if respS5.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status via [::1] SOCKS5 upstream: %d", respS5.StatusCode)
	}
}
