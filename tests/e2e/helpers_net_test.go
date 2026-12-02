//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// --- 公共代理遥测与故障注入定义 ---

type ProxyFaultMode int

const (
	ProxyModeNormal ProxyFaultMode = iota
	ProxyModeBlackhole
	ProxyModeResetMidStream
	ProxyModeReturn502
	ProxyModeRejectMethod
)

type ProxyRecord struct {
	Protocol         string
	Method           string
	Target           string
	AuthOK           bool
	Username         string
	Password         string
	RemoteClientAddr string
	EgressLocalAddr  string
	Error            string
	Timestamp        time.Time
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func rewriteTargetHost(addr string, custom map[string]string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	lowerHost := strings.ToLower(host)
	if custom != nil {
		if mapped, ok := custom[lowerHost]; ok {
			return net.JoinHostPort(mapped, port)
		}
		if mapped, ok := custom[host]; ok {
			return net.JoinHostPort(mapped, port)
		}
	}
	if lowerHost == "agy.test" || strings.HasSuffix(lowerHost, ".agy.test") {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return addr
}

func forceTCPRST(c net.Conn) {
	if c == nil {
		return
	}
	if bc, ok := c.(*bufferedConn); ok {
		c = bc.Conn
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

func relayBiDirectional(ctx context.Context, client, target net.Conn, mode ProxyFaultMode, resetAfter int) {
	if mode == ProxyModeResetMidStream {
		if resetAfter <= 0 {
			resetAfter = 64
		}
		// 转发至多 resetAfter 字节后触发真实 TCP RST
		done := make(chan struct{}, 2)
		copyPartial := func(dst, src net.Conn, limit int64) {
			_, _ = io.CopyN(dst, src, limit)
			done <- struct{}{}
		}
		go copyPartial(target, client, int64(resetAfter))
		go copyPartial(client, target, int64(resetAfter))
		select {
		case <-done:
			time.Sleep(15 * time.Millisecond)
		case <-time.After(150 * time.Millisecond):
		case <-ctx.Done():
		}
		forceTCPRST(client)
		forceTCPRST(target)
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)

	pipeOneWay := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}

	go pipeOneWay(target, client)
	go pipeOneWay(client, target)

	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	select {
	case <-doneCh:
	case <-ctx.Done():
	}
	_ = client.Close()
	_ = target.Close()
	<-doneCh
}

// --- 1. MockHTTPProxy ---

type HTTPProxyOptions struct {
	RequireAuth     bool
	Username        string
	Password        string
	Mode            ProxyFaultMode
	ResetAfterBytes int
	DialTimeout     time.Duration
	HostRewrite     map[string]string
}

type MockHTTPProxy struct {
	ln          net.Listener
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	opts        HTTPProxyOptions
	records     []ProxyRecord
	egressAddrs map[string]struct{}
	lastEgress  string
	activeConns map[net.Conn]struct{}
	closed      atomic.Bool
	wg          sync.WaitGroup
}

func NewMockHTTPProxy(t *testing.T, opts HTTPProxyOptions) *MockHTTPProxy {
	t.Helper()
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 5 * time.Second
	}
	if opts.ResetAfterBytes <= 0 {
		opts.ResetAfterBytes = 64
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("MockHTTPProxy listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &MockHTTPProxy{
		ln:          ln,
		ctx:         ctx,
		cancel:      cancel,
		opts:        opts,
		egressAddrs: make(map[string]struct{}),
		activeConns: make(map[net.Conn]struct{}),
	}
	p.wg.Add(1)
	go p.acceptLoop()
	t.Cleanup(func() {
		p.Close()
	})
	return p
}

func (p *MockHTTPProxy) Addr() string { return p.ln.Addr().String() }
func (p *MockHTTPProxy) URL() string  { return "http://" + p.ln.Addr().String() }
func (p *MockHTTPProxy) Host() string {
	h, _, _ := net.SplitHostPort(p.ln.Addr().String())
	return h
}
func (p *MockHTTPProxy) Port() int {
	return p.ln.Addr().(*net.TCPAddr).Port
}

func (p *MockHTTPProxy) SetMode(mode ProxyFaultMode) {
	p.mu.Lock()
	p.opts.Mode = mode
	p.mu.Unlock()
}

func (p *MockHTTPProxy) SetAuth(require bool, user, pass string) {
	p.mu.Lock()
	p.opts.RequireAuth = require
	p.opts.Username = user
	p.opts.Password = pass
	p.mu.Unlock()
}

func (p *MockHTTPProxy) Records() []ProxyRecord {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]ProxyRecord, len(p.records))
	copy(out, p.records)
	return out
}

func (p *MockHTTPProxy) HitCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.records)
}

func (p *MockHTTPProxy) AuthSuccessCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, r := range p.records {
		if r.AuthOK {
			n++
		}
	}
	return n
}

func (p *MockHTTPProxy) EgressAddrs() map[string]struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]struct{}, len(p.egressAddrs))
	for k := range p.egressAddrs {
		out[k] = struct{}{}
	}
	return out
}

func (p *MockHTTPProxy) LastEgressLocalAddr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastEgress
}

func (p *MockHTTPProxy) ResetRecords() {
	p.mu.Lock()
	p.records = nil
	p.egressAddrs = make(map[string]struct{})
	p.lastEgress = ""
	p.mu.Unlock()
}

func (p *MockHTTPProxy) Close() {
	if !p.closed.CompareAndSwap(false, true) {
		return
	}
	p.cancel()
	_ = p.ln.Close()
	p.mu.Lock()
	for c := range p.activeConns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *MockHTTPProxy) snapshotOpts() HTTPProxyOptions {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.opts
}

func (p *MockHTTPProxy) addRecord(rec ProxyRecord) {
	p.mu.Lock()
	p.records = append(p.records, rec)
	if rec.EgressLocalAddr != "" {
		p.egressAddrs[rec.EgressLocalAddr] = struct{}{}
		p.lastEgress = rec.EgressLocalAddr
	}
	p.mu.Unlock()
}

func (p *MockHTTPProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		p.activeConns[conn] = struct{}{}
		p.mu.Unlock()

		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			defer func() {
				p.mu.Lock()
				delete(p.activeConns, c)
				p.mu.Unlock()
				_ = c.Close()
			}()
			p.handleConn(c)
		}(conn)
	}
}

func (p *MockHTTPProxy) handleConn(clientConn net.Conn) {
	opts := p.snapshotOpts()
	br := bufio.NewReader(clientConn)

	if opts.Mode == ProxyModeBlackhole {
		// 等待客户端先写一点字节或直接挂起直至 ctx 取消/连接关闭
		buf := make([]byte, 1)
		for {
			_ = clientConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, err := br.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					if p.ctx.Err() != nil {
						return
					}
					continue
				}
				return
			}
			// 读到后继续阻塞直到关闭
			select {
			case <-p.ctx.Done():
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
	}

	tp := textproto.NewReader(br)
	reqLine, err := tp.ReadLine()
	if err != nil {
		return
	}
	parts := strings.SplitN(reqLine, " ", 3)
	if len(parts) < 3 {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	method, reqTarget, proto := parts[0], parts[1], parts[2]

	if strings.EqualFold(method, http.MethodConnect) {
		hdrs, err := tp.ReadMIMEHeader()
		if err != nil {
			return
		}
		rec := ProxyRecord{
			Protocol:         "http_connect",
			Method:           method,
			Target:           reqTarget,
			RemoteClientAddr: clientConn.RemoteAddr().String(),
			Timestamp:        time.Now().UTC(),
		}
		if opts.RequireAuth {
			ok, u, pw := checkProxyBasicAuth(hdrs.Get("Proxy-Authorization"), opts.Username, opts.Password)
			rec.Username = u
			rec.Password = pw
			rec.AuthOK = ok
			if !ok {
				rec.Error = "proxy auth failed"
				p.addRecord(rec)
				_, _ = io.WriteString(clientConn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"MockHTTPProxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				return
			}
		} else {
			rec.AuthOK = true
		}

		if opts.Mode == ProxyModeReturn502 {
			rec.Error = "injected 502"
			p.addRecord(rec)
			_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}

		dialAddr := rewriteTargetHost(reqTarget, opts.HostRewrite)
		targetConn, err := net.DialTimeout("tcp", dialAddr, opts.DialTimeout)
		if err != nil {
			rec.Error = err.Error()
			p.addRecord(rec)
			_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		rec.EgressLocalAddr = targetConn.LocalAddr().String()
		p.addRecord(rec)

		if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = targetConn.Close()
			return
		}
		wrappedClient := &bufferedConn{Conn: clientConn, r: br}
		relayBiDirectional(p.ctx, wrappedClient, targetConn, opts.Mode, opts.ResetAfterBytes)
		return
	}

	// 明文 HTTP 代理请求：把首行和剩余字节拼回给 http.ReadRequest
	restReader := io.MultiReader(strings.NewReader(reqLine+"\r\n"), br)
	req, err := http.ReadRequest(bufio.NewReader(restReader))
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer req.Body.Close()

	rec := ProxyRecord{
		Protocol:         "http_plain",
		Method:           method,
		Target:           reqTarget,
		RemoteClientAddr: clientConn.RemoteAddr().String(),
		Timestamp:        time.Now().UTC(),
	}
	if opts.RequireAuth {
		ok, u, pw := checkProxyBasicAuth(req.Header.Get("Proxy-Authorization"), opts.Username, opts.Password)
		rec.Username = u
		rec.Password = pw
		rec.AuthOK = ok
		if !ok {
			rec.Error = "proxy auth failed"
			p.addRecord(rec)
			_, _ = io.WriteString(clientConn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"MockHTTPProxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
	} else {
		rec.AuthOK = true
	}

	if opts.Mode == ProxyModeReturn502 {
		rec.Error = "injected 502"
		p.addRecord(rec)
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	req.RequestURI = ""
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")

	var egressAddr string
	var egressMu sync.Mutex
	dialer := &net.Dialer{Timeout: opts.DialTimeout}
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			rewritten := rewriteTargetHost(addr, opts.HostRewrite)
			c, dErr := dialer.DialContext(ctx, network, rewritten)
			if dErr != nil {
				return nil, dErr
			}
			egressMu.Lock()
			egressAddr = c.LocalAddr().String()
			egressMu.Unlock()
			return c, nil
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: opts.DialTimeout * 2}
	resp, err := client.Do(req)
	egressMu.Lock()
	rec.EgressLocalAddr = egressAddr
	egressMu.Unlock()
	if err != nil {
		rec.Error = err.Error()
		p.addRecord(rec)
		_, _ = io.WriteString(clientConn, fmt.Sprintf("%s 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", proto))
		return
	}
	defer resp.Body.Close()
	p.addRecord(rec)

	if opts.Mode == ProxyModeResetMidStream {
		forceTCPRST(clientConn)
		return
	}
	resp.Close = true
	_ = resp.Write(clientConn)
}

func checkProxyBasicAuth(headerVal, expectedUser, expectedPass string) (bool, string, string) {
	const prefix = "Basic "
	if len(headerVal) <= len(prefix) || !strings.EqualFold(headerVal[:len(prefix)], prefix) {
		return false, "", ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(headerVal[len(prefix):]))
	if err != nil {
		return false, "", ""
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 {
		return false, "", ""
	}
	return parts[0] == expectedUser && parts[1] == expectedPass, parts[0], parts[1]
}

// --- 2. MockSOCKS5Proxy (RFC 1928 + RFC 1929) ---

type SOCKS5ProxyOptions struct {
	RequireAuth     bool
	Username        string
	Password        string
	Mode            ProxyFaultMode
	ResetAfterBytes int
	DialTimeout     time.Duration
	HostRewrite     map[string]string
}

type MockSOCKS5Proxy struct {
	ln          net.Listener
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	opts        SOCKS5ProxyOptions
	records     []ProxyRecord
	egressAddrs map[string]struct{}
	lastEgress  string
	activeConns map[net.Conn]struct{}
	closed      atomic.Bool
	wg          sync.WaitGroup
}

func NewMockSOCKS5Proxy(t *testing.T, opts SOCKS5ProxyOptions) *MockSOCKS5Proxy {
	t.Helper()
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 5 * time.Second
	}
	if opts.ResetAfterBytes <= 0 {
		opts.ResetAfterBytes = 64
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("MockSOCKS5Proxy listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &MockSOCKS5Proxy{
		ln:          ln,
		ctx:         ctx,
		cancel:      cancel,
		opts:        opts,
		egressAddrs: make(map[string]struct{}),
		activeConns: make(map[net.Conn]struct{}),
	}
	p.wg.Add(1)
	go p.acceptLoop()
	t.Cleanup(func() {
		p.Close()
	})
	return p
}

func (p *MockSOCKS5Proxy) Addr() string { return p.ln.Addr().String() }
func (p *MockSOCKS5Proxy) Host() string {
	h, _, _ := net.SplitHostPort(p.ln.Addr().String())
	return h
}
func (p *MockSOCKS5Proxy) Port() int {
	return p.ln.Addr().(*net.TCPAddr).Port
}

func (p *MockSOCKS5Proxy) SetMode(mode ProxyFaultMode) {
	p.mu.Lock()
	p.opts.Mode = mode
	p.mu.Unlock()
}

func (p *MockSOCKS5Proxy) Records() []ProxyRecord {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]ProxyRecord, len(p.records))
	copy(out, p.records)
	return out
}

func (p *MockSOCKS5Proxy) HitCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.records)
}

func (p *MockSOCKS5Proxy) AuthSuccessCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, r := range p.records {
		if r.AuthOK {
			n++
		}
	}
	return n
}

func (p *MockSOCKS5Proxy) EgressAddrs() map[string]struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]struct{}, len(p.egressAddrs))
	for k := range p.egressAddrs {
		out[k] = struct{}{}
	}
	return out
}

func (p *MockSOCKS5Proxy) LastEgressLocalAddr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastEgress
}

func (p *MockSOCKS5Proxy) ResetRecords() {
	p.mu.Lock()
	p.records = nil
	p.egressAddrs = make(map[string]struct{})
	p.lastEgress = ""
	p.mu.Unlock()
}

func (p *MockSOCKS5Proxy) Close() {
	if !p.closed.CompareAndSwap(false, true) {
		return
	}
	p.cancel()
	_ = p.ln.Close()
	p.mu.Lock()
	for c := range p.activeConns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *MockSOCKS5Proxy) snapshotOpts() SOCKS5ProxyOptions {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.opts
}

func (p *MockSOCKS5Proxy) addRecord(rec ProxyRecord) {
	p.mu.Lock()
	p.records = append(p.records, rec)
	if rec.EgressLocalAddr != "" {
		p.egressAddrs[rec.EgressLocalAddr] = struct{}{}
		p.lastEgress = rec.EgressLocalAddr
	}
	p.mu.Unlock()
}

func (p *MockSOCKS5Proxy) acceptLoop() {
	defer p.wg.Done()
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		p.activeConns[conn] = struct{}{}
		p.mu.Unlock()

		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			defer func() {
				p.mu.Lock()
				delete(p.activeConns, c)
				p.mu.Unlock()
				_ = c.Close()
			}()
			p.handleConn(c)
		}(conn)
	}
}

func (p *MockSOCKS5Proxy) handleConn(clientConn net.Conn) {
	opts := p.snapshotOpts()
	br := bufio.NewReader(clientConn)

	if opts.Mode == ProxyModeBlackhole {
		<-p.ctx.Done()
		return
	}

	// 1. Greeting
	var greetHdr [2]byte
	if _, err := io.ReadFull(br, greetHdr[:]); err != nil {
		return
	}
	if greetHdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(greetHdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	if opts.Mode == ProxyModeRejectMethod {
		_, _ = clientConn.Write([]byte{0x05, 0xFF})
		p.addRecord(ProxyRecord{
			Protocol:         "socks5",
			RemoteClientAddr: clientConn.RemoteAddr().String(),
			Error:            "rejected auth methods",
			Timestamp:        time.Now().UTC(),
		})
		return
	}

	rec := ProxyRecord{
		Protocol:         "socks5",
		RemoteClientAddr: clientConn.RemoteAddr().String(),
		Timestamp:        time.Now().UTC(),
	}

	if opts.RequireAuth {
		if !bytes.Contains(methods, []byte{0x02}) {
			_, _ = clientConn.Write([]byte{0x05, 0xFF})
			rec.Error = "client missing method 0x02"
			p.addRecord(rec)
			return
		}
		if _, err := clientConn.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		// 2. RFC 1929 用户名/密码认证
		var authVer [1]byte
		if _, err := io.ReadFull(br, authVer[:]); err != nil {
			return
		}
		uLenB, err := br.ReadByte()
		if err != nil {
			return
		}
		uBytes := make([]byte, int(uLenB))
		if _, err := io.ReadFull(br, uBytes); err != nil {
			return
		}
		pLenB, err := br.ReadByte()
		if err != nil {
			return
		}
		pBytes := make([]byte, int(pLenB))
		if _, err := io.ReadFull(br, pBytes); err != nil {
			return
		}
		rec.Username = string(uBytes)
		rec.Password = string(pBytes)
		if authVer[0] != 0x01 || rec.Username != opts.Username || rec.Password != opts.Password {
			_, _ = clientConn.Write([]byte{0x01, 0x01})
			rec.AuthOK = false
			rec.Error = "rfc1929 auth failed"
			p.addRecord(rec)
			return
		}
		rec.AuthOK = true
		if _, err := clientConn.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		if !bytes.Contains(methods, []byte{0x00}) {
			_, _ = clientConn.Write([]byte{0x05, 0xFF})
			rec.Error = "client missing method 0x00"
			p.addRecord(rec)
			return
		}
		rec.AuthOK = true
		if _, err := clientConn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	// 3. Request
	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != 0x05 {
		return
	}
	if reqHdr[1] != 0x01 {
		_, _ = clientConn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		rec.Error = fmt.Sprintf("unsupported cmd 0x%02x", reqHdr[1])
		p.addRecord(rec)
		return
	}

	var host string
	switch reqHdr[3] {
	case 0x01: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03: // Domain
		dLen, err := br.ReadByte()
		if err != nil {
			return
		}
		dom := make([]byte, int(dLen))
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = clientConn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		rec.Error = fmt.Sprintf("unsupported atyp 0x%02x", reqHdr[3])
		p.addRecord(rec)
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	rec.Method = "CONNECT"
	rec.Target = net.JoinHostPort(host, strconv.Itoa(int(port)))

	if opts.Mode == ProxyModeReturn502 {
		_, _ = clientConn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		rec.Error = "injected host unreachable"
		p.addRecord(rec)
		return
	}

	dialAddr := rewriteTargetHost(rec.Target, opts.HostRewrite)
	targetConn, err := net.DialTimeout("tcp", dialAddr, opts.DialTimeout)
	if err != nil {
		_, _ = clientConn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		rec.Error = err.Error()
		p.addRecord(rec)
		return
	}

	rec.EgressLocalAddr = targetConn.LocalAddr().String()
	p.addRecord(rec)

	reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
	if ta, ok := targetConn.LocalAddr().(*net.TCPAddr); ok {
		if ip4 := ta.IP.To4(); ip4 != nil {
			copy(reply[4:8], ip4)
		}
		binary.BigEndian.PutUint16(reply[8:10], uint16(ta.Port))
	}
	if _, err := clientConn.Write(reply); err != nil {
		_ = targetConn.Close()
		return
	}

	wrappedClient := &bufferedConn{Conn: clientConn, r: br}
	relayBiDirectional(p.ctx, wrappedClient, targetConn, opts.Mode, opts.ResetAfterBytes)
}

// --- 3. TestPKI + MockHTTPTarget ---

type TestPKI struct {
	RootCert   *x509.Certificate
	RootKey    *ecdsa.PrivateKey
	RootCAPEM  []byte
	ServerCert tls.Certificate
}

func NewTestPKI(t *testing.T, extraDNS ...string) *TestPKI {
	t.Helper()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate root key: %v", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	rootSerial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		t.Fatalf("generate root serial: %v", err)
	}
	now := time.Now()
	rootTmpl := &x509.Certificate{
		SerialNumber:          rootSerial,
		Subject:               pkix.Name{CommonName: "AGY-Proxy E2E Test Root CA"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root cert: %v", err)
	}
	rootCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvSerial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		t.Fatalf("generate server serial: %v", err)
	}
	dnsNames := []string{"localhost", "mock-target.agy.test", "*.agy.test"}
	dnsNames = append(dnsNames, extraDNS...)

	srvTmpl := &x509.Certificate{
		SerialNumber: srvSerial,
		Subject:      pkix.Name{CommonName: "mock-target.agy.test"},
		NotBefore:    now.Add(-1 * time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		DNSNames:     dnsNames,
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, rootCert, &srvKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})
	tlsCert, err := tls.X509KeyPair(srvPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("load tls keypair: %v", err)
	}

	return &TestPKI{
		RootCert:   rootCert,
		RootKey:    rootKey,
		RootCAPEM:  rootCAPEM,
		ServerCert: tlsCert,
	}
}

func (p *TestPKI) WriteCAFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test-root-ca.pem")
	if err := os.WriteFile(path, p.RootCAPEM, 0644); err != nil {
		t.Fatalf("write ca file: %v", err)
	}
	return path
}

func (p *TestPKI) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.RootCert)
	return pool
}

type TargetOptions struct {
	PlainHTTP bool
	PKI       *TestPKI
}

type TargetHit struct {
	Method     string
	Path       string
	Query      string
	Host       string
	RemoteAddr string
	StatusCode int
	BodyLen    int
	BodySHA256 string
	Timestamp  time.Time
}

type faultyTargetListener struct {
	net.Listener
	malformedTLS atomic.Bool
}

func (l *faultyTargetListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.malformedTLS.Load() {
			_, _ = io.WriteString(c, "NOT_A_VALID_TLS_RECORD\r\n")
			_ = c.Close()
			continue
		}
		return c, nil
	}
}

type MockHTTPTarget struct {
	PKI       *TestPKI
	plainHTTP bool
	rawLn     net.Listener
	faultyLn  *faultyTargetListener
	srv       *http.Server
	mu        sync.RWMutex
	delay     time.Duration
	override  int
	hits      []TargetHit
	newConns  []string
	conns     map[net.Conn]http.ConnState
	closed    atomic.Bool
}

func NewMockHTTPTarget(t *testing.T, opts TargetOptions) *MockHTTPTarget {
	t.Helper()
	if !opts.PlainHTTP && opts.PKI == nil {
		opts.PKI = NewTestPKI(t)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("MockHTTPTarget listen: %v", err)
	}
	fl := &faultyTargetListener{Listener: rawLn}
	mt := &MockHTTPTarget{
		PKI:       opts.PKI,
		plainHTTP: opts.PlainHTTP,
		rawLn:     rawLn,
		faultyLn:  fl,
		conns:     make(map[net.Conn]http.ConnState),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/generate_204", mt.handle204)
	mux.HandleFunc("/echo", mt.handleEcho)
	mux.HandleFunc("/ping", mt.handleEcho)
	mux.HandleFunc("/", mt.handleEcho)

	srv := &http.Server{
		Handler: mux,
		ConnState: func(c net.Conn, st http.ConnState) {
			if c == nil {
				return
			}
			mt.mu.Lock()
			if st == http.StateClosed || st == http.StateHijacked {
				delete(mt.conns, c)
			} else {
				mt.conns[c] = st
			}
			if st == http.StateNew && c.RemoteAddr() != nil {
				mt.newConns = append(mt.newConns, c.RemoteAddr().String())
			}
			mt.mu.Unlock()
		},
	}
	var serveLn net.Listener = fl
	if !opts.PlainHTTP {
		srv.TLSConfig = &tls.Config{
			Certificates: []tls.Certificate{opts.PKI.ServerCert},
			MinVersion:   tls.VersionTLS12,
		}
		serveLn = tls.NewListener(fl, srv.TLSConfig)
	}
	mt.srv = srv

	go func() {
		_ = srv.Serve(serveLn)
	}()

	t.Cleanup(func() {
		mt.Close()
	})
	return mt
}

func (m *MockHTTPTarget) Addr() string { return m.rawLn.Addr().String() }
func (m *MockHTTPTarget) Port() int    { return m.rawLn.Addr().(*net.TCPAddr).Port }

func (m *MockHTTPTarget) URLForProxy(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	scheme := "https"
	if m.plainHTTP {
		scheme = "http"
	}
	return fmt.Sprintf("%s://mock-target.agy.test:%d%s", scheme, m.Port(), path)
}

func (m *MockHTTPTarget) URLDirect(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	scheme := "https"
	if m.plainHTTP {
		scheme = "http"
	}
	return fmt.Sprintf("%s://127.0.0.1:%d%s", scheme, m.Port(), path)
}

func (m *MockHTTPTarget) SetDelay(d time.Duration) {
	m.mu.Lock()
	m.delay = d
	m.mu.Unlock()
}

func (m *MockHTTPTarget) SetOverrideStatus(code int) {
	m.mu.Lock()
	m.override = code
	m.mu.Unlock()
}

func (m *MockHTTPTarget) SetMalformedTLS(enabled bool) {
	m.faultyLn.malformedTLS.Store(enabled)
	m.srv.SetKeepAlivesEnabled(!enabled)
	if enabled {
		m.mu.Lock()
		for c, st := range m.conns {
			if st == http.StateIdle {
				_ = c.Close()
			}
		}
		m.mu.Unlock()
	}
}

func (m *MockHTTPTarget) HitCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.hits)
}

func (m *MockHTTPTarget) Hits() []TargetHit {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]TargetHit, len(m.hits))
	copy(out, m.hits)
	return out
}

func (m *MockHTTPTarget) NewConnAddrs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, len(m.newConns))
	copy(out, m.newConns)
	return out
}

func (m *MockHTTPTarget) LastSourceAddr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.hits) == 0 {
		return ""
	}
	return m.hits[len(m.hits)-1].RemoteAddr
}

func (m *MockHTTPTarget) ResetHits() {
	m.mu.Lock()
	m.hits = nil
	m.newConns = nil
	m.mu.Unlock()
}

func (m *MockHTTPTarget) AssertAllHitsViaEgress(t *testing.T, egressAddrs map[string]struct{}) {
	t.Helper()
	hits := m.Hits()
	if len(hits) == 0 {
		t.Fatalf("expected target hit count > 0, got 0")
	}
	for i, h := range hits {
		if _, ok := egressAddrs[h.RemoteAddr]; !ok {
			t.Fatalf("hit[%d] (%s %s) came from %s which is NOT in proxy egressAddrs %v", i, h.Method, h.Path, h.RemoteAddr, egressAddrs)
		}
	}
}

func (m *MockHTTPTarget) AssertZeroHitsViaEgress(t *testing.T, egressAddrs map[string]struct{}) {
	t.Helper()
	hits := m.Hits()
	if len(hits) == 0 {
		t.Fatalf("expected direct hit count > 0, got 0")
	}
	for i, h := range hits {
		if _, ok := egressAddrs[h.RemoteAddr]; ok {
			t.Fatalf("hit[%d] (%s %s) unexpectedly came via proxy egress %s", i, h.Method, h.Path, h.RemoteAddr)
		}
	}
}

func (m *MockHTTPTarget) Close() {
	if !m.closed.CompareAndSwap(false, true) {
		return
	}
	_ = m.srv.Close()
}

func (m *MockHTTPTarget) waitDelay(ctx context.Context) bool {
	m.mu.RLock()
	d := m.delay
	m.mu.RUnlock()
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (m *MockHTTPTarget) handle204(w http.ResponseWriter, r *http.Request) {
	if !m.waitDelay(r.Context()) {
		return
	}
	m.mu.RLock()
	code := m.override
	m.mu.RUnlock()
	if code == 0 {
		code = http.StatusNoContent
	}
	m.mu.Lock()
	m.hits = append(m.hits, TargetHit{
		Method:     r.Method,
		Path:       r.URL.Path,
		Query:      r.URL.RawQuery,
		Host:       r.Host,
		RemoteAddr: r.RemoteAddr,
		StatusCode: code,
		Timestamp:  time.Now().UTC(),
	})
	m.mu.Unlock()
	w.WriteHeader(code)
}

func (m *MockHTTPTarget) handleEcho(w http.ResponseWriter, r *http.Request) {
	if !m.waitDelay(r.Context()) {
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	sum := sha256.Sum256(body)
	sumHex := hex.EncodeToString(sum[:])

	m.mu.RLock()
	code := m.override
	m.mu.RUnlock()
	if code == 0 {
		code = http.StatusOK
	}

	m.mu.Lock()
	m.hits = append(m.hits, TargetHit{
		Method:     r.Method,
		Path:       r.URL.Path,
		Query:      r.URL.RawQuery,
		Host:       r.Host,
		RemoteAddr: r.RemoteAddr,
		StatusCode: code,
		BodyLen:    len(body),
		BodySHA256: sumHex,
		Timestamp:  time.Now().UTC(),
	})
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"pong":        true,
		"method":      r.Method,
		"path":        r.URL.Path,
		"query":       r.URL.RawQuery,
		"remote_addr": r.RemoteAddr,
		"body_len":    len(body),
		"body_sha256": sumHex,
	})
}

// StartHalfCloseEchoTarget 启动一个验证 TCP 单边半关闭的轻量服务端
func StartHalfCloseEchoTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("half-close target listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_, _ = io.ReadAll(conn)
				_, _ = io.WriteString(conn, "FINAL-REPLY")
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

// --- 4. MockCDPServer (HTTP /json/* + 手写 RFC 6455 WebSocket) ---

type CDPTarget struct {
	ID                   string `json:"id"`
	Type                 string `json:"type"`
	Title                string `json:"title"`
	URL                  string `json:"url"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

type CDPRecord struct {
	TargetID   string
	TargetType string
	Method     string
	ParamsJSON json.RawMessage
	ScriptText string
	Timestamp  time.Time
}

type MockCDPServer struct {
	ln         net.Listener
	srv        *http.Server
	mu         sync.Mutex
	targets    []CDPTarget
	records    []CDPRecord
	clients    map[net.Conn]struct{}
	connectCnt atomic.Int64
	nextScript atomic.Int64
	closed     atomic.Bool
}

func NewMockCDPServer(t *testing.T, targets ...CDPTarget) *MockCDPServer {
	t.Helper()
	if len(targets) == 0 {
		targets = []CDPTarget{
			{ID: "page-1", Type: "page", Title: "Antigravity", URL: "http://127.0.0.1/app"},
			{ID: "sw-1", Type: "service_worker", Title: "Worker", URL: "http://127.0.0.1/sw.js"},
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("MockCDPServer listen: %v", err)
	}
	m := &MockCDPServer{
		ln:      ln,
		targets: targets,
		clients: make(map[net.Conn]struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", m.handleList)
	mux.HandleFunc("/json", m.handleList)
	mux.HandleFunc("/json/version", m.handleVersion)
	mux.HandleFunc("/devtools/page/", m.handleWS)

	m.srv = &http.Server{Handler: mux}
	go func() {
		_ = m.srv.Serve(ln)
	}()
	t.Cleanup(func() {
		m.Close()
	})
	return m
}

func (m *MockCDPServer) Addr() string { return m.ln.Addr().String() }
func (m *MockCDPServer) Port() int    { return m.ln.Addr().(*net.TCPAddr).Port }

func (m *MockCDPServer) SetTargets(targets ...CDPTarget) {
	m.mu.Lock()
	m.targets = append([]CDPTarget(nil), targets...)
	m.mu.Unlock()
}

func (m *MockCDPServer) WriteActivePortFile(filePath string) error {
	if err := os.MkdirAll(filepath.Dir(filePath), 0755); err != nil {
		return err
	}
	content := fmt.Sprintf("%d\n/devtools/browser/mock-1\n", m.Port())
	return os.WriteFile(filePath, []byte(content), 0644)
}

func (m *MockCDPServer) DropClients() {
	m.mu.Lock()
	for c := range m.clients {
		_ = c.Close()
		delete(m.clients, c)
	}
	m.mu.Unlock()
}

func (m *MockCDPServer) ClientConnectCount() int64 {
	return m.connectCnt.Load()
}

func (m *MockCDPServer) Records() []CDPRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]CDPRecord, len(m.records))
	copy(out, m.records)
	return out
}

func (m *MockCDPServer) RecordsForType(targetType string) []CDPRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []CDPRecord
	for _, r := range m.records {
		if r.TargetType == targetType {
			out = append(out, r)
		}
	}
	return out
}

func (m *MockCDPServer) Scripts() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, r := range m.records {
		if r.ScriptText != "" {
			out = append(out, r.ScriptText)
		}
	}
	return out
}

func (m *MockCDPServer) Close() {
	if !m.closed.CompareAndSwap(false, true) {
		return
	}
	m.DropClients()
	_ = m.srv.Close()
}

func (m *MockCDPServer) handleList(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	list := make([]CDPTarget, len(m.targets))
	for i, t := range m.targets {
		t.WebSocketDebuggerURL = fmt.Sprintf("ws://%s/devtools/page/%s", m.Addr(), t.ID)
		list[i] = t
	}
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(list)
}

func (m *MockCDPServer) handleVersion(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"Browser":              "Electron/MockCDP",
		"Protocol-Version":     "1.3",
		"webSocketDebuggerUrl": fmt.Sprintf("ws://%s/devtools/browser/mock-1", m.Addr()),
	})
}

func (m *MockCDPServer) handleWS(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !headerHasToken(r.Header.Get("Connection"), "upgrade") {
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
	targetType := m.lookupTargetType(targetID)
	m.connectCnt.Add(1)

	m.mu.Lock()
	m.clients[conn] = struct{}{}
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.clients, conn)
		m.mu.Unlock()
		_ = conn.Close()
	}()

	var writeMu sync.Mutex
	var fragBuf []byte
	var fragOpcode byte

	for {
		opcode, fin, payload, err := readWSFrame(bufrw.Reader)
		if err != nil {
			return
		}
		switch opcode {
		case 0x8: // Close
			_ = writeWSFrame(&writeMu, bufrw, 0x8, nil)
			return
		case 0x9: // Ping（分片途中也即时响应）
			_ = writeWSFrame(&writeMu, bufrw, 0xA, payload)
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

		var rpc struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(payload, &rpc); err != nil {
			continue
		}

		var scriptText string
		var paramsMap map[string]any
		if len(rpc.Params) > 0 && json.Unmarshal(rpc.Params, &paramsMap) == nil {
			if src, ok := paramsMap["source"].(string); ok {
				scriptText = src
			} else if expr, ok := paramsMap["expression"].(string); ok {
				scriptText = expr
			}
		}

		m.mu.Lock()
		m.records = append(m.records, CDPRecord{
			TargetID:   targetID,
			TargetType: targetType,
			Method:     rpc.Method,
			ParamsJSON: rpc.Params,
			ScriptText: scriptText,
			Timestamp:  time.Now().UTC(),
		})
		m.mu.Unlock()

		var result any = map[string]any{}
		switch rpc.Method {
		case "Page.addScriptToEvaluateOnNewDocument":
			id := m.nextScript.Add(1)
			result = map[string]any{"identifier": strconv.FormatInt(id, 10)}
		case "Runtime.evaluate":
			result = map[string]any{"result": map[string]any{"type": "undefined"}}
		}
		replyBytes, _ := json.Marshal(map[string]any{
			"id":     rpc.ID,
			"result": result,
		})
		if err := writeWSFrame(&writeMu, bufrw, 0x1, replyBytes); err != nil {
			return
		}
	}
}

func (m *MockCDPServer) lookupTargetType(id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.targets {
		if t.ID == id {
			return t.Type
		}
	}
	return "unknown"
}

func headerHasToken(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func readWSFrame(r *bufio.Reader) (opcode byte, fin bool, payload []byte, err error) {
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
		return 0, false, nil, errors.New("ws frame exceeds 16MB")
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

func writeWSFrame(mu *sync.Mutex, w *bufio.ReadWriter, opcode byte, payload []byte) error {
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
