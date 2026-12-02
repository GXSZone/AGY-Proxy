package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

// UpstreamError 表示已结构化分类且经脱敏处理的上游转发错误。
type UpstreamError struct {
	Kind   ErrorKind
	Status int // HTTP 状态码或 SOCKS5 REP 码（可选）
	Msg    string
	Err    error
}

func (e *UpstreamError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Msg, e.Err)
	}
	return e.Msg
}

func (e *UpstreamError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// bufferedConn 保留 bufio.Reader 预读缓冲，同时向下层透传 TCP 半关闭 CloseWrite。
type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.br.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// ValidateUpstream 校验并规范化 UpstreamConfig（与 internal/config 规则保持一致）。
func ValidateUpstream(up *config.UpstreamConfig) error {
	if up == nil {
		return errors.New("upstream config is nil")
	}
	up.Type = strings.ToLower(strings.TrimSpace(up.Type))
	switch up.Type {
	case config.UpstreamTypeNone, config.UpstreamTypeHTTP, config.UpstreamTypeSOCKS5:
	default:
		return fmt.Errorf("invalid upstream.type %q: must be empty, %q, or %q", up.Type, config.UpstreamTypeHTTP, config.UpstreamTypeSOCKS5)
	}
	if hasControlOrSpace(up.Host) {
		return errors.New("invalid upstream.host: contains whitespace or control characters")
	}
	if hasHeaderControl(up.Username) {
		return errors.New("invalid upstream.username: contains control characters")
	}
	if hasHeaderControl(up.Password) {
		return errors.New("invalid upstream.password: contains control characters")
	}
	if up.Type != config.UpstreamTypeNone {
		if strings.TrimSpace(up.Host) == "" {
			return errors.New("invalid upstream.host: required when upstream.type is set")
		}
		if up.Port < 1 || up.Port > 65535 {
			return fmt.Errorf("invalid upstream.port %d: must be between 1 and 65535", up.Port)
		}
		if up.Type == config.UpstreamTypeSOCKS5 && (len(up.Username) > 255 || len(up.Password) > 255) {
			return errors.New("invalid upstream credentials: RFC1929 username/password max length is 255 bytes")
		}
	} else if up.Port != 0 && (up.Port < 1 || up.Port > 65535) {
		return fmt.Errorf("invalid upstream.port %d: must be 0 or between 1 and 65535", up.Port)
	}
	return nil
}

func hasHeaderControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' || s[i] == '\n' || s[i] == 0 {
			return true
		}
	}
	return false
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isUpstreamConfigured(up config.UpstreamConfig) bool {
	t := strings.ToLower(strings.TrimSpace(up.Type))
	return (t == config.UpstreamTypeHTTP || t == config.UpstreamTypeSOCKS5) &&
		strings.TrimSpace(up.Host) != "" &&
		up.Port >= 1 && up.Port <= 65535
}

// CheckUpstreamSelfLoop 检查上游配置是否指向网关当前监听地址，防止自环递归连接放大。
func CheckUpstreamSelfLoop(listenAddr string, up config.UpstreamConfig) error {
	if !isUpstreamConfigured(up) {
		return nil
	}
	if isSelfLoopAddress(listenAddr, up.Host, up.Port) {
		return &UpstreamError{
			Kind: ErrKindBadRequest,
			Msg:  fmt.Sprintf("upstream %s:%d points to gateway listen address %q (self-loop rejected)", strings.TrimSpace(up.Host), up.Port, strings.TrimSpace(listenAddr)),
		}
	}
	return nil
}

func normalizeSelfLoopHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimRight(h, ".")
	h = strings.Trim(h, "[]")
	h = strings.TrimRight(h, ".")
	return h
}

// NormalizeHostForDial 去除主机名首尾空白与 IPv6 字面量方括号，便于安全传入 net.JoinHostPort。
func NormalizeHostForDial(raw string) string {
	return strings.Trim(strings.TrimSpace(raw), "[]")
}

func parseSelfLoopIP(host string) net.IP {
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		base := host[:idx]
		// 仅 IPv6 语法（含 IPv4-mapped IPv6 如 ::ffff:0.0.0.0）才允许附带 %zone 标识符
		if !strings.Contains(base, ":") {
			return nil
		}
		return net.ParseIP(base)
	}
	return net.ParseIP(host)
}

func isSelfLoopAddress(listenAddr, upHost string, upPort int) bool {
	if upPort < 1 || upPort > 65535 {
		return false
	}
	lHost, lPortStr, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return false
	}
	lPort, err := strconv.Atoi(lPortStr)
	if err != nil || lPort <= 0 || lPort != upPort {
		return false
	}

	lh := normalizeSelfLoopHost(lHost)
	uh := normalizeSelfLoopHost(upHost)
	if uh == "" {
		return false
	}

	lIP := parseSelfLoopIP(lh)
	uIP := parseSelfLoopIP(uh)

	lLoop := lh == "localhost" || (lIP != nil && lIP.IsLoopback())
	uLoop := uh == "localhost" || (uIP != nil && uIP.IsLoopback())
	lWild := lh == "" || (lIP != nil && (lIP.IsUnspecified() || (lIP.To4() != nil && lIP.To4().IsUnspecified())))
	uWild := uIP != nil && (uIP.IsUnspecified() || (uIP.To4() != nil && uIP.To4().IsUnspecified()))

	if (lWild || lLoop) && (uLoop || uWild) {
		return true
	}
	if lh != "" && lh == uh {
		return true
	}
	if lIP != nil && uIP != nil && lIP.Equal(uIP) {
		return true
	}
	return false
}

// ClassifyError 将底层拨号或协议错误映射为标准 ErrorKind。
func ClassifyError(err error) ErrorKind {
	if err == nil {
		return ErrKindNone
	}
	var uerr *UpstreamError
	if errors.As(err, &uerr) && uerr.Kind != "" {
		return uerr.Kind
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrKindTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ErrKindTimeout
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection refused") || strings.Contains(msg, "actively refused") || strings.Contains(msg, "wsaeconnrefused"):
		return ErrKindRefused
	case strings.Contains(msg, "no such host") || strings.Contains(msg, "network is unreachable") || strings.Contains(msg, "host is unreachable"):
		return ErrKindUnreachable
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded"):
		return ErrKindTimeout
	default:
		return ErrKindTransport
	}
}

func classifyDialErr(err error, upstreamAddr string) error {
	kind := ClassifyError(err)
	if kind == ErrKindTransport {
		kind = ErrKindUnreachable
	}
	return &UpstreamError{
		Kind: kind,
		Msg:  fmt.Sprintf("dial upstream %s failed (%s)", upstreamAddr, kind),
		Err:  err,
	}
}

func mapErrorToHTTPStatus(err error) (int, string) {
	switch ClassifyError(err) {
	case ErrKindNotConfigured:
		return http.StatusServiceUnavailable, "Service Unavailable"
	case ErrKindAuthFailed:
		return http.StatusProxyAuthRequired, "Proxy Authentication Required"
	case ErrKindTimeout:
		return http.StatusGatewayTimeout, "Gateway Timeout"
	case ErrKindRefused, ErrKindUnreachable, ErrKindRejected, ErrKindProtocol, ErrKindTransport:
		return http.StatusBadGateway, "Bad Gateway"
	case ErrKindBadRequest:
		return http.StatusBadRequest, "Bad Request"
	default:
		return http.StatusBadGateway, "Bad Gateway"
	}
}

func mapErrorToSOCKS5Rep(err error) byte {
	switch ClassifyError(err) {
	case ErrKindNotConfigured, ErrKindAuthFailed:
		return 0x02 // connection not allowed by ruleset
	case ErrKindRefused:
		return 0x05 // connection refused
	case ErrKindUnreachable:
		return 0x04 // host unreachable
	case ErrKindTimeout:
		return 0x06 // TTL expired
	default:
		return 0x01 // general SOCKS server failure
	}
}

func dialUpstreamTunnel(ctx context.Context, up config.UpstreamConfig, targetAddr string, timeout time.Duration) (net.Conn, error) {
	if !isUpstreamConfigured(up) {
		return nil, &UpstreamError{
			Kind: ErrKindNotConfigured,
			Msg:  "upstream proxy is not configured (silent direct connection blocked)",
		}
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	upAddr := net.JoinHostPort(NormalizeHostForDial(up.Host), strconv.Itoa(up.Port))
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(dialCtx, "tcp", upAddr)
	if err != nil {
		return nil, classifyDialErr(err, upAddr)
	}

	// 若上层 ctx 在握手期间被取消或超时，立即关闭底层连接打断阻塞读
	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = rawConn.Close()
	})

	if dl, ok := dialCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	var tunnelConn net.Conn
	switch strings.ToLower(strings.TrimSpace(up.Type)) {
	case config.UpstreamTypeHTTP:
		tunnelConn, err = handshakeHTTPConnectUpstream(rawConn, up, targetAddr)
	case config.UpstreamTypeSOCKS5:
		tunnelConn, err = handshakeSOCKS5Upstream(rawConn, up, targetAddr)
	default:
		err = &UpstreamError{
			Kind: ErrKindNotConfigured,
			Msg:  fmt.Sprintf("unsupported upstream type %q", up.Type),
		}
	}

	stopCancel()
	if err != nil {
		_ = rawConn.Close()
		// 若是因为 dialCtx 超时导致连接被关闭，统一归类为 ErrKindTimeout
		if errors.Is(dialCtx.Err(), context.DeadlineExceeded) {
			return nil, &UpstreamError{
				Kind: ErrKindTimeout,
				Msg:  fmt.Sprintf("upstream %s handshake timed out", upAddr),
				Err:  dialCtx.Err(),
			}
		}
		return nil, err
	}

	_ = tunnelConn.SetDeadline(time.Time{})
	return tunnelConn, nil
}

func handshakeHTTPConnectUpstream(rawConn net.Conn, up config.UpstreamConfig, targetAddr string) (net.Conn, error) {
	req := &http.Request{
		Method:     http.MethodConnect,
		URL:        &url.URL{Opaque: targetAddr},
		Host:       targetAddr,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
	}
	if up.Username != "" || up.Password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(up.Username + ":" + up.Password))
		req.Header.Set("Proxy-Authorization", "Basic "+cred)
	}

	if err := req.Write(rawConn); err != nil {
		return nil, &UpstreamError{
			Kind: ClassifyError(err),
			Msg:  "write CONNECT request to HTTP upstream failed",
			Err:  err,
		}
	}

	br := bufio.NewReaderSize(rawConn, 4096)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		kind := ClassifyError(err)
		if kind == ErrKindTransport {
			kind = ErrKindProtocol
		}
		return nil, &UpstreamError{
			Kind: kind,
			Msg:  "read CONNECT response from HTTP upstream failed",
			Err:  err,
		}
	}
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusProxyAuthRequired {
		return nil, &UpstreamError{
			Kind:   ErrKindAuthFailed,
			Status: resp.StatusCode,
			Msg:    "HTTP upstream authentication failed (407 Proxy Authentication Required)",
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &UpstreamError{
			Kind:   ErrKindRejected,
			Status: resp.StatusCode,
			Msg:    fmt.Sprintf("HTTP upstream rejected CONNECT with status %d", resp.StatusCode),
		}
	}

	return &bufferedConn{Conn: rawConn, br: br}, nil
}

func handshakeSOCKS5Upstream(rawConn net.Conn, up config.UpstreamConfig, targetAddr string) (net.Conn, error) {
	br := bufio.NewReaderSize(rawConn, 4096)
	hasCred := up.Username != "" || up.Password != ""

	var greeting []byte
	if hasCred {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := rawConn.Write(greeting); err != nil {
		return nil, &UpstreamError{
			Kind: ClassifyError(err),
			Msg:  "write SOCKS5 upstream greeting failed",
			Err:  err,
		}
	}

	var sel [2]byte
	if _, err := io.ReadFull(br, sel[:]); err != nil {
		kind := ClassifyError(err)
		if kind == ErrKindTransport {
			kind = ErrKindProtocol
		}
		return nil, &UpstreamError{
			Kind: kind,
			Msg:  "read SOCKS5 upstream greeting reply failed",
			Err:  err,
		}
	}
	if sel[0] != 0x05 {
		return nil, &UpstreamError{
			Kind: ErrKindProtocol,
			Msg:  fmt.Sprintf("SOCKS5 upstream returned unexpected version 0x%02x", sel[0]),
		}
	}

	switch sel[1] {
	case 0x00:
		// 无需认证
	case 0x02:
		if !hasCred {
			return nil, &UpstreamError{
				Kind: ErrKindAuthFailed,
				Msg:  "SOCKS5 upstream requires username/password authentication",
			}
		}
		if len(up.Username) > 255 || len(up.Password) > 255 {
			return nil, &UpstreamError{
				Kind: ErrKindAuthFailed,
				Msg:  "SOCKS5 username/password exceeds 255 bytes",
			}
		}
		authReq := make([]byte, 0, 3+len(up.Username)+len(up.Password))
		authReq = append(authReq, 0x01, byte(len(up.Username)))
		authReq = append(authReq, up.Username...)
		authReq = append(authReq, byte(len(up.Password)))
		authReq = append(authReq, up.Password...)
		if _, err := rawConn.Write(authReq); err != nil {
			return nil, &UpstreamError{
				Kind: ClassifyError(err),
				Msg:  "write SOCKS5 RFC1929 auth request failed",
				Err:  err,
			}
		}
		var authResp [2]byte
		if _, err := io.ReadFull(br, authResp[:]); err != nil {
			return nil, &UpstreamError{
				Kind: ErrKindAuthFailed,
				Msg:  "read SOCKS5 RFC1929 auth response failed",
				Err:  err,
			}
		}
		if authResp[0] != 0x01 || authResp[1] != 0x00 {
			return nil, &UpstreamError{
				Kind:   ErrKindAuthFailed,
				Status: int(authResp[1]),
				Msg:    fmt.Sprintf("SOCKS5 upstream RFC1929 authentication failed (status=0x%02x)", authResp[1]),
			}
		}
	case 0xFF:
		return nil, &UpstreamError{
			Kind: ErrKindAuthFailed,
			Msg:  "SOCKS5 upstream rejected authentication methods (0xFF)",
		}
	default:
		return nil, &UpstreamError{
			Kind: ErrKindProtocol,
			Msg:  fmt.Sprintf("SOCKS5 upstream selected unsupported auth method 0x%02x", sel[1]),
		}
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, &UpstreamError{
			Kind: ErrKindBadRequest,
			Msg:  "invalid target address for SOCKS5 upstream",
			Err:  err,
		}
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, &UpstreamError{
			Kind: ErrKindBadRequest,
			Msg:  "invalid target port for SOCKS5 upstream",
		}
	}

	reqPkt := make([]byte, 0, 7+len(host))
	reqPkt = append(reqPkt, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			reqPkt = append(reqPkt, 0x01)
			reqPkt = append(reqPkt, ip4...)
		} else {
			reqPkt = append(reqPkt, 0x04)
			reqPkt = append(reqPkt, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, &UpstreamError{
				Kind: ErrKindBadRequest,
				Msg:  "SOCKS5 target domain length out of range",
			}
		}
		reqPkt = append(reqPkt, 0x03, byte(len(host)))
		reqPkt = append(reqPkt, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(portNum))
	reqPkt = append(reqPkt, portBuf[:]...)

	if _, err := rawConn.Write(reqPkt); err != nil {
		return nil, &UpstreamError{
			Kind: ClassifyError(err),
			Msg:  "write SOCKS5 upstream CONNECT request failed",
			Err:  err,
		}
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(br, repHdr[:]); err != nil {
		kind := ClassifyError(err)
		if kind == ErrKindTransport {
			kind = ErrKindProtocol
		}
		return nil, &UpstreamError{
			Kind: kind,
			Msg:  "read SOCKS5 upstream CONNECT reply failed",
			Err:  err,
		}
	}
	if repHdr[0] != 0x05 {
		return nil, &UpstreamError{
			Kind: ErrKindProtocol,
			Msg:  fmt.Sprintf("SOCKS5 upstream reply has invalid version 0x%02x", repHdr[0]),
		}
	}

	// 消费 BND.ADDR 与 BND.PORT，保持流位置与后续隧道负荷精确对齐
	switch repHdr[3] {
	case 0x01:
		var rest [4 + 2]byte
		if _, err := io.ReadFull(br, rest[:]); err != nil {
			return nil, &UpstreamError{Kind: ErrKindProtocol, Msg: "read SOCKS5 BND IPv4 failed", Err: err}
		}
	case 0x04:
		var rest [16 + 2]byte
		if _, err := io.ReadFull(br, rest[:]); err != nil {
			return nil, &UpstreamError{Kind: ErrKindProtocol, Msg: "read SOCKS5 BND IPv6 failed", Err: err}
		}
	case 0x03:
		var dLen [1]byte
		if _, err := io.ReadFull(br, dLen[:]); err != nil {
			return nil, &UpstreamError{Kind: ErrKindProtocol, Msg: "read SOCKS5 BND domain length failed", Err: err}
		}
		rest := make([]byte, int(dLen[0])+2)
		if _, err := io.ReadFull(br, rest); err != nil {
			return nil, &UpstreamError{Kind: ErrKindProtocol, Msg: "read SOCKS5 BND domain failed", Err: err}
		}
	default:
		return nil, &UpstreamError{
			Kind: ErrKindProtocol,
			Msg:  fmt.Sprintf("SOCKS5 upstream reply has unsupported ATYP 0x%02x", repHdr[3]),
		}
	}

	if repHdr[1] != 0x00 {
		return nil, mapSOCKS5ReplyToError(repHdr[1])
	}

	return &bufferedConn{Conn: rawConn, br: br}, nil
}

func mapSOCKS5ReplyToError(rep byte) error {
	kind := ErrKindRejected
	switch rep {
	case 0x02:
		kind = ErrKindRejected
	case 0x03, 0x04:
		kind = ErrKindUnreachable
	case 0x05:
		kind = ErrKindRefused
	case 0x06:
		kind = ErrKindTimeout
	}
	return &UpstreamError{
		Kind:   kind,
		Status: int(rep),
		Msg:    fmt.Sprintf("SOCKS5 upstream CONNECT failed (REP=0x%02x)", rep),
	}
}
