package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

func writeHTTPErrorResponse(w io.Writer, statusCode int, statusText string) {
	var extra string
	if statusCode == http.StatusProxyAuthRequired {
		extra = "Proxy-Authenticate: Basic realm=\"agy-proxy\"\r\n"
	}
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n", statusCode, statusText, extra)
}

func writeUpstreamHTTPError(w io.Writer, err error) {
	code, text := mapErrorToHTTPStatus(err)
	writeHTTPErrorResponse(w, code, text)
}

func (g *Gateway) handleHTTP(ctx context.Context, pc *peekConn, start time.Time) {
	up := g.Upstream()

	req, err := http.ReadRequest(pc.br)
	if err != nil {
		writeHTTPErrorResponse(pc, http.StatusBadRequest, "Bad Request")
		g.recordEvent("http_plain", "", start, 0, 0, &UpstreamError{
			Kind: ErrKindBadRequest,
			Msg:  "malformed HTTP request",
			Err:  err,
		}, up)
		return
	}
	defer func() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
	}()

	if strings.EqualFold(req.Method, http.MethodConnect) {
		g.handleHTTPConnect(ctx, pc, req, start)
		return
	}

	g.handleHTTPPlain(ctx, pc, req, start)
}

func (g *Gateway) handleHTTPConnect(ctx context.Context, pc *peekConn, req *http.Request, start time.Time) {
	up := g.Upstream()

	targetAddr := strings.TrimSpace(req.RequestURI)
	if targetAddr == "" {
		targetAddr = strings.TrimSpace(req.Host)
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil || !isValidConnectHost(host) {
		writeHTTPErrorResponse(pc, http.StatusBadRequest, "Bad Request")
		g.recordEvent("http_connect", targetAddr, start, 0, 0, &UpstreamError{
			Kind: ErrKindBadRequest,
			Msg:  "invalid CONNECT target host:port",
			Err:  err,
		}, up)
		return
	}
	if !isDigitsOnly(portStr) {
		writeHTTPErrorResponse(pc, http.StatusBadRequest, "Bad Request")
		g.recordEvent("http_connect", targetAddr, start, 0, 0, &UpstreamError{
			Kind: ErrKindBadRequest,
			Msg:  "invalid CONNECT target port",
		}, up)
		return
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		writeHTTPErrorResponse(pc, http.StatusBadRequest, "Bad Request")
		g.recordEvent("http_connect", targetAddr, start, 0, 0, &UpstreamError{
			Kind: ErrKindBadRequest,
			Msg:  "invalid CONNECT target port",
		}, up)
		return
	}
	targetAddr = net.JoinHostPort(host, strconv.Itoa(portNum))

	// 清除握手超时，之后由 dialTimeout 与 ctx 生命周期控制
	_ = pc.SetReadDeadline(time.Time{})

	// 严格透明隧道：绝不 MITM TLS、绝不直连目标
	up = g.Upstream()
	upConn, err := g.dialUpstream(ctx, up, targetAddr)
	if err != nil {
		writeUpstreamHTTPError(pc, err)
		g.recordEvent("http_connect", targetAddr, start, 0, 0, err, up)
		return
	}
	if !g.trackConnIfActive(ctx, upConn) {
		_ = upConn.Close()
		g.recordEvent("http_connect", targetAddr, start, 0, 0, context.Canceled, up)
		return
	}
	defer func() {
		g.untrackConn(upConn)
		_ = upConn.Close()
	}()

	if _, err := io.WriteString(pc, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		g.recordEvent("http_connect", targetAddr, start, 0, 0, fmt.Errorf("write 200 Connection Established: %w", err), up)
		return
	}

	tx, rx, relayErr := relayBiDirectional(ctx, pc, upConn, g.halfCloseTimeout, g.stats)
	g.recordEvent("http_connect", targetAddr, start, tx, rx, relayErr, up)
}

func (g *Gateway) handleHTTPPlain(ctx context.Context, pc *peekConn, req *http.Request, start time.Time) {
	up := g.Upstream()

	hostPort, err := normalizeHTTPTargetHostPort(req)
	if err != nil {
		writeHTTPErrorResponse(pc, http.StatusBadRequest, "Bad Request")
		g.recordEvent("http_plain", req.Host, start, 0, 0, &UpstreamError{
			Kind: ErrKindBadRequest,
			Msg:  "missing or invalid HTTP target host",
			Err:  err,
		}, up)
		return
	}

	_ = pc.SetReadDeadline(time.Time{})

	// 严禁静默直连：未配置上游立即返回 503
	up = g.Upstream()
	if !isUpstreamConfigured(up) {
		upErr := &UpstreamError{
			Kind: ErrKindNotConfigured,
			Msg:  "upstream proxy is not configured (silent direct connection blocked)",
		}
		writeUpstreamHTTPError(pc, upErr)
		g.recordEvent("http_plain", hostPort, start, 0, 0, upErr, up)
		return
	}

	stripHopByHopHeaders(req.Header)
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.Close = true
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}

	var txLocal, rxLocal atomic.Int64
	var upConn net.Conn
	isHTTPUpstream := strings.EqualFold(up.Type, config.UpstreamTypeHTTP)

	if isHTTPUpstream {
		if loopErr := CheckUpstreamSelfLoop(g.ListenAddr(), up); loopErr != nil {
			writeUpstreamHTTPError(pc, loopErr)
			g.recordEvent("http_plain", hostPort, start, 0, 0, loopErr, up)
			return
		}
		upAddr := net.JoinHostPort(NormalizeHostForDial(up.Host), strconv.Itoa(up.Port))
		dialCtx, cancel := context.WithTimeout(ctx, g.dialTimeout)
		dialer := &net.Dialer{Timeout: g.dialTimeout}
		upConn, err = dialer.DialContext(dialCtx, "tcp", upAddr)
		cancel()
		if err != nil {
			upErr := classifyDialErr(err, upAddr)
			writeUpstreamHTTPError(pc, upErr)
			g.recordEvent("http_plain", hostPort, start, 0, 0, upErr, up)
			return
		}
		if up.Username != "" || up.Password != "" {
			cred := base64.StdEncoding.EncodeToString([]byte(up.Username + ":" + up.Password))
			req.Header.Set("Proxy-Authorization", "Basic "+cred)
		}
	} else {
		upConn, err = g.dialUpstream(ctx, up, hostPort)
		if err != nil {
			writeUpstreamHTTPError(pc, err)
			g.recordEvent("http_plain", hostPort, start, 0, 0, err, up)
			return
		}
	}

	if !g.trackConnIfActive(ctx, upConn) {
		_ = upConn.Close()
		g.recordEvent("http_plain", hostPort, start, 0, 0, context.Canceled, up)
		return
	}
	stopCtxCancel := context.AfterFunc(ctx, func() {
		_ = upConn.Close()
		_ = pc.Close()
	})
	defer func() {
		stopCtxCancel()
		g.untrackConn(upConn)
		_ = upConn.Close()
	}()

	// 为发送上游请求与读取响应头阶段施加 g.dialTimeout 约束，避免黑洞上游导致永久挂起
	opTimeout := g.dialTimeout
	if opTimeout <= 0 {
		opTimeout = defaultDialTimeout
	}
	opCtx, opCancel := context.WithTimeout(ctx, opTimeout)
	if dl, ok := opCtx.Deadline(); ok {
		_ = upConn.SetDeadline(dl)
	} else {
		_ = upConn.SetDeadline(time.Now().Add(opTimeout))
	}
	stopOpCancel := context.AfterFunc(opCtx, func() {
		_ = upConn.Close()
	})
	cleanupOp := func() error {
		_ = stopOpCancel()
		opErr := opCtx.Err()
		opCancel()
		return opErr
	}

	upCW := &countingWriter{w: upConn, global: &g.stats.bytesSent, local: &txLocal}
	if isHTTPUpstream {
		err = req.WriteProxy(upCW)
	} else {
		err = req.Write(upCW)
	}
	if err != nil {
		opErr := cleanupOp()
		var upErr error
		if errors.Is(opErr, context.DeadlineExceeded) && ctx.Err() == nil {
			upErr = &UpstreamError{
				Kind: ErrKindTimeout,
				Msg:  "write plain HTTP request to upstream timed out",
				Err:  err,
			}
		} else {
			upErr = &UpstreamError{
				Kind: ClassifyError(err),
				Msg:  "write plain HTTP request to upstream failed",
				Err:  err,
			}
		}
		writeUpstreamHTTPError(pc, upErr)
		g.recordEvent("http_plain", hostPort, start, txLocal.Load(), rxLocal.Load(), upErr, up)
		return
	}

	upCR := &countingReader{r: upConn, global: &g.stats.bytesRecv, local: &rxLocal}
	upBR := bufio.NewReaderSize(upCR, 4096)
	resp, err := http.ReadResponse(upBR, req)
	opErr := cleanupOp()
	if err != nil {
		var upErr error
		if errors.Is(opErr, context.DeadlineExceeded) && ctx.Err() == nil {
			upErr = &UpstreamError{
				Kind: ErrKindTimeout,
				Msg:  "read plain HTTP response from upstream timed out",
				Err:  err,
			}
		} else {
			kind := ClassifyError(err)
			if kind == ErrKindTransport {
				kind = ErrKindProtocol
			}
			upErr = &UpstreamError{
				Kind: kind,
				Msg:  "read plain HTTP response from upstream failed",
				Err:  err,
			}
		}
		writeUpstreamHTTPError(pc, upErr)
		g.recordEvent("http_plain", hostPort, start, txLocal.Load(), rxLocal.Load(), upErr, up)
		return
	}
	defer func() {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}()

	if isHTTPUpstream && resp.StatusCode == http.StatusProxyAuthRequired {
		upErr := &UpstreamError{
			Kind:   ErrKindAuthFailed,
			Status: resp.StatusCode,
			Msg:    "HTTP upstream authentication failed (407 Proxy Authentication Required)",
		}
		writeUpstreamHTTPError(pc, upErr)
		g.recordEvent("http_plain", hostPort, start, txLocal.Load(), rxLocal.Load(), upErr, up)
		return
	}

	// 读取响应头完成且非 407 后清除读写阶段 deadline，仅保留网关 ctx 关闭联动，避免长流大响应被误砍
	_ = upConn.SetDeadline(time.Time{})

	stripHopByHopHeaders(resp.Header)
	resp.Close = true
	if writeErr := resp.Write(pc); writeErr != nil {
		g.recordEvent("http_plain", hostPort, start, txLocal.Load(), rxLocal.Load(), fmt.Errorf("write HTTP response to client: %w", writeErr), up)
		return
	}

	g.recordEvent("http_plain", hostPort, start, txLocal.Load(), rxLocal.Load(), nil, up)
}

func normalizeHTTPTargetHostPort(req *http.Request) (string, error) {
	rawHost := strings.TrimSpace(req.URL.Host)
	if rawHost == "" {
		rawHost = strings.TrimSpace(req.Host)
	}
	if rawHost == "" {
		return "", errors.New("empty host")
	}
	if hasControlOrSpace(rawHost) {
		return "", errors.New("invalid host: contains whitespace or control characters")
	}
	if host, portStr, err := net.SplitHostPort(rawHost); err == nil {
		host = strings.TrimSpace(host)
		if host == "" {
			return "", errors.New("empty host in host:port")
		}
		if !isDigitsOnly(portStr) {
			return "", fmt.Errorf("invalid target port %q", portStr)
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			return "", fmt.Errorf("target port %q out of range [1, 65535]", portStr)
		}
		return net.JoinHostPort(host, strconv.Itoa(portNum)), nil
	}
	defaultPort := "80"
	if strings.EqualFold(req.URL.Scheme, "https") {
		defaultPort = "443"
	}
	host := strings.Trim(rawHost, "[]")
	if host == "" {
		return "", errors.New("empty host")
	}
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return "", fmt.Errorf("invalid target host %q", rawHost)
	}
	return net.JoinHostPort(host, defaultPort), nil
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func stripHopByHopHeaders(h http.Header) {
	if h == nil {
		return
	}
	for _, connVal := range h.Values("Connection") {
		for _, token := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(token); name != "" {
				h.Del(name)
			}
		}
	}
	hopHeaders := []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Connection",
		"Te",
		"Trailers",
		"Transfer-Encoding",
		"Upgrade",
	}
	for _, k := range hopHeaders {
		if k == "Transfer-Encoding" {
			// Transfer-Encoding 由 net/http resp.Write/req.Write 自行处理，不强行删以免破坏 chunked 状态
			continue
		}
		h.Del(k)
	}
}

func isValidConnectHost(host string) bool {
	if host == "" || strings.TrimSpace(host) != host {
		return false
	}
	if strings.ContainsAny(host, "@ \t\r\n/\\?#") {
		return false
	}
	for i := 0; i < len(host); i++ {
		if host[i] < 0x20 || host[i] == 0x7f {
			return false
		}
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if len(host) > 253 || strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	return true
}
