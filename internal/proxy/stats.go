package proxy

import (
	"encoding/base64"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

// ErrorKind 对代理连接和上游转发故障进行结构化分类。
type ErrorKind string

const (
	ErrKindNone          ErrorKind = ""
	ErrKindNotConfigured ErrorKind = "upstream_not_configured"
	ErrKindAuthFailed    ErrorKind = "upstream_auth_failed"
	ErrKindTimeout       ErrorKind = "upstream_timeout"
	ErrKindRefused       ErrorKind = "upstream_refused"
	ErrKindUnreachable   ErrorKind = "upstream_unreachable"
	ErrKindRejected      ErrorKind = "upstream_rejected"
	ErrKindProtocol      ErrorKind = "upstream_protocol"
	ErrKindBadRequest    ErrorKind = "bad_request"
	ErrKindTransport     ErrorKind = "transport_error"
)

const defaultLogCapacity = 256

var (
	reBasicAuthHeader = regexp.MustCompile(`(?i)Basic\s+[A-Za-z0-9+/=]+`)
	reUserInfoURL     = regexp.MustCompile(`://[^/\s@]+:[^/\s@]*@`)
)

// ProxyStats 表示网关当前实时运行统计信息（snake_case JSON 对齐外部契约）。
type ProxyStats struct {
	ActiveConns   int64  `json:"active_conns"`
	TotalConns    int64  `json:"total_conns"`
	SuccessConns  int64  `json:"success_conns"`
	FailedConns   int64  `json:"failed_conns"`
	BytesSent     int64  `json:"bytes_sent"`
	BytesRecv     int64  `json:"bytes_recv"`
	UptimeSeconds int64  `json:"uptime_seconds"`
	Running       bool   `json:"running"`
	ListenAddr    string `json:"listen_addr"`
}

// ConnEvent 表示单条已脱敏的连接审计事件（snake_case JSON 对齐外部契约）。
type ConnEvent struct {
	Timestamp  time.Time `json:"timestamp"`
	Protocol   string    `json:"protocol"`    // "http_connect" | "http_plain" | "socks5" | "unknown"
	TargetHost string    `json:"target_host"` // "host:port"
	Status     string    `json:"status"`      // "success" | "failed"
	LatencyMs  int64     `json:"latency_ms"`
	Error      string    `json:"error"`
	ErrorKind  ErrorKind `json:"error_kind,omitempty"`
	BytesTx    int64     `json:"bytes_tx"`
	BytesRx    int64     `json:"bytes_rx"`
}

type statsTracker struct {
	activeConns  atomic.Int64
	totalConns   atomic.Int64
	successConns atomic.Int64
	failedConns  atomic.Int64
	bytesSent    atomic.Int64
	bytesRecv    atomic.Int64
}

func (s *statsTracker) snapshot(running bool, startTimeUnixNano int64, listenAddr string) ProxyStats {
	var uptime int64
	if running && startTimeUnixNano > 0 {
		d := time.Since(time.Unix(0, startTimeUnixNano))
		if d > 0 {
			uptime = int64(d.Seconds())
		}
	}
	return ProxyStats{
		ActiveConns:   s.activeConns.Load(),
		TotalConns:    s.totalConns.Load(),
		SuccessConns:  s.successConns.Load(),
		FailedConns:   s.failedConns.Load(),
		BytesSent:     s.bytesSent.Load(),
		BytesRecv:     s.bytesRecv.Load(),
		UptimeSeconds: uptime,
		Running:       running,
		ListenAddr:    listenAddr,
	}
}

// ringLogger 是并发安全的有界环状日志缓冲区，最新事件排在最前面。
type ringLogger struct {
	mu      sync.Mutex
	entries []ConnEvent
	cap     int
	head    int // 下一个写入位置
	count   int
}

func newRingLogger(capacity int) *ringLogger {
	if capacity <= 0 {
		capacity = defaultLogCapacity
	}
	return &ringLogger{
		entries: make([]ConnEvent, capacity),
		cap:     capacity,
	}
}

func (r *ringLogger) Add(ev ConnEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries[r.head] = ev
	r.head = (r.head + 1) % r.cap
	if r.count < r.cap {
		r.count++
	}
}

func (r *ringLogger) Recent(limit int) []ConnEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.count == 0 {
		return make([]ConnEvent, 0)
	}
	n := r.count
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]ConnEvent, 0, n)
	for i := 0; i < n; i++ {
		idx := (r.head - 1 - i + r.cap) % r.cap
		out = append(out, r.entries[idx])
	}
	return out
}

// sanitizeLogString 擦除日志或错误字符串中的密码、Basic Base64 凭据与 URL 用户信息。
func sanitizeLogString(msg string, up config.UpstreamConfig) string {
	if msg == "" {
		return ""
	}
	out := reBasicAuthHeader.ReplaceAllString(msg, "Basic [REDACTED]")
	out = reUserInfoURL.ReplaceAllString(out, "://[REDACTED]@")

	if up.Username != "" || up.Password != "" {
		rawCred := up.Username + ":" + up.Password
		b64Cred := base64.StdEncoding.EncodeToString([]byte(rawCred))
		if b64Cred != "" {
			out = strings.ReplaceAll(out, b64Cred, "[REDACTED]")
		}
	}
	if len(up.Password) >= 2 {
		out = strings.ReplaceAll(out, up.Password, "[REDACTED]")
	}
	return out
}

func sanitizeTargetHost(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(target); err == nil {
		return net.JoinHostPort(host, port)
	}
	// 移除可能带有的 userinfo
	if idx := strings.LastIndex(target, "@"); idx >= 0 && idx+1 < len(target) {
		target = target[idx+1:]
	}
	return target
}

func (g *Gateway) recordEvent(protocol, targetHost string, start time.Time, tx, rx int64, err error, up config.UpstreamConfig) {
	latency := time.Since(start).Milliseconds()
	if latency < 0 {
		latency = 0
	}
	ev := ConnEvent{
		Timestamp:  time.Now().UTC(),
		Protocol:   protocol,
		TargetHost: sanitizeTargetHost(targetHost),
		LatencyMs:  latency,
		BytesTx:    tx,
		BytesRx:    rx,
	}
	if err != nil {
		g.stats.failedConns.Add(1)
		ev.Status = "failed"
		ev.ErrorKind = ClassifyError(err)
		ev.Error = sanitizeLogString(err.Error(), up)
	} else {
		g.stats.successConns.Add(1)
		ev.Status = "success"
	}
	g.logs.Add(ev)
}

func formatErrorSummary(kind ErrorKind, status int, detail string) string {
	if status > 0 {
		return fmt.Sprintf("%s (status=%d): %s", kind, status, detail)
	}
	return fmt.Sprintf("%s: %s", kind, detail)
}
