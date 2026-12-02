package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

const (
	defaultDialTimeout      = 10 * time.Second
	defaultHandshakeTimeout = 10 * time.Second
	defaultHalfCloseTimeout = 30 * time.Second
)

var (
	// ErrGatewayAlreadyRunning 表示 Gateway 已处于运行状态。
	ErrGatewayAlreadyRunning = errors.New("proxy gateway is already running")
)

// GatewayOption 配置 Gateway 可选参数。
type GatewayOption func(*Gateway)

// WithDialTimeout 设置上游拨号及握手总超时。
func WithDialTimeout(d time.Duration) GatewayOption {
	return func(g *Gateway) {
		if d > 0 {
			g.dialTimeout = d
		}
	}
}

// WithHandshakeTimeout 设置入站客户端首字节与协议握手超时。
func WithHandshakeTimeout(d time.Duration) GatewayOption {
	return func(g *Gateway) {
		if d > 0 {
			g.handshakeTimeout = d
		}
	}
}

// WithHalfCloseTimeout 设置半关闭后等待对端残余数据的兜底超时。
func WithHalfCloseTimeout(d time.Duration) GatewayOption {
	return func(g *Gateway) {
		if d >= 0 {
			g.halfCloseTimeout = d
		}
	}
}

// WithLogCapacity 设置有界环状日志缓冲区容量（默认 256）。
func WithLogCapacity(n int) GatewayOption {
	return func(g *Gateway) {
		if n > 0 {
			g.logCapacity = n
		}
	}
}

// Gateway 是支持同端口 HTTP/HTTPS CONNECT 与 SOCKS5 自动分流的本地代理网关。
type Gateway struct {
	listenAddr string

	lifeMu      sync.Mutex
	mu          sync.RWMutex
	upstream    config.UpstreamConfig
	ln          net.Listener
	cancel      context.CancelFunc
	runWG       *sync.WaitGroup
	runDone     chan struct{}
	prevRunDone chan struct{}

	running   atomic.Bool
	startTime atomic.Int64 // UnixNano

	connsMu     sync.Mutex
	accepting   bool
	activeConns map[net.Conn]struct{}

	dialTimeout      time.Duration
	handshakeTimeout time.Duration
	halfCloseTimeout time.Duration
	logCapacity      int

	stats *statsTracker
	logs  *ringLogger
}

// ValidateListenAddr 校验网关监听地址（允许端口 0，与 internal/config 规则保持一致）。
func ValidateListenAddr(addr string) error {
	if strings.TrimSpace(addr) == "" {
		return errors.New("listen_addr cannot be empty")
	}
	if hasControlOrSpace(addr) {
		return errors.New("listen_addr contains whitespace or control characters")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if portStr == "" {
		return errors.New("port is required")
	}
	if !isDigitsOnly(portStr) {
		return fmt.Errorf("invalid port %q", portStr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("port %q must be between 0 and 65535", portStr)
	}
	if host != "" && !strings.EqualFold(host, "localhost") && net.ParseIP(host) == nil {
		return fmt.Errorf("host %q must be a valid IP, localhost, or empty", host)
	}
	return nil
}

// NewGateway 创建可多实例化的本地代理网关。
func NewGateway(listenAddr string, upstream config.UpstreamConfig, opts ...GatewayOption) (*Gateway, error) {
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = config.DefaultListenAddr
	}
	if err := ValidateListenAddr(listenAddr); err != nil {
		return nil, fmt.Errorf("invalid listen_addr: %w", err)
	}
	upCopy := upstream
	if err := ValidateUpstream(&upCopy); err != nil {
		return nil, err
	}
	if err := CheckUpstreamSelfLoop(listenAddr, upCopy); err != nil {
		return nil, err
	}

	g := &Gateway{
		listenAddr:       strings.TrimSpace(listenAddr),
		upstream:         upCopy,
		activeConns:      make(map[net.Conn]struct{}),
		dialTimeout:      defaultDialTimeout,
		handshakeTimeout: defaultHandshakeTimeout,
		halfCloseTimeout: defaultHalfCloseTimeout,
		logCapacity:      defaultLogCapacity,
		stats:            &statsTracker{},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(g)
		}
	}
	g.logs = newRingLogger(g.logCapacity)
	return g, nil
}

// Start 同步绑定监听端口并启动 Accept 循环；端口冲突立即返回 error。
func (g *Gateway) Start() error {
	g.lifeMu.Lock()
	defer g.lifeMu.Unlock()

	if g.running.Load() {
		return ErrGatewayAlreadyRunning
	}
	// 若上一轮 Stop(ctx) 因超时提前返回，确保其后台 goroutine 完全退出后再开启新一轮实例
	if g.prevRunDone != nil {
		g.closeAllActiveConns()
		<-g.prevRunDone
		g.prevRunDone = nil
	}

	ln, err := net.Listen("tcp", g.listenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", g.listenAddr, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runWG := &sync.WaitGroup{}
	runDone := make(chan struct{})

	g.mu.Lock()
	if err := CheckUpstreamSelfLoop(ln.Addr().String(), g.upstream); err != nil {
		g.mu.Unlock()
		cancel()
		_ = ln.Close()
		return err
	}
	g.ln = ln
	g.cancel = cancel
	g.runWG = runWG
	g.runDone = runDone
	g.startTime.Store(time.Now().UnixNano())
	g.connsMu.Lock()
	g.accepting = true
	g.connsMu.Unlock()
	g.running.Store(true)
	g.mu.Unlock()

	runWG.Add(1)
	go g.acceptLoop(ctx, ln, runWG)
	return nil
}

func (g *Gateway) acceptLoop(ctx context.Context, ln net.Listener, runWG *sync.WaitGroup) {
	defer runWG.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || !g.running.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		// 拿到连接后立即在 connsMu 保护下检查运行状态并同步登记，消除 Accept()->trackConn() 竞态窗口
		if !g.trackConnIfActive(ctx, conn) {
			_ = conn.Close()
			return
		}
		runWG.Add(1)
		go func(c net.Conn) {
			defer runWG.Done()
			g.handleConn(ctx, c)
		}(conn)
	}
}

// Stop 优雅关闭网关：停止监听、取消上下文、强制释放所有活跃连接并回收 goroutine。
func (g *Gateway) Stop(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	g.lifeMu.Lock()
	defer g.lifeMu.Unlock()

	if !g.running.Load() {
		if g.prevRunDone != nil {
			select {
			case <-g.prevRunDone:
				g.prevRunDone = nil
				return nil
			case <-ctx.Done():
				g.closeAllActiveConns()
				return ctx.Err()
			}
		}
		return nil
	}

	g.mu.Lock()
	g.running.Store(false)
	ln := g.ln
	g.ln = nil
	cancel := g.cancel
	g.cancel = nil
	runWG := g.runWG
	runDone := g.runDone
	g.runWG = nil
	g.runDone = nil
	g.mu.Unlock()

	g.connsMu.Lock()
	g.accepting = false
	g.connsMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}

	g.closeAllActiveConns()

	if runWG == nil || runDone == nil {
		return nil
	}

	go func() {
		runWG.Wait()
		close(runDone)
	}()

	select {
	case <-runDone:
		return nil
	case <-ctx.Done():
		g.closeAllActiveConns()
		g.prevRunDone = runDone
		return ctx.Err()
	}
}

func (g *Gateway) trackConnIfActive(ctx context.Context, c net.Conn) bool {
	if c == nil {
		return false
	}
	g.connsMu.Lock()
	if !g.accepting || !g.running.Load() || (ctx != nil && ctx.Err() != nil) {
		g.connsMu.Unlock()
		return false
	}
	g.activeConns[c] = struct{}{}
	g.connsMu.Unlock()
	return true
}

func (g *Gateway) untrackConn(c net.Conn) {
	if c == nil {
		return
	}
	g.connsMu.Lock()
	delete(g.activeConns, c)
	g.connsMu.Unlock()
}

func (g *Gateway) closeAllActiveConns() {
	g.connsMu.Lock()
	conns := make([]net.Conn, 0, len(g.activeConns))
	for c := range g.activeConns {
		conns = append(conns, c)
	}
	g.connsMu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
}

// ListenAddr 返回网关当前正在监听的真实地址（含 :0 动态分配的端口）；未运行时返回空字符串。
func (g *Gateway) ListenAddr() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.running.Load() && g.ln != nil {
		return g.ln.Addr().String()
	}
	return ""
}

// SetUpstream 运行期热更新上游代理配置，对后续新连接立即生效。
func (g *Gateway) SetUpstream(upstream config.UpstreamConfig) error {
	upCopy := upstream
	if err := ValidateUpstream(&upCopy); err != nil {
		return err
	}
	g.mu.Lock()
	effectiveAddr := g.listenAddr
	if g.running.Load() && g.ln != nil {
		effectiveAddr = g.ln.Addr().String()
	}
	if err := CheckUpstreamSelfLoop(effectiveAddr, upCopy); err != nil {
		g.mu.Unlock()
		return err
	}
	g.upstream = upCopy
	g.mu.Unlock()
	return nil
}

// Upstream 并发安全返回当前上游配置快照。
func (g *Gateway) Upstream() config.UpstreamConfig {
	g.mu.RLock()
	up := g.upstream
	g.mu.RUnlock()
	return up
}

// Stats 返回当前并发安全的运行统计快照。
func (g *Gateway) Stats() ProxyStats {
	running := g.running.Load()
	addr := g.ListenAddr()
	return g.stats.snapshot(running, g.startTime.Load(), addr)
}

// RecentLogs 返回最多 limit 条最近连接事件（最新在前）；limit <= 0 返回全部缓存事件。
func (g *Gateway) RecentLogs(limit int) []ConnEvent {
	return g.logs.Recent(limit)
}

// DialViaUpstream 复用网关当前上游状态机直接建立通往 targetAddr 的隧道连接。
func (g *Gateway) DialViaUpstream(ctx context.Context, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return g.dialUpstream(ctx, g.Upstream(), targetAddr)
}

func (g *Gateway) dialUpstream(ctx context.Context, up config.UpstreamConfig, targetAddr string) (net.Conn, error) {
	if err := CheckUpstreamSelfLoop(g.ListenAddr(), up); err != nil {
		return nil, err
	}
	return dialUpstreamTunnel(ctx, up, targetAddr, g.dialTimeout)
}
