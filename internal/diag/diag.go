package diag

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/proxy"
)

const (
	OverallHealthy  = "healthy"
	OverallDegraded = "degraded"
	OverallError    = "error"

	CheckStatusOK       = "ok"
	CheckStatusDegraded = "degraded"
	CheckStatusError    = "error"
	CheckStatusSkipped  = "skipped"

	NoRegistryEnvVar  = "AGY_PROXY_NO_REGISTRY"
	ProbeURLEnvVar    = "AGY_PROXY_PROBE_URL"
	ProbeCAFileEnvVar = "AGY_PROXY_PROBE_CA_FILE"
)

// UpstreamCandidate 表示只读探测发现的本地候选上游代理。
type UpstreamCandidate struct {
	Type      string `json:"type"`   // "http" | "socks5"
	Host      string `json:"host"`   // 如 "127.0.0.1"
	Port      int    `json:"port"`   // 1..65535
	Source    string `json:"source"` // "windows_system_proxy" | "macos_system_proxy" | "linux_system_proxy" | "local_port_scan"
	Reachable bool   `json:"reachable"`
}

// CheckItem 表示四级诊断流水线中的单项检查结果。
type CheckItem struct {
	Name       string `json:"name"`
	Status     string `json:"status"` // "ok" | "degraded" | "error" | "skipped"
	LatencyMs  int64  `json:"latency_ms"`
	Detail     string `json:"detail"`
	Suggestion string `json:"suggestion"`
}

// DiagReport 表示完整四级诊断结果报告。
type DiagReport struct {
	Timestamp           time.Time           `json:"timestamp"`
	OverallStatus       string              `json:"overall_status"`
	Checks              []CheckItem         `json:"checks"`
	DiscoveredUpstreams []UpstreamCandidate `json:"discovered_upstreams"`
}

// ScanOptions 控制本地候选上游只读扫描行为。
type ScanOptions struct {
	NoRegistry     bool
	ExcludeAddr    string
	ProbePorts     []int
	PerPortTimeout time.Duration
}

// DiagOptions 控制四级诊断流水线行为。
type DiagOptions struct {
	ProbeURL      string
	ProbeCAFile   string
	ScanUpstreams bool
	NoRegistry    bool
	Timeout       time.Duration
}

type commonPortSpec struct {
	Port        int
	DefaultType string
}

var defaultCommonProxyPorts = []commonPortSpec{
	{Port: 7890, DefaultType: "http"},
	{Port: 7897, DefaultType: "http"},
	{Port: 7891, DefaultType: "socks5"},
	{Port: 10808, DefaultType: "socks5"},
	{Port: 10809, DefaultType: "http"},
	{Port: 1080, DefaultType: "socks5"},
	{Port: 8080, DefaultType: "http"},
	{Port: 8888, DefaultType: "http"},
	{Port: 2080, DefaultType: "socks5"},
	{Port: 2081, DefaultType: "http"},
}

// ScanLocalUpstreams 只读扫描系统代理与常用本地代理端口（绝不修改注册表或系统设置）。
func ScanLocalUpstreams(ctx context.Context) []UpstreamCandidate {
	return ScanLocalUpstreamsWithOptions(ctx, ScanOptions{})
}

// ScanLocalUpstreamsWithOptions 按指定选项只读扫描候选本地上游代理。
func ScanLocalUpstreamsWithOptions(ctx context.Context, opts ScanOptions) []UpstreamCandidate {
	if ctx == nil {
		ctx = context.Background()
	}
	candidates := make([]UpstreamCandidate, 0)
	if ctx.Err() != nil {
		return candidates
	}

	perTimeout := opts.PerPortTimeout
	if perTimeout <= 0 {
		perTimeout = 160 * time.Millisecond
	}
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return candidates
		}
		if rem < 300*time.Millisecond {
			budget := rem / 3
			if budget < 40*time.Millisecond {
				budget = 40 * time.Millisecond
			}
			if budget < perTimeout {
				perTimeout = budget
			}
		}
	}

	excludePort := parseExcludeLoopbackPort(opts.ExcludeAddr)

	noRegistry := opts.NoRegistry || os.Getenv(NoRegistryEnvVar) == "1"
	type candidateSpec struct {
		cand       UpstreamCandidate
		sniffProto bool
	}
	var specs []candidateSpec
	seen := make(map[string]struct{})
	addSpec := func(c UpstreamCandidate, sniffProto bool) {
		if excludePort > 0 && isLoopbackHost(c.Host) && c.Port == excludePort {
			return
		}
		key := fmt.Sprintf("%s:%d:%s", strings.ToLower(c.Host), c.Port, c.Type)
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		specs = append(specs, candidateSpec{cand: c, sniffProto: sniffProto})
	}

	if !noRegistry {
		if sysCands, err := readSystemProxySettingsOS(ctx); err == nil {
			for _, item := range sysCands {
				needSniff := item.Type == ""
				if item.Type == "" {
					item.Type = "http"
				}
				addSpec(item, needSniff)
			}
		}
	}

	if len(opts.ProbePorts) > 0 {
		for _, p := range opts.ProbePorts {
			if p < 1 || p > 65535 {
				continue
			}
			addSpec(UpstreamCandidate{
				Type:   "http",
				Host:   "127.0.0.1",
				Port:   p,
				Source: "local_port_scan",
			}, true)
		}
	} else {
		for _, spec := range defaultCommonProxyPorts {
			addSpec(UpstreamCandidate{
				Type:   spec.DefaultType,
				Host:   "127.0.0.1",
				Port:   spec.Port,
				Source: "local_port_scan",
			}, true)
		}
	}

	if len(specs) == 0 {
		return candidates
	}

	results := make([]UpstreamCandidate, len(specs))
	keep := make([]bool, len(specs))
	for i, sp := range specs {
		results[i] = sp.cand
		if isSystemProxySource(sp.cand.Source) {
			keep[i] = true
		}
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)

	for i, sp := range specs {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(idx int, s candidateSpec) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}

			c := s.cand
			addr := net.JoinHostPort(proxy.NormalizeHostForDial(c.Host), strconv.Itoa(c.Port))
			dialCtx, cancel := context.WithTimeout(ctx, perTimeout)
			d := &net.Dialer{Timeout: perTimeout}
			conn, err := d.DialContext(dialCtx, "tcp", addr)
			cancel()
			if err == nil {
				c.Reachable = true
				if s.sniffProto {
					if detected := probeSOCKS5Greeting(ctx, conn, 80*time.Millisecond); detected != "" {
						c.Type = detected
					}
				}
				_ = conn.Close()
			}
			results[idx] = c
			if isSystemProxySource(c.Source) || c.Reachable {
				keep[idx] = true
			}
		}(i, sp)
	}
	wg.Wait()

	for i, ok := range keep {
		if !ok {
			continue
		}
		c := results[i]
		// 系统代理即使不可达也保留，便于排查；本地端口扫描仅保留可达项
		if isSystemProxySource(c.Source) || c.Reachable {
			candidates = append(candidates, c)
		}
	}
	return candidates
}

// probeSOCKS5Greeting 在已建立的本地回环 TCP 连接上发送 3 字节 SOCKS5 问候（零外网），确认是否为 SOCKS5 服务。
func probeSOCKS5Greeting(ctx context.Context, conn net.Conn, timeout time.Duration) string {
	if conn == nil {
		return ""
	}
	if ctx != nil {
		if ctx.Err() != nil {
			return ""
		}
		timeout = stepTimeout(ctx, timeout)
		stopCancel := context.AfterFunc(ctx, func() {
			_ = conn.Close()
		})
		defer stopCancel()
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return ""
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return ""
	}
	if resp[0] == 0x05 {
		return "socks5"
	}
	return ""
}

// parseWindowsProxyServer 解析 Windows ProxyServer 字符串（支持纯 host:port、scheme://host:port 与分号映射表）。
func parseWindowsProxyServer(raw string) []UpstreamCandidate {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return make([]UpstreamCandidate, 0)
	}

	out := make([]UpstreamCandidate, 0)
	seen := make(map[string]struct{})
	appendUnique := func(typ, hostPort string) {
		hostPort = strings.TrimSpace(hostPort)
		if hostPort == "" {
			return
		}
		if strings.Contains(hostPort, "://") {
			u, err := url.Parse(hostPort)
			if err != nil || u.Host == "" {
				return
			}
			if typ == "" {
				typ = normalizeSchemeToProxyType(u.Scheme)
			}
			hostPort = u.Host
		}
		host, portStr, err := net.SplitHostPort(hostPort)
		if err != nil {
			return
		}
		host = strings.Trim(strings.TrimSpace(host), "[]")
		if host == "" {
			return
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return
		}
		key := fmt.Sprintf("%s:%d:%s", strings.ToLower(host), port, typ)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, UpstreamCandidate{
			Type:   typ,
			Host:   host,
			Port:   port,
			Source: "windows_system_proxy",
		})
	}

	parts := strings.Split(raw, ";")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if eqIdx := strings.IndexByte(part, '='); eqIdx >= 0 {
			proto := strings.ToLower(strings.TrimSpace(part[:eqIdx]))
			addr := strings.TrimSpace(part[eqIdx+1:])
			switch proto {
			case "http", "https":
				appendUnique("http", addr)
			case "socks", "socks5", "socks4", "socks5h":
				appendUnique("socks5", addr)
			}
			continue
		}
		appendUnique("", part)
	}
	return out
}

func normalizeSchemeToProxyType(scheme string) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "http", "https":
		return "http"
	case "socks", "socks5", "socks4", "socks5h":
		return "socks5"
	default:
		return ""
	}
}

func parseExcludeLoopbackPort(addr string) int {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return 0
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	if host != "" && !isLoopbackHost(host) && host != "0.0.0.0" && host != "::" {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// RunDiagnostics 执行四级诊断流水线（默认开启本地候选扫描，Level 3 仅在传入 probeURL 或设置 AGY_PROXY_PROBE_URL 时执行）。
func RunDiagnostics(ctx context.Context, gw *proxy.Gateway, cfg *config.Config, probeURL string) DiagReport {
	return RunDiagnosticsWithOptions(ctx, gw, cfg, DiagOptions{
		ProbeURL:      probeURL,
		ScanUpstreams: true,
	})
}

// RunDiagnosticsWithOptions 按显式选项执行四级诊断流水线。
func RunDiagnosticsWithOptions(ctx context.Context, gw *proxy.Gateway, cfg *config.Config, opts DiagOptions) DiagReport {
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	if opts.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
	} else if _, hasDL := ctx.Deadline(); !hasDL {
		ctx, cancel = context.WithTimeout(ctx, 8*time.Second)
	}
	if cancel != nil {
		defer cancel()
	}

	report := DiagReport{
		Timestamp:           time.Now().UTC(),
		Checks:              make([]CheckItem, 0, 3),
		DiscoveredUpstreams: make([]UpstreamCandidate, 0),
	}

	// Level 1: 本地代理网关监听与回环建连检测
	l1Check, gwLoopbackAddr := runLevel1LocalGateway(ctx, gw, cfg)

	// 只读候选上游扫描（预算严格受控，防止挤压后续诊断步骤）
	if opts.ScanUpstreams {
		excludeAddr := gwLoopbackAddr
		if excludeAddr == "" && cfg != nil {
			excludeAddr = cfg.ListenAddr
		}
		scanBudget := 350 * time.Millisecond
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem/4 < scanBudget {
				scanBudget = rem / 4
			}
		}
		if scanBudget >= 50*time.Millisecond {
			scanCtx, scanCancel := context.WithTimeout(ctx, scanBudget)
			report.DiscoveredUpstreams = ScanLocalUpstreamsWithOptions(scanCtx, ScanOptions{
				NoRegistry:  opts.NoRegistry,
				ExcludeAddr: excludeAddr,
			})
			scanCancel()
		}
	}

	// Level 2: 上游代理配置校验 + TCP 连通 + 零外网真实协议握手
	l2Check := runLevel2UpstreamHandshake(ctx, cfg)

	// Level 3: 可控端到端探针（遵循防封号红线，默认跳过，强制 http.ProxyURL）
	l3Check := runLevel3E2EProbe(ctx, l1Check.Status == CheckStatusOK, gwLoopbackAddr, opts)

	// Level 4: 汇总生成确定性 OverallStatus
	report.Checks = append(report.Checks, l1Check, l2Check, l3Check)
	report.OverallStatus = aggregateOverallStatus(report.Checks)
	return report
}

func runLevel1LocalGateway(ctx context.Context, gw *proxy.Gateway, cfg *config.Config) (CheckItem, string) {
	item := CheckItem{
		Name: "local_gateway",
	}

	var rawAddr string
	if gw != nil {
		st := gw.Stats()
		rawAddr = strings.TrimSpace(gw.ListenAddr())
		if !st.Running || rawAddr == "" {
			item.Status = CheckStatusError
			item.Detail = "本地代理网关实例未运行或监听地址为空"
			item.Suggestion = "请先启动本地代理网关后再执行诊断"
			return item, ""
		}
	} else {
		if cfg == nil || strings.TrimSpace(cfg.ListenAddr) == "" {
			item.Status = CheckStatusError
			item.Detail = "未检测到运行中的本地网关，且配置 listen_addr 为空"
			item.Suggestion = "请先启动 agy-proxy serve，或在配置中指定有效的本地监听地址（如 127.0.0.1:17890）"
			return item, ""
		}
		rawAddr = strings.TrimSpace(cfg.ListenAddr)
		_, portStr, err := net.SplitHostPort(rawAddr)
		if err != nil {
			item.Status = CheckStatusError
			item.Detail = fmt.Sprintf("本地网关监听地址格式无效 (%q): %v", rawAddr, err)
			item.Suggestion = "请检查配置中的 listen_addr 格式（例如 127.0.0.1:17890）"
			return item, ""
		}
		if portNum, err := strconv.Atoi(portStr); err != nil || portNum <= 0 || portNum > 65535 {
			item.Status = CheckStatusError
			item.Detail = fmt.Sprintf("未检测到运行中的本地网关，且配置端口为 %q（无法对未指定随机端口执行外部回环探测）", portStr)
			item.Suggestion = "请先启动 agy-proxy serve，或在配置中指定固定监听端口"
			return item, ""
		}
	}

	loopbackAddr, err := normalizeLoopbackAddr(rawAddr)
	if err != nil {
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("解析本地网关地址 %q 失败: %v", rawAddr, err)
		item.Suggestion = "请检查配置中的 listen_addr 是否有效"
		return item, ""
	}

	timeout := stepTimeout(ctx, 2*time.Second)
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(dialCtx, "tcp", loopbackAddr)
	latency := time.Since(start).Milliseconds()
	if latency < 0 {
		latency = 0
	}
	item.LatencyMs = latency

	if err != nil {
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("无法连接本地网关 %s (%s): %v", loopbackAddr, classifyNetErrLabel(err), err)
		item.Suggestion = "请确认 AGY-Proxy 监听服务已启动，且本地端口未被防火墙或安全软件拦截"
		return item, ""
	}
	_ = conn.Close()

	item.Status = CheckStatusOK
	item.Detail = fmt.Sprintf("本地网关 %s 监听正常（回环 TCP 建连耗时 %dms）", loopbackAddr, latency)
	return item, loopbackAddr
}

func normalizeLoopbackAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", err
	}
	switch strings.TrimSpace(host) {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return net.JoinHostPort(host, port), nil
}

func runLevel2UpstreamHandshake(ctx context.Context, cfg *config.Config) CheckItem {
	item := CheckItem{
		Name: "upstream_handshake",
	}

	if cfg == nil {
		item.Status = CheckStatusError
		item.Detail = "配置为空，未配置上游代理"
		item.Suggestion = "请先初始化并配置上游代理类型（http 或 socks5）、主机和端口"
		return item
	}

	up := cfg.Upstream
	upType := strings.ToLower(strings.TrimSpace(up.Type))
	if upType == "" {
		item.Status = CheckStatusError
		item.Detail = "未配置上游代理（upstream.type 为空）"
		item.Suggestion = "请在配置中设置上游代理类型（http 或 socks5）、地址和端口，或参考扫描发现的本地代理端口"
		return item
	}
	if upType != config.UpstreamTypeHTTP && upType != config.UpstreamTypeSOCKS5 {
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("不支持的上游代理类型 %q", up.Type)
		item.Suggestion = "请将 upstream.type 设置为 http 或 socks5"
		return item
	}
	if strings.TrimSpace(up.Host) == "" || up.Port < 1 || up.Port > 65535 {
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("上游代理地址配置不完整 (host=%q, port=%d)", up.Host, up.Port)
		item.Suggestion = "请填写有效的上游代理主机名/IP 与端口号 (1-65535)"
		return item
	}

	upAddr := net.JoinHostPort(proxy.NormalizeHostForDial(up.Host), strconv.Itoa(up.Port))
	timeout := stepTimeout(ctx, 2*time.Second)
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(dialCtx, "tcp", upAddr)
	if err != nil {
		item.LatencyMs = nonNegMs(time.Since(start))
		item.Status = CheckStatusError
		label := classifyNetErrLabel(err)
		switch label {
		case "refused":
			item.Detail = fmt.Sprintf("上游代理 %s 连接被拒绝 (connection refused): %v", upAddr, err)
			item.Suggestion = "请检查本地上游代理软件是否已启动并监听对应端口，或重新扫描可用端口"
		case "timeout":
			item.Detail = fmt.Sprintf("连接上游代理 %s 超时 (timeout): %v", upAddr, err)
			item.Suggestion = "请检查上游代理是否响应缓慢、阻塞，或核对主机与端口配置"
		default:
			item.Detail = fmt.Sprintf("上游代理 %s 网络不可达 (%s): %v", upAddr, label, err)
			item.Suggestion = "请检查上游代理主机地址是否正确及本机网络可达性"
		}
		return item
	}

	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = conn.Close()
	})
	defer func() {
		stopCancel()
		_ = conn.Close()
	}()
	if dl, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	switch upType {
	case config.UpstreamTypeHTTP:
		verifyHTTPUpstreamHandshake(dialCtx, conn, up, upAddr, start, &item)
	case config.UpstreamTypeSOCKS5:
		verifySOCKS5UpstreamHandshake(ctx, dialCtx, conn, up, upAddr, start, &item)
	}
	return item
}

// startLoopbackSink 启动一次性本地 TCP 空接收端（仅 Accept 一条连接即关闭），用于零外网验证代理 CONNECT 握手。
func startLoopbackSink() (string, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go func() {
		c, err := ln.Accept()
		if err == nil && c != nil {
			_ = c.Close()
		}
		_ = ln.Close()
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }, nil
}

func verifyHTTPUpstreamHandshake(ctx context.Context, conn net.Conn, up config.UpstreamConfig, upAddr string, start time.Time, item *CheckItem) {
	sinkAddr, closeSink, err := startLoopbackSink()
	if err != nil {
		item.LatencyMs = nonNegMs(time.Since(start))
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("创建本地回环握手校验接收端失败: %v", err)
		item.Suggestion = "请检查本机回环网络状态"
		return
	}
	defer closeSink()

	req := &http.Request{
		Method:     http.MethodConnect,
		URL:        &url.URL{Opaque: sinkAddr},
		Host:       sinkAddr,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
	}
	req.Header.Set("Proxy-Connection", "close")
	if up.Username != "" || up.Password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(up.Username + ":" + up.Password))
		req.Header.Set("Proxy-Authorization", "Basic "+cred)
	}

	if err := req.Write(conn); err != nil {
		item.LatencyMs = nonNegMs(time.Since(start))
		item.Status = CheckStatusError
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || isTimeoutErr(err) {
			item.Detail = fmt.Sprintf("向上游 HTTP 代理 %s 发送 CONNECT 握手超时 (timeout)", upAddr)
			item.Suggestion = "上游代理响应超时，请检查代理负载或节点连接"
		} else {
			item.Detail = fmt.Sprintf("向上游 HTTP 代理 %s 发送 CONNECT 请求失败: %v", upAddr, err)
			item.Suggestion = "请确认上游代理服务正常运行"
		}
		return
	}

	br := bufio.NewReaderSize(conn, 4096)
	resp, err := http.ReadResponse(br, req)
	item.LatencyMs = nonNegMs(time.Since(start))
	if err != nil {
		item.Status = CheckStatusError
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || isTimeoutErr(err) {
			item.Detail = fmt.Sprintf("等待上游 HTTP 代理 %s 握手响应超时 (timeout)", upAddr)
			item.Suggestion = "上游代理长时间未返回握手结果，请检查上游代理是否卡死或适当增大 --timeout"
		} else {
			item.Detail = fmt.Sprintf("上游代理 %s 协议不匹配或返回非 HTTP 响应（请确认上游是否为 HTTP 代理而非 SOCKS5）: %v", upAddr, err)
			item.Suggestion = "请检查 upstream.type 配置（http 与 socks5 是否混用）以及上游端口是否正确"
		}
		return
	}
	_ = resp.Body.Close()

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		item.Status = CheckStatusOK
		item.Detail = fmt.Sprintf("HTTP 上游 (%s) TCP 连通与 CONNECT 握手（含认证检查）验证通过", upAddr)
	case resp.StatusCode == http.StatusProxyAuthRequired:
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("上游 HTTP 代理 %s 认证失败 (HTTP 407 Proxy Authentication Required)", upAddr)
		item.Suggestion = "请核对配置中的上游代理用户名与密码是否正确"
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusMethodNotAllowed:
		item.Status = CheckStatusDegraded
		item.Detail = fmt.Sprintf("HTTP 上游 (%s) 协议与认证响应正常，但策略限制回环目标握手 (HTTP %d)", upAddr, resp.StatusCode)
		item.Suggestion = "上游代理禁止转发回环地址；若需完整通路验证，请指定可控外部/测试探针 URL"
	default:
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("上游 HTTP 代理 %s 握手返回异常状态码 HTTP %d", upAddr, resp.StatusCode)
		item.Suggestion = "上游代理运行异常或拒绝建立隧道，请检查上游代理节点与日志"
	}
}

func verifySOCKS5UpstreamHandshake(parentCtx context.Context, ctx context.Context, conn net.Conn, up config.UpstreamConfig, upAddr string, start time.Time, item *CheckItem) {
	br := bufio.NewReaderSize(conn, 4096)
	hasCred := up.Username != "" || up.Password != ""

	var greeting []byte
	if hasCred {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		item.LatencyMs = nonNegMs(time.Since(start))
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("向 SOCKS5 上游 %s 发送问候包失败: %v", upAddr, err)
		item.Suggestion = "请确认上游代理是否正常运行"
		return
	}

	// 主连接完整使用 stepTimeout(ctx, 2*time.Second) 等待正常 SOCKS5 握手回复，不在主连接上注入任何试探字节
	var sel [2]byte
	if _, err := io.ReadFull(br, sel[:]); err != nil {
		timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded) || isTimeoutErr(err)
		earlyEOF := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if (timedOut || earlyEOF) && parentCtx != nil && parentCtx.Err() == nil {
			if probeHTTPProxyOnMismatch(parentCtx, upAddr) {
				item.LatencyMs = nonNegMs(time.Since(start))
				item.Status = CheckStatusError
				item.Detail = fmt.Sprintf("上游代理 %s 协议不匹配（SOCKS5 握手无有效响应，独立探测确认对方为 HTTP 代理）", upAddr)
				item.Suggestion = "请检查 upstream.type 是否将 HTTP 代理错误配置为了 socks5"
				return
			}
		}

		item.LatencyMs = nonNegMs(time.Since(start))
		item.Status = CheckStatusError
		if timedOut {
			item.Detail = fmt.Sprintf("等待 SOCKS5 上游 %s 握手响应超时 (timeout)", upAddr)
			item.Suggestion = "上游 SOCKS5 代理响应超时，请检查代理服务状态"
		} else {
			item.Detail = fmt.Sprintf("读取 SOCKS5 上游 %s 握手响应失败: %v", upAddr, err)
			item.Suggestion = "请确认 upstream.type 与上游代理端口协议是否匹配"
		}
		return
	}

	if sel[0] != 0x05 {
		item.LatencyMs = nonNegMs(time.Since(start))
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("上游代理 %s 协议不匹配（期望 SOCKS5 首字节 0x05，实际返回 0x%02x，可能为 HTTP 代理）", upAddr, sel[0])
		item.Suggestion = "请检查 upstream.type 是否错误地将 HTTP 代理端口配置为了 socks5"
		return
	}

	switch sel[1] {
	case 0x00:
		// NoAuth
	case 0x02:
		if !hasCred {
			item.LatencyMs = nonNegMs(time.Since(start))
			item.Status = CheckStatusError
			item.Detail = fmt.Sprintf("SOCKS5 上游 %s 要求用户名/密码认证（RFC1929），当前未配置凭据", upAddr)
			item.Suggestion = "请在配置中补充有效的上游代理用户名和密码"
			return
		}
		if len(up.Username) > 255 || len(up.Password) > 255 {
			item.LatencyMs = nonNegMs(time.Since(start))
			item.Status = CheckStatusError
			item.Detail = "SOCKS5 上游用户名或密码超过 RFC1929 最大长度限制（255 字节）"
			item.Suggestion = "请缩短配置的用户名与密码长度"
			return
		}
		authReq := make([]byte, 0, 3+len(up.Username)+len(up.Password))
		authReq = append(authReq, 0x01, byte(len(up.Username)))
		authReq = append(authReq, up.Username...)
		authReq = append(authReq, byte(len(up.Password)))
		authReq = append(authReq, up.Password...)
		if _, err := conn.Write(authReq); err != nil {
			item.LatencyMs = nonNegMs(time.Since(start))
			item.Status = CheckStatusError
			item.Detail = fmt.Sprintf("向 SOCKS5 上游 %s 发送 RFC1929 认证请求失败: %v", upAddr, err)
			item.Suggestion = "请检查上游代理连接稳定性"
			return
		}
		var authResp [2]byte
		if _, err := io.ReadFull(br, authResp[:]); err != nil {
			item.LatencyMs = nonNegMs(time.Since(start))
			item.Status = CheckStatusError
			item.Detail = fmt.Sprintf("读取 SOCKS5 上游 %s RFC1929 认证结果失败: %v", upAddr, err)
			item.Suggestion = "请核对上游 SOCKS5 代理用户名、密码与协议兼容性"
			return
		}
		if authResp[0] != 0x01 || authResp[1] != 0x00 {
			item.LatencyMs = nonNegMs(time.Since(start))
			item.Status = CheckStatusError
			item.Detail = fmt.Sprintf("SOCKS5 上游 %s 认证失败（RFC1929 用户名或密码被拒绝，status=0x%02x）", upAddr, authResp[1])
			item.Suggestion = "请检查并更正配置的 SOCKS5 用户名与密码"
			return
		}
	case 0xFF:
		item.LatencyMs = nonNegMs(time.Since(start))
		item.Status = CheckStatusError
		if !hasCred {
			item.Detail = fmt.Sprintf("SOCKS5 上游 %s 拒绝无认证握手 (0xFF)，可能需要用户名/密码认证", upAddr)
			item.Suggestion = "请为 SOCKS5 上游配置用户名与密码"
		} else {
			item.Detail = fmt.Sprintf("SOCKS5 上游 %s 拒绝当前认证方式 (0xFF)", upAddr)
			item.Suggestion = "请确认上游 SOCKS5 代理支持的认证方式及用户名密码配置"
		}
		return
	default:
		item.LatencyMs = nonNegMs(time.Since(start))
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("SOCKS5 上游 %s 返回不支持的认证方式 0x%02x", upAddr, sel[1])
		item.Suggestion = "请确认上游 SOCKS5 代理仅启用 NoAuth 或 Username/Password 认证"
		return
	}

	sinkAddr, closeSink, err := startLoopbackSink()
	if err != nil {
		item.LatencyMs = nonNegMs(time.Since(start))
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("创建本地回环握手校验接收端失败: %v", err)
		item.Suggestion = "请检查本机回环网络状态"
		return
	}
	defer closeSink()

	_, portStr, _ := net.SplitHostPort(sinkAddr)
	sinkPort, _ := strconv.Atoi(portStr)
	reqPkt := []byte{
		0x05, 0x01, 0x00, 0x01,
		127, 0, 0, 1,
		byte(sinkPort >> 8), byte(sinkPort),
	}
	if _, err := conn.Write(reqPkt); err != nil {
		item.LatencyMs = nonNegMs(time.Since(start))
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("向 SOCKS5 上游 %s 发送本地 CONNECT 校验失败: %v", upAddr, err)
		item.Suggestion = "请检查上游 SOCKS5 服务状态"
		return
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(br, repHdr[:]); err != nil {
		item.LatencyMs = nonNegMs(time.Since(start))
		item.Status = CheckStatusError
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || isTimeoutErr(err) {
			item.Detail = fmt.Sprintf("等待 SOCKS5 上游 %s CONNECT 响应超时 (timeout)", upAddr)
			item.Suggestion = "上游代理响应超时，请检查节点连接状态"
		} else {
			item.Detail = fmt.Sprintf("读取 SOCKS5 上游 %s CONNECT 响应失败: %v", upAddr, err)
			item.Suggestion = "请检查上游 SOCKS5 代理运行日志"
		}
		return
	}
	item.LatencyMs = nonNegMs(time.Since(start))

	if repHdr[0] != 0x05 {
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("SOCKS5 上游 %s CONNECT 响应版本号异常 0x%02x", upAddr, repHdr[0])
		item.Suggestion = "请确认上游代理协议实现符合 RFC1928"
		return
	}
	if bndErr := consumeSOCKS5BoundAddr(br, repHdr[3]); bndErr != nil && repHdr[1] == 0x00 {
		item.LatencyMs = nonNegMs(time.Since(start))
		item.Status = CheckStatusError
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || isTimeoutErr(bndErr) {
			item.Detail = fmt.Sprintf("读取 SOCKS5 上游 %s CONNECT 绑定地址超时 (timeout)", upAddr)
			item.Suggestion = "上游代理响应超时，请检查节点连接状态"
		} else {
			item.Detail = fmt.Sprintf("读取 SOCKS5 上游 %s CONNECT 绑定地址失败: %v", upAddr, bndErr)
			item.Suggestion = "请确认上游代理协议实现符合 RFC1928"
		}
		return
	}
	item.LatencyMs = nonNegMs(time.Since(start))
	if repHdr[1] != 0x00 {
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("SOCKS5 上游 %s 握手返回拒绝码 REP=0x%02x", upAddr, repHdr[1])
		item.Suggestion = "上游 SOCKS5 代理已连通但拒绝转发请求，请检查代理规则或出站节点状态"
		return
	}

	item.Status = CheckStatusOK
	item.Detail = fmt.Sprintf("SOCKS5 上游 (%s) 协议握手与认证验证通过", upAddr)
}

// probeHTTPProxyOnMismatch 在独立的第二条一次性 TCP 连接上检测端口是否为 HTTP 代理（绝不污染主 SOCKS5 连接）。
func probeHTTPProxyOnMismatch(parentCtx context.Context, upAddr string) bool {
	if parentCtx == nil || parentCtx.Err() != nil {
		return false
	}
	timeout := stepTimeout(parentCtx, 400*time.Millisecond)
	if timeout < 100*time.Millisecond {
		return false
	}
	probeCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	d := &net.Dialer{Timeout: timeout}
	c, err := d.DialContext(probeCtx, "tcp", upAddr)
	if err != nil {
		return false
	}
	defer c.Close()

	stopCancel := context.AfterFunc(probeCtx, func() {
		_ = c.Close()
	})
	defer stopCancel()
	if dl, ok := probeCtx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}

	// 发送指向无效回环端口 0 的轻量 HTTP CONNECT 请求，任何 HTTP 代理都会回传 "HTTP/" 状态行且不产生任何外网连接
	if _, err := io.WriteString(c, "CONNECT 127.0.0.1:0 HTTP/1.1\r\nHost: 127.0.0.1:0\r\nProxy-Connection: close\r\n\r\n"); err != nil {
		return false
	}
	var prefix [5]byte
	if _, err := io.ReadFull(c, prefix[:]); err != nil {
		return false
	}
	return strings.EqualFold(string(prefix[:]), "HTTP/")
}

func consumeSOCKS5BoundAddr(br *bufio.Reader, atyp byte) error {
	switch atyp {
	case 0x01:
		var rest [4 + 2]byte
		_, err := io.ReadFull(br, rest[:])
		return err
	case 0x04:
		var rest [16 + 2]byte
		_, err := io.ReadFull(br, rest[:])
		return err
	case 0x03:
		var dLen [1]byte
		if _, err := io.ReadFull(br, dLen[:]); err != nil {
			return err
		}
		rest := make([]byte, int(dLen[0])+2)
		_, err := io.ReadFull(br, rest)
		return err
	default:
		return fmt.Errorf("unsupported SOCKS5 BND ATYP 0x%02x", atyp)
	}
}

func runLevel3E2EProbe(ctx context.Context, l1Healthy bool, gwLoopbackAddr string, opts DiagOptions) CheckItem {
	item := CheckItem{
		Name: "e2e_probe",
	}

	effectiveURL := strings.TrimSpace(opts.ProbeURL)
	if effectiveURL == "" {
		effectiveURL = strings.TrimSpace(os.Getenv(ProbeURLEnvVar))
	}

	if effectiveURL == "" {
		item.Status = CheckStatusSkipped
		item.LatencyMs = 0
		item.Detail = "已跳过端到端探针（遵循防封号合规策略：默认不向 Google 认证/API 域名发请求）"
		item.Suggestion = "如需执行可控端到端验证，请通过 --probe-url 或 AGY_PROXY_PROBE_URL 指定本地或可控测试探针 URL"
		return item
	}

	parsedURL, err := url.Parse(effectiveURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("探针 URL %q 无效（仅支持 http/https 且必须包含主机名）", effectiveURL)
		item.Suggestion = "请检查 --probe-url 或 AGY_PROXY_PROBE_URL 格式"
		return item
	}

	// 安全防线：Level 1 不可用时绝不退回直连
	if !l1Healthy || gwLoopbackAddr == "" {
		item.Status = CheckStatusError
		item.Detail = "本地代理网关不可用，已阻止端到端探针绕过网关直连目标"
		item.Suggestion = "请先修复 Level 1 本地网关监听问题后再运行端到端探针"
		return item
	}

	caFile := strings.TrimSpace(opts.ProbeCAFile)
	if caFile == "" {
		caFile = strings.TrimSpace(os.Getenv(ProbeCAFileEnvVar))
	}

	timeout := stepTimeout(ctx, 4*time.Second)
	gwProxyURL := &url.URL{
		Scheme: "http",
		Host:   gwLoopbackAddr,
	}

	// 严禁使用 http.ProxyFromEnvironment，强制所有地址（含 127.0.0.1/localhost）走本地代理网关
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(gwProxyURL),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	defer tr.CloseIdleConnections()

	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			item.Status = CheckStatusError
			item.Detail = fmt.Sprintf("读取自定义探针 Root CA 文件 %q 失败: %v", caFile, err)
			item.Suggestion = "请确认 AGY_PROXY_PROBE_CA_FILE 文件路径正确且可读"
			return item
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			item.Status = CheckStatusError
			item.Detail = fmt.Sprintf("解析自定义探针 Root CA 文件 %q 失败: 无有效 PEM 证书", caFile)
			item.Suggestion = "请确认 CA 文件为有效的 PEM 格式根证书"
			return item
		}
		tr.TLSClientConfig = &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		}
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := &http.Client{
		Transport: tr,
	}
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, effectiveURL, nil)
	if err != nil {
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("构造端到端探针请求失败: %v", err)
		item.Suggestion = "请检查探针 URL 参数"
		return item
	}

	start := time.Now()
	resp, err := client.Do(req)
	item.LatencyMs = nonNegMs(time.Since(start))
	if err != nil {
		item.Status = CheckStatusError
		switch {
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(probeCtx.Err(), context.DeadlineExceeded) || isTimeoutErr(err):
			item.Detail = fmt.Sprintf("端到端探针请求超时 (timeout): %v", err)
			item.Suggestion = "请检查上游代理延迟、目标端点响应速度，或适当增大 --timeout"
		case isProxyAuthRequiredErr(err):
			item.Detail = "经网关转发探针时上游代理返回 HTTP 407 认证失败"
			item.Suggestion = "请核对配置中的上游代理用户名与密码"
		case isTLSCertErr(err):
			item.Detail = fmt.Sprintf("端到端探针 TLS/x509 证书校验失败: %v", err)
			item.Suggestion = "如使用自签测试靶标，请通过 AGY_PROXY_PROBE_CA_FILE 指定可信 Root CA PEM 文件"
		default:
			item.Detail = fmt.Sprintf("经本地网关执行端到端探针失败: %v", err)
			item.Suggestion = "请结合 Level 1/Level 2 检查上游代理连通性与目标端点可用性"
		}
		return item
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		item.Status = CheckStatusOK
		item.Detail = fmt.Sprintf("端到端探针成功（HTTP %d，耗时 %dms）", resp.StatusCode, item.LatencyMs)
	case resp.StatusCode == http.StatusProxyAuthRequired:
		item.Status = CheckStatusError
		item.Detail = "经网关转发探针时上游代理返回 HTTP 407 认证失败"
		item.Suggestion = "请核对配置中的上游代理用户名与密码"
	case resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout:
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("经网关转发端到端探针失败（网关或上游返回 HTTP %d）", resp.StatusCode)
		item.Suggestion = "请检查上游代理配置、运行状态与目标地址可达性"
	default:
		item.Status = CheckStatusError
		item.Detail = fmt.Sprintf("端到端探针目标返回非预期状态码 HTTP %d", resp.StatusCode)
		item.Suggestion = "代理链路已连通目标，但目标端点返回错误状态，请核查目标服务状态"
	}
	return item
}

func aggregateOverallStatus(checks []CheckItem) string {
	hasDegraded := false
	for _, chk := range checks {
		switch chk.Status {
		case CheckStatusError:
			return OverallError
		case CheckStatusDegraded:
			hasDegraded = true
		}
	}
	if hasDegraded {
		return OverallDegraded
	}
	return OverallHealthy
}

func stepTimeout(ctx context.Context, maxDefault time.Duration) time.Duration {
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return 50 * time.Millisecond
		}
		if rem < maxDefault {
			return rem
		}
	}
	return maxDefault
}

func nonNegMs(d time.Duration) int64 {
	ms := d.Milliseconds()
	if ms < 0 {
		return 0
	}
	return ms
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded")
}

func classifyNetErrLabel(err error) string {
	if isTimeoutErr(err) {
		return "timeout"
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "connection refused") || strings.Contains(msg, "actively refused") || strings.Contains(msg, "wsaeconnrefused") {
		return "refused"
	}
	if strings.Contains(msg, "no such host") || strings.Contains(msg, "unreachable") {
		return "unreachable"
	}
	return "network_error"
}

func isTLSCertErr(err error) bool {
	if err == nil {
		return false
	}
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var hn x509.HostnameError
	if errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &hn) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "x509:") || strings.Contains(msg, "tls:") || strings.Contains(msg, "certificate")
}

func isProxyAuthRequiredErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "proxy authentication required") ||
		strings.Contains(msg, "status code 407") ||
		strings.Contains(msg, "http 407")
}
