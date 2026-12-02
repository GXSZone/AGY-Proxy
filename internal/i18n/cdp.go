package i18n

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ModeCDPRuntime  = "cdp_runtime"
	ModeUserLang    = "user_langpack"
	ModeWrapperOnly = "wrapper_only"

	cdpDefaultTimeout = 2500 * time.Millisecond
	wsGUID            = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// I18nActionResult 对齐 I18nActionDTO。
type I18nActionResult struct {
	TargetID            string `json:"target_id"`
	Applied             bool   `json:"applied"`
	Mode                string `json:"mode"`
	InstallDirUntouched bool   `json:"install_dir_untouched"`
	Detail              string `json:"detail"`
}

// CDPTarget 描述 Chromium / Electron /json/list 返回的调试目标。
type CDPTarget struct {
	ID                   string `json:"id"`
	Type                 string `json:"type"`
	Title                string `json:"title"`
	URL                  string `json:"url"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

// DesktopTranslator 管理 Antigravity 桌面版的 CDP 免改盘实时 DOM 汉化生命周期。
type DesktopTranslator struct {
	mu               sync.Mutex
	scriptIDByTarget map[string]string
	targetMus        map[string]*sync.Mutex
}

func NewDesktopTranslator() *DesktopTranslator {
	return &DesktopTranslator{
		scriptIDByTarget: make(map[string]string),
		targetMus:        make(map[string]*sync.Mutex),
	}
}

func cdpTargetKey(port int, pageID string) string {
	return fmt.Sprintf("%d:%s", port, pageID)
}

// targetMu 按 port:page.ID 返回独立互斥锁，锁偏序为 targetLock -> dt.mu，严禁持有 dt.mu 等待 targetLock 或做网络 I/O。
func (dt *DesktopTranslator) targetMu(targetKey string) *sync.Mutex {
	dt.mu.Lock()
	defer dt.mu.Unlock()
	if dt.targetMus == nil {
		dt.targetMus = make(map[string]*sync.Mutex)
	}
	m, ok := dt.targetMus[targetKey]
	if !ok {
		m = &sync.Mutex{}
		dt.targetMus[targetKey] = m
	}
	return m
}

// ResolveCDPPort 解析 CDP 调试端口：优先显式 explicitPort > 0，否则读取 <userDataDir>/DevToolsActivePort 首行。
func ResolveCDPPort(userDataDir string, explicitPort int) (int, error) {
	if explicitPort > 0 {
		if explicitPort > 65535 {
			return 0, fmt.Errorf("无效的 CDP 调试端口: %d", explicitPort)
		}
		return explicitPort, nil
	}

	dir := strings.TrimSpace(userDataDir)
	if dir == "" {
		var baseCfg string
		if runtime.GOOS == "windows" {
			baseCfg = strings.TrimSpace(os.Getenv("APPDATA"))
			if baseCfg == "" {
				if uc, err := os.UserConfigDir(); err == nil {
					baseCfg = uc
				}
			}
		} else {
			if uc, err := os.UserConfigDir(); err == nil && strings.TrimSpace(uc) != "" {
				baseCfg = uc
			} else if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
				if runtime.GOOS == "darwin" {
					baseCfg = filepath.Join(h, "Library", "Application Support")
				} else {
					baseCfg = filepath.Join(h, ".config")
				}
			}
		}
		dir = filepath.Join(baseCfg, "Antigravity")
	}

	portFile := filepath.Join(dir, "DevToolsActivePort")
	raw, err := readFileShared(portFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, fmt.Errorf("未找到 DevToolsActivePort 调试端口文件 (%s)，请通过 AGY-Proxy 启动桌面端或开启 --remote-debugging-port", portFile)
		}
		return 0, fmt.Errorf("读取 DevToolsActivePort 失败 (%s): %w", portFile, err)
	}
	clean := strings.TrimSpace(string(stripUTF8BOM(raw)))
	if clean == "" {
		return 0, fmt.Errorf("DevToolsActivePort 文件为空 (%s)", portFile)
	}
	lines := strings.Split(strings.ReplaceAll(clean, "\r\n", "\n"), "\n")
	portStr := strings.TrimSpace(lines[0])
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("DevToolsActivePort 首行端口格式无效 %q (%s)", portStr, portFile)
	}
	return port, nil
}

// ListPageTargets 查询 http://127.0.0.1:<port>/json/list，严格仅保留 type=="page" 目标，绝不触碰 service_worker/background_page。
func ListPageTargets(ctx context.Context, port int) ([]CDPTarget, error) {
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid CDP port: %d", port)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, cdpDefaultTimeout)
	defer cancel()

	listURL := fmt.Sprintf("http://127.0.0.1:%d/json/list", port)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, listURL, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: cdpDefaultTimeout,
		Transport: &http.Transport{
			Proxy: nil,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("无法连接桌面端 CDP 调试端口 127.0.0.1:%d: %w", port, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("CDP /json/list 返回非预期状态码 %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("读取 CDP /json/list 响应失败: %w", err)
	}
	var all []CDPTarget
	if err := json.Unmarshal(body, &all); err != nil {
		return nil, fmt.Errorf("解析 CDP /json/list JSON 失败: %w", err)
	}

	pages := make([]CDPTarget, 0, len(all))
	for _, t := range all {
		if !strings.EqualFold(strings.TrimSpace(t.Type), "page") {
			continue
		}
		if strings.TrimSpace(t.WebSocketDebuggerURL) == "" && strings.TrimSpace(t.ID) != "" {
			t.WebSocketDebuggerURL = fmt.Sprintf("ws://127.0.0.1:%d/devtools/page/%s", port, t.ID)
		}
		if err := validateLoopbackWSURL(t.WebSocketDebuggerURL); err != nil {
			continue
		}
		pages = append(pages, t)
	}
	return pages, nil
}

// Apply 连接所有符合条件的 page 目标，注册文档级脚本并在当前页面注入物理隔离中文翻译器。
func (dt *DesktopTranslator) Apply(ctx context.Context, userDataDir string, explicitPort int, customDictPath string) (*I18nActionResult, error) {
	port, err := ResolveCDPPort(userDataDir, explicitPort)
	if err != nil {
		return &I18nActionResult{
			TargetID:            "antigravity",
			Applied:             false,
			Mode:                ModeCDPRuntime,
			InstallDirUntouched: true,
			Detail:              err.Error(),
		}, err
	}

	customDict, dictErr := LoadCustomDict(customDictPath)
	if dictErr != nil {
		return &I18nActionResult{
			TargetID:            "antigravity",
			Applied:             false,
			Mode:                ModeCDPRuntime,
			InstallDirUntouched: true,
			Detail:              fmt.Sprintf("加载自定义词典失败: %v", dictErr),
		}, dictErr
	}

	pages, err := ListPageTargets(ctx, port)
	if err != nil {
		return &I18nActionResult{
			TargetID:            "antigravity",
			Applied:             false,
			Mode:                ModeCDPRuntime,
			InstallDirUntouched: true,
			Detail:              err.Error(),
		}, err
	}
	if len(pages) == 0 {
		noPageErr := fmt.Errorf("CDP 端口 %d 未发现可注入的 type=page 页面目标", port)
		return &I18nActionResult{
			TargetID:            "antigravity",
			Applied:             false,
			Mode:                ModeCDPRuntime,
			InstallDirUntouched: true,
			Detail:              noPageErr.Error(),
		}, noPageErr
	}

	script := BuildDOMTranslatorScript(customDict)
	appliedPages := 0
	var errs []string

	for _, page := range pages {
		if applyErr := dt.applyToPage(ctx, port, page, script); applyErr != nil {
			errs = append(errs, applyErr.Error())
			continue
		}
		appliedPages++
	}

	if appliedPages == 0 {
		failErr := fmt.Errorf("CDP 页面注入全部失败: %s", strings.Join(errs, "; "))
		return &I18nActionResult{
			TargetID:            "antigravity",
			Applied:             false,
			Mode:                ModeCDPRuntime,
			InstallDirUntouched: true,
			Detail:              failErr.Error(),
		}, failErr
	}

	return &I18nActionResult{
		TargetID:            "antigravity",
		Applied:             true,
		Mode:                ModeCDPRuntime,
		InstallDirUntouched: true,
		Detail:              fmt.Sprintf("已通过 CDP 端口 %d 向 %d 个 page 目标注入物理隔离 DOM 中文翻译器", port, appliedPages),
	}, nil
}

func (dt *DesktopTranslator) applyToPage(ctx context.Context, port int, page CDPTarget, script string) error {
	targetKey := cdpTargetKey(port, page.ID)
	targetLock := dt.targetMu(targetKey)
	targetLock.Lock()
	defer targetLock.Unlock()

	if ctx != nil && ctx.Err() != nil {
		return fmt.Errorf("%s: %w", page.ID, ctx.Err())
	}

	ws, dialErr := dialCDPWebSocket(ctx, page.WebSocketDebuggerURL)
	if dialErr != nil {
		return fmt.Errorf("%s: %v", page.ID, dialErr)
	}
	defer func() { _ = ws.close() }()

	dt.mu.Lock()
	prevScriptID := dt.scriptIDByTarget[targetKey]
	if prevScriptID != "" {
		delete(dt.scriptIDByTarget, targetKey)
	}
	dt.mu.Unlock()

	if prevScriptID != "" {
		_, _ = ws.call(ctx, "Page.removeScriptToEvaluateOnNewDocument", map[string]any{
			"identifier": prevScriptID,
		})
	}

	addRes, addErr := ws.call(ctx, "Page.addScriptToEvaluateOnNewDocument", map[string]any{
		"source": script,
	})
	if addErr == nil {
		var parsed struct {
			Identifier string `json:"identifier"`
		}
		if json.Unmarshal(addRes, &parsed) == nil && parsed.Identifier != "" {
			dt.mu.Lock()
			if dt.scriptIDByTarget == nil {
				dt.scriptIDByTarget = make(map[string]string)
			}
			dt.scriptIDByTarget[targetKey] = parsed.Identifier
			dt.mu.Unlock()
		}
	}

	_, evalErr := ws.call(ctx, "Runtime.evaluate", map[string]any{
		"expression":    script,
		"returnByValue": true,
	})
	if addErr != nil && evalErr != nil {
		return fmt.Errorf("%s: add=%v eval=%v", page.ID, addErr, evalErr)
	}
	return nil
}

// Revert 仅向 type=="page" 目标发送移除新文档脚本与 DOM 还原脚本，绝不触碰 service_worker。
func (dt *DesktopTranslator) Revert(ctx context.Context, userDataDir string, explicitPort int) (*I18nActionResult, error) {
	port, err := ResolveCDPPort(userDataDir, explicitPort)
	if err != nil {
		return &I18nActionResult{
			TargetID:            "antigravity",
			Applied:             false,
			Mode:                ModeCDPRuntime,
			InstallDirUntouched: true,
			Detail:              err.Error(),
		}, err
	}

	pages, err := ListPageTargets(ctx, port)
	if err != nil {
		return &I18nActionResult{
			TargetID:            "antigravity",
			Applied:             false,
			Mode:                ModeCDPRuntime,
			InstallDirUntouched: true,
			Detail:              err.Error(),
		}, err
	}
	if len(pages) == 0 {
		noPageErr := fmt.Errorf("CDP 端口 %d 未发现 type=page 页面目标", port)
		return &I18nActionResult{
			TargetID:            "antigravity",
			Applied:             false,
			Mode:                ModeCDPRuntime,
			InstallDirUntouched: true,
			Detail:              noPageErr.Error(),
		}, noPageErr
	}

	revertJS := BuildRevertScript()
	revertedPages := 0
	var errs []string

	for _, page := range pages {
		if revErr := dt.revertPage(ctx, port, page, revertJS); revErr != nil {
			errs = append(errs, revErr.Error())
			continue
		}
		revertedPages++
	}

	if revertedPages == 0 {
		failErr := fmt.Errorf("CDP 页面还原全部失败: %s", strings.Join(errs, "; "))
		return &I18nActionResult{
			TargetID:            "antigravity",
			Applied:             false,
			Mode:                ModeCDPRuntime,
			InstallDirUntouched: true,
			Detail:              failErr.Error(),
		}, failErr
	}

	return &I18nActionResult{
		TargetID:            "antigravity",
		Applied:             false,
		Mode:                ModeCDPRuntime,
		InstallDirUntouched: true,
		Detail:              fmt.Sprintf("已通过 CDP 端口 %d 在 %d 个 page 目标上断开监听并还原原始英文文本", port, revertedPages),
	}, nil
}

func (dt *DesktopTranslator) revertPage(ctx context.Context, port int, page CDPTarget, revertJS string) error {
	targetKey := cdpTargetKey(port, page.ID)
	targetLock := dt.targetMu(targetKey)
	targetLock.Lock()
	defer targetLock.Unlock()

	if ctx != nil && ctx.Err() != nil {
		return fmt.Errorf("%s: %w", page.ID, ctx.Err())
	}

	ws, dialErr := dialCDPWebSocket(ctx, page.WebSocketDebuggerURL)
	if dialErr != nil {
		return fmt.Errorf("%s: %v", page.ID, dialErr)
	}
	defer func() { _ = ws.close() }()

	dt.mu.Lock()
	scriptID := dt.scriptIDByTarget[targetKey]
	if scriptID != "" {
		delete(dt.scriptIDByTarget, targetKey)
	}
	dt.mu.Unlock()

	if scriptID != "" {
		_, _ = ws.call(ctx, "Page.removeScriptToEvaluateOnNewDocument", map[string]any{
			"identifier": scriptID,
		})
	}

	_, evalErr := ws.call(ctx, "Runtime.evaluate", map[string]any{
		"expression":    revertJS,
		"returnByValue": true,
	})
	if evalErr != nil {
		return fmt.Errorf("%s: %v", page.ID, evalErr)
	}
	return nil
}

// Status 快速探测桌面端 CDP 调试端口与当前翻译器激活状态。
func (dt *DesktopTranslator) Status(ctx context.Context, userDataDir string, explicitPort int) (*I18nActionResult, error) {
	port, err := ResolveCDPPort(userDataDir, explicitPort)
	if err != nil {
		return &I18nActionResult{
			TargetID:            "antigravity",
			Applied:             false,
			Mode:                ModeCDPRuntime,
			InstallDirUntouched: true,
			Detail:              err.Error(),
		}, err
	}

	pages, err := ListPageTargets(ctx, port)
	if err != nil {
		return &I18nActionResult{
			TargetID:            "antigravity",
			Applied:             false,
			Mode:                ModeCDPRuntime,
			InstallDirUntouched: true,
			Detail:              err.Error(),
		}, err
	}
	if len(pages) == 0 {
		return &I18nActionResult{
			TargetID:            "antigravity",
			Applied:             false,
			Mode:                ModeCDPRuntime,
			InstallDirUntouched: true,
			Detail:              fmt.Sprintf("CDP 端口 %d 在线，但当前无 type=page 页面目标", port),
		}, nil
	}

	activeCount := 0
	for _, page := range pages {
		ws, dialErr := dialCDPWebSocket(ctx, page.WebSocketDebuggerURL)
		if dialErr != nil {
			continue
		}
		res, evalErr := ws.call(ctx, "Runtime.evaluate", map[string]any{
			"expression":    `Boolean(typeof globalThis !== 'undefined' && globalThis.__agyI18nState && globalThis.__agyI18nState.active)`,
			"returnByValue": true,
		})
		_ = ws.close()
		if evalErr == nil {
			var parsed struct {
				Result struct {
					Value bool `json:"value"`
				} `json:"result"`
			}
			if json.Unmarshal(res, &parsed) == nil && parsed.Result.Value {
				activeCount++
			}
		}
	}

	return &I18nActionResult{
		TargetID:            "antigravity",
		Applied:             activeCount > 0,
		Mode:                ModeCDPRuntime,
		InstallDirUntouched: true,
		Detail:              fmt.Sprintf("CDP 端口 %d 可达，共 %d 个 page 目标，其中 %d 个已激活实时 DOM 汉化", port, len(pages), activeCount),
	}, nil
}

func validateLoopbackWSURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return err
	}
	if u.Scheme != "ws" {
		return fmt.Errorf("unsupported CDP scheme %q", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return fmt.Errorf("refuse non-loopback CDP host %q", host)
	}
	return nil
}

// --- 纯 Go RFC6455 WebSocket 轻量客户端（支持 126/127 大负载、Client Masking、Ping/Pong、分片重组）---

type cdpWSConn struct {
	conn   net.Conn
	br     *bufio.Reader
	mu     sync.Mutex
	nextID int64
}

func dialCDPWebSocket(ctx context.Context, wsURL string) (*cdpWSConn, error) {
	if err := validateLoopbackWSURL(wsURL); err != nil {
		return nil, err
	}
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, err
	}
	host := resolveCDPWebSocketHost(u)

	if ctx == nil {
		ctx = context.Background()
	}
	dialCtx, cancel := context.WithTimeout(ctx, cdpDefaultTimeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "tcp", host)
	if err != nil {
		return nil, fmt.Errorf("dial CDP WebSocket %s: %w", host, err)
	}
	_ = conn.SetDeadline(time.Now().Add(cdpDefaultTimeout))

	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		_ = conn.Close()
		return nil, err
	}
	secKey := base64.StdEncoding.EncodeToString(nonce)

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	reqStr := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, u.Host, secKey,
	)
	if _, err := io.WriteString(conn, reqStr); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write WS handshake: %w", err)
	}

	br := bufio.NewReaderSize(conn, 16*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read WS handshake response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("unexpected WS handshake status %d", resp.StatusCode)
	}
	wantAccept := computeWSAccept(secKey)
	if gotAccept := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")); gotAccept != wantAccept {
		_ = conn.Close()
		return nil, fmt.Errorf("invalid Sec-WebSocket-Accept: got %q want %q", gotAccept, wantAccept)
	}
	_ = conn.SetDeadline(time.Time{})

	return &cdpWSConn{
		conn: conn,
		br:   br,
	}, nil
}

func resolveCDPWebSocketHost(u *url.URL) string {
	if u == nil {
		return ""
	}
	if u.Port() == "" {
		defaultPort := "80"
		if strings.EqualFold(u.Scheme, "wss") {
			defaultPort = "443"
		}
		return net.JoinHostPort(u.Hostname(), defaultPort)
	}
	return u.Host
}

func computeWSAccept(secKey string) string {
	h := sha1.Sum([]byte(secKey + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func (c *cdpWSConn) call(ctx context.Context, method string, params map[string]any) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.nextID++
	id := c.nextID

	reqObj := map[string]any{
		"id":     id,
		"method": method,
	}
	if params != nil {
		reqObj["params"] = params
	}
	payload, err := json.Marshal(reqObj)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(cdpDefaultTimeout)
	if ctx != nil {
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
	}
	_ = c.conn.SetDeadline(deadline)
	defer func() { _ = c.conn.SetDeadline(time.Time{}) }()

	if err := c.writeFrame(0x1, payload); err != nil {
		return nil, err
	}

	for {
		op, msg, err := c.readMessage()
		if err != nil {
			return nil, err
		}
		if op != 0x1 && op != 0x2 {
			continue
		}
		var env struct {
			ID     int64           `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(msg, &env); err != nil {
			continue
		}
		if env.ID == 0 || env.ID != id {
			// 忽略异步 CDP 事件或非本次调用的响应
			continue
		}
		if env.Error != nil {
			return nil, fmt.Errorf("CDP error %d: %s", env.Error.Code, env.Error.Message)
		}
		return env.Result, nil
	}
}

func (c *cdpWSConn) close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	_ = c.writeFrame(0x8, nil)
	return c.conn.Close()
}

func (c *cdpWSConn) writeFrame(opcode byte, payload []byte) error {
	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0F)

	n := len(payload)
	idx := 2
	switch {
	case n <= 125:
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
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	copy(hdr[idx:idx+4], mask[:])
	idx += 4

	frame := make([]byte, idx+n)
	copy(frame[:idx], hdr[:idx])
	for i := 0; i < n; i++ {
		frame[idx+i] = payload[i] ^ mask[i%4]
	}

	_, err := c.conn.Write(frame)
	return err
}

func (c *cdpWSConn) readMessage() (byte, []byte, error) {
	const maxMessageSize = 16 * 1024 * 1024
	var messageOpcode byte
	var assembled []byte

	for {
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			return 0, nil, err
		}
		if opcode >= 0x8 {
			// RFC6455 §5.5: 控制帧严禁分片且载荷不得超过 125 字节
			if !fin {
				return 0, nil, fmt.Errorf("fragmented WebSocket control frame opcode=0x%02x", opcode)
			}
			if len(payload) > 125 {
				return 0, nil, fmt.Errorf("WebSocket control frame payload too large: %d", len(payload))
			}
			switch opcode {
			case 0x8: // Close
				return 0x8, payload, io.EOF
			case 0x9: // Ping -> 回复 Masked Pong
				if err := c.writeFrame(0xA, payload); err != nil {
					return 0, nil, err
				}
				continue
			case 0xA: // Pong
				continue
			default:
				return 0, nil, fmt.Errorf("unsupported WebSocket control opcode 0x%02x", opcode)
			}
		}

		switch opcode {
		case 0x0: // Continuation
			if messageOpcode == 0 {
				return 0, nil, errors.New("unexpected WebSocket continuation frame")
			}
			if len(assembled)+len(payload) > maxMessageSize {
				return 0, nil, fmt.Errorf("WebSocket fragmented message too large: %d", len(assembled)+len(payload))
			}
			assembled = append(assembled, payload...)
		case 0x1, 0x2: // Text / Binary
			if messageOpcode != 0 {
				return 0, nil, fmt.Errorf("unexpected WebSocket data frame opcode=0x%02x while fragmented message is in progress", opcode)
			}
			if len(payload) > maxMessageSize {
				return 0, nil, fmt.Errorf("WebSocket message too large: %d", len(payload))
			}
			messageOpcode = opcode
			assembled = append(assembled[:0], payload...)
		default:
			return 0, nil, fmt.Errorf("unsupported WebSocket data opcode 0x%02x", opcode)
		}
		if fin {
			return messageOpcode, assembled, nil
		}
	}
}

func (c *cdpWSConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var head [2]byte
	if _, err := io.ReadFull(c.br, head[:]); err != nil {
		return false, 0, nil, err
	}
	fin = (head[0] & 0x80) != 0
	opcode = head[0] & 0x0F
	masked := (head[1] & 0x80) != 0
	length := uint64(head[1] & 0x7F)

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}

	const maxFrameSize = 16 * 1024 * 1024
	if length > maxFrameSize {
		return false, 0, nil, fmt.Errorf("WebSocket frame too large: %d", length)
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
			return false, 0, nil, err
		}
	}

	payload = make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	return fin, opcode, payload, nil
}
