package accountauth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	OAuthStatusPending   = "pending"
	OAuthStatusCompleted = "completed"
	OAuthStatusFailed    = "failed"
	OAuthStatusCanceled  = "canceled"

	defaultOAuthTimeout = 10 * time.Minute
	defaultHTTPTimeout  = 20 * time.Second
	maxRetainedFlows    = 128
	retainedFlowTTL     = 15 * time.Minute
)

// PrepareOAuthOptions 描述发起浏览器 OAuth2 授权的配置。
type PrepareOAuthOptions struct {
	Client       OAuthClientConfig
	ProxyAddr    string
	Timeout      time.Duration
	AccountName  string
	UpstreamMode string
	CustomType   string
	CustomHost   string
	CustomPort   int
	OnExpire     func(flowID string)
}

// PreparedOAuthFlow 返回已就绪的本地双栈回调与授权 URL。
type PreparedOAuthFlow struct {
	FlowID      string `json:"flow_id"`
	AuthURL     string `json:"auth_url"`
	RedirectURI string `json:"redirect_uri"`
}

// OAuthFlowStatus 为对外暴露的脱敏授权状态（绝不含 Token 明文）。
type OAuthFlowStatus struct {
	FlowID string          `json:"flow_id"`
	Status string          `json:"status"`
	Error  string          `json:"error,omitempty"`
	Meta   *CredentialMeta `json:"meta,omitempty"`
}

// OAuthFlowResult 为内部授权完成结果（Token 仅用于立即写入隔离沙盒后清零）。
type OAuthFlowResult struct {
	Token *SandboxTokenFile
	Meta  CredentialMeta
}

type activeOAuthFlow struct {
	id           string
	state        string
	redirectURI  string
	authURL      string
	client       OAuthClientConfig
	proxyAddr    string
	accountName  string
	upstreamMode string
	customType   string
	customHost   string
	customPort   int

	listeners []net.Listener
	server    *http.Server
	timer     *time.Timer
	onExpire  func(flowID string)

	mu               sync.Mutex
	status           string
	errMsg           string
	meta             *CredentialMeta
	token            *SandboxTokenFile
	completed        bool
	endedAt          time.Time
	exchangeInFlight bool
	exchangeDone     chan struct{}
	exchangeErr      error
	exchangeCancel   context.CancelFunc
	closeOnce        sync.Once
}

// OAuthFlowManager 管理用户显式发起的标准 Google OAuth2 回环授权流程（零后台轮询）。
type OAuthFlowManager struct {
	endpoints OAuthEndpoints

	mu    sync.Mutex
	flows map[string]*activeOAuthFlow
}

// NewOAuthFlowManager 创建标准 OAuth2 流程管理器；未指定端点时使用标准 Google OAuth2 端点。
func NewOAuthFlowManager(endpoints OAuthEndpoints) *OAuthFlowManager {
	def := DefaultOAuthEndpoints()
	if strings.TrimSpace(endpoints.AuthURL) == "" {
		endpoints.AuthURL = def.AuthURL
	}
	if strings.TrimSpace(endpoints.TokenURL) == "" {
		endpoints.TokenURL = def.TokenURL
	}
	if strings.TrimSpace(endpoints.UserInfoURL) == "" {
		endpoints.UserInfoURL = def.UserInfoURL
	}
	return &OAuthFlowManager{
		endpoints: endpoints,
		flows:     make(map[string]*activeOAuthFlow),
	}
}

// Prepare 启动双栈回环 /oauth-callback 监听，生成密码学随机 state 与标准官方一致授权 URL。
func (m *OAuthFlowManager) Prepare(_ context.Context, opts PrepareOAuthOptions) (*PreparedOAuthFlow, error) {
	if strings.TrimSpace(opts.Client.ClientID) == "" || strings.TrimSpace(opts.Client.ClientSecret) == "" {
		return nil, errors.New("OAuth2 client_id and client_secret are required")
	}
	if strings.TrimSpace(opts.ProxyAddr) == "" {
		return nil, errors.New("proxy address is required: direct connection is disabled")
	}

	flowID, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	state, err := randomHex(24)
	if err != nil {
		return nil, err
	}

	// 优先绑定 127.0.0.1:0 并尝试同端口双栈绑定 [::1]
	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen oauth callback 127.0.0.1: %w", err)
	}
	port := ln4.Addr().(*net.TCPAddr).Port
	listeners := []net.Listener{ln4}
	if ln6, err6 := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port)); err6 == nil {
		listeners = append(listeners, ln6)
	}

	redirectURI := fmt.Sprintf("http://localhost:%d/oauth-callback", port)
	authURL, err := buildAuthURL(m.endpoints.AuthURL, opts.Client.ClientID, redirectURI, state)
	if err != nil {
		for _, ln := range listeners {
			_ = ln.Close()
		}
		return nil, err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultOAuthTimeout
	}

	flow := &activeOAuthFlow{
		id:           flowID,
		state:        state,
		redirectURI:  redirectURI,
		authURL:      authURL,
		client:       opts.Client,
		proxyAddr:    strings.TrimSpace(opts.ProxyAddr),
		accountName:  strings.TrimSpace(opts.AccountName),
		upstreamMode: strings.TrimSpace(opts.UpstreamMode),
		customType:   strings.TrimSpace(opts.CustomType),
		customHost:   strings.TrimSpace(opts.CustomHost),
		customPort:   opts.CustomPort,
		listeners:    listeners,
		onExpire:     opts.OnExpire,
		status:       OAuthStatusPending,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/oauth-callback", func(w http.ResponseWriter, r *http.Request) {
		m.handleCallbackHTTP(flow, w, r)
	})
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	flow.server = srv

	for _, ln := range listeners {
		l := ln
		go func() {
			_ = srv.Serve(l)
		}()
	}

	m.mu.Lock()
	m.pruneEndedFlowsLocked(time.Now())
	m.flows[flowID] = flow
	m.mu.Unlock()

	flow.mu.Lock()
	if flow.status == OAuthStatusPending {
		flow.timer = time.AfterFunc(timeout, func() {
			m.expireFlow(flowID)
		})
	}
	flow.mu.Unlock()

	return &PreparedOAuthFlow{
		FlowID:      flowID,
		AuthURL:     authURL,
		RedirectURI: redirectURI,
	}, nil
}

// Status 仅读取当前授权流程的内存状态（零网络探测）。
func (m *OAuthFlowManager) Status(flowID string) (*OAuthFlowStatus, error) {
	m.mu.Lock()
	flow, ok := m.flows[flowID]
	m.mu.Unlock()
	if !ok {
		return nil, errors.New("oauth flow not found")
	}
	flow.mu.Lock()
	defer flow.mu.Unlock()
	var metaCopy *CredentialMeta
	if flow.meta != nil {
		cp := *flow.meta
		metaCopy = &cp
	}
	return &OAuthFlowStatus{
		FlowID: flow.id,
		Status: flow.status,
		Error:  flow.errMsg,
		Meta:   metaCopy,
	}, nil
}

// FlowParams 返回流程关联的账户名称与代理偏好（脱敏元数据）。
func (m *OAuthFlowManager) FlowParams(flowID string) (accountName, upstreamMode, customType, customHost string, customPort int, ok bool) {
	m.mu.Lock()
	flow, exists := m.flows[flowID]
	m.mu.Unlock()
	if !exists {
		return "", "", "", "", 0, false
	}
	return flow.accountName, flow.upstreamMode, flow.customType, flow.customHost, flow.customPort, true
}

// ConsumeCompletedToken 取出已完成的沙盒 Token 结构体（仅限内部落盘调用，取出后立即擦除内存引用）。
func (m *OAuthFlowManager) ConsumeCompletedToken(flowID string) (*SandboxTokenFile, *CredentialMeta, bool) {
	m.mu.Lock()
	flow, ok := m.flows[flowID]
	m.mu.Unlock()
	if !ok {
		return nil, nil, false
	}
	flow.mu.Lock()
	defer flow.mu.Unlock()
	if flow.token == nil {
		return nil, nil, false
	}
	tok := flow.token
	flow.token = nil
	var metaCopy *CredentialMeta
	if flow.meta != nil {
		cp := *flow.meta
		metaCopy = &cp
	}
	return tok, metaCopy, true
}

// SubmitManualCallback 处理用户手动粘贴的完整回调 URL、路径或 query 参数（常时间校验 state）。
func (m *OAuthFlowManager) SubmitManualCallback(ctx context.Context, flowID, rawCallback string) (*OAuthFlowResult, error) {
	m.mu.Lock()
	flow, ok := m.flows[flowID]
	m.mu.Unlock()
	if !ok {
		return nil, errors.New("oauth flow not found")
	}

	q, err := parseManualCallbackQuery(rawCallback)
	if err != nil {
		return nil, err
	}
	if errParam := strings.TrimSpace(q.Get("error")); errParam != "" {
		m.failFlow(flow, "授权被拒绝: "+errParam)
		return nil, errors.New("授权被拒绝: " + errParam)
	}
	gotState := strings.TrimSpace(q.Get("state"))
	if subtle.ConstantTimeCompare([]byte(gotState), []byte(flow.state)) != 1 {
		return nil, errors.New("OAuth state 校验失败，请重新生成授权链接")
	}
	code := strings.TrimSpace(q.Get("code"))
	if code == "" {
		return nil, errors.New("回调中缺少 authorization code")
	}

	res, err := m.completeWithCode(ctx, flow, code)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// Cancel 取消指定流程并关闭监听器释放回环端口。
func (m *OAuthFlowManager) Cancel(flowID string) error {
	m.mu.Lock()
	flow, ok := m.flows[flowID]
	m.mu.Unlock()
	if !ok {
		return nil
	}
	flow.mu.Lock()
	if flow.status == OAuthStatusPending {
		flow.status = OAuthStatusCanceled
		flow.endedAt = time.Now()
	} else if flow.endedAt.IsZero() {
		flow.endedAt = time.Now()
	}
	cancelFn := flow.exchangeCancel
	flow.exchangeCancel = nil
	if flow.token != nil {
		flow.token.Token.AccessToken = ""
		flow.token.Token.RefreshToken = ""
		flow.token.IDToken = ""
		flow.token = nil
	}
	flow.mu.Unlock()

	if cancelFn != nil {
		cancelFn()
	}
	closeFlowServer(flow)
	return nil
}

func (m *OAuthFlowManager) expireFlow(flowID string) {
	m.mu.Lock()
	flow, ok := m.flows[flowID]
	m.mu.Unlock()
	if !ok {
		return
	}
	flow.mu.Lock()
	wasPending := flow.status == OAuthStatusPending
	cb := flow.onExpire
	flow.mu.Unlock()

	_ = m.Cancel(flowID)
	if wasPending && cb != nil {
		cb(flowID)
	}
}

func (m *OAuthFlowManager) pruneEndedFlowsLocked(now time.Time) {
	if len(m.flows) == 0 {
		return
	}
	for id, f := range m.flows {
		f.mu.Lock()
		ended := f.status != OAuthStatusPending
		endedAt := f.endedAt
		f.mu.Unlock()
		if ended && !endedAt.IsZero() && now.Sub(endedAt) > retainedFlowTTL {
			delete(m.flows, id)
		}
	}
	for len(m.flows) >= maxRetainedFlows {
		var oldestID string
		var oldestAt time.Time
		for id, f := range m.flows {
			f.mu.Lock()
			ended := f.status != OAuthStatusPending
			endedAt := f.endedAt
			f.mu.Unlock()
			if !ended {
				continue
			}
			if oldestID == "" || endedAt.Before(oldestAt) {
				oldestID = id
				oldestAt = endedAt
			}
		}
		if oldestID == "" {
			break
		}
		delete(m.flows, oldestID)
	}
}

func (m *OAuthFlowManager) handleCallbackHTTP(flow *activeOAuthFlow, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	if errParam := strings.TrimSpace(q.Get("error")); errParam != "" {
		m.failFlow(flow, "授权被拒绝: "+errParam)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, "<!DOCTYPE html><html><meta charset='utf-8'><body><h3>授权已取消或失败</h3><p>请返回 AGY-Proxy 查看详情。</p></body></html>")
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		go closeFlowServer(flow)
		return
	}
	gotState := strings.TrimSpace(q.Get("state"))
	if subtle.ConstantTimeCompare([]byte(gotState), []byte(flow.state)) != 1 {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, "<!DOCTYPE html><html><meta charset='utf-8'><body><h3>State 校验失败</h3></body></html>")
		return
	}
	code := strings.TrimSpace(q.Get("code"))
	if code == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "<!DOCTYPE html><html><meta charset='utf-8'><body><h3>Google OAuth 授权已接收</h3><p>正在通过绑定代理完成安全换票，您可以关闭此页面并返回 AGY-Proxy。</p></body></html>")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		_, _ = m.completeWithCode(ctx, flow, code)
	}()
}

func (m *OAuthFlowManager) completeWithCode(ctx context.Context, flow *activeOAuthFlow, code string) (*OAuthFlowResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for {
		flow.mu.Lock()
		if flow.completed && flow.meta != nil {
			metaCopy := *flow.meta
			tok := flow.token
			flow.mu.Unlock()
			return &OAuthFlowResult{Token: tok, Meta: metaCopy}, nil
		}
		if flow.status == OAuthStatusCanceled {
			flow.mu.Unlock()
			return nil, errors.New("oauth flow already canceled")
		}
		if flow.status == OAuthStatusFailed {
			err := flow.exchangeErr
			if err == nil {
				if flow.errMsg != "" {
					err = errors.New(flow.errMsg)
				} else {
					err = errors.New("oauth flow failed")
				}
			}
			flow.mu.Unlock()
			return nil, err
		}

		if !flow.exchangeInFlight {
			doneCh := make(chan struct{})
			exCtx, exCancel := context.WithTimeout(context.Background(), 25*time.Second)
			flow.exchangeInFlight = true
			flow.exchangeDone = doneCh
			flow.exchangeErr = nil
			flow.exchangeCancel = exCancel

			go m.runSingleFlightExchange(exCtx, exCancel, flow, code, doneCh)
		}

		doneCh := flow.exchangeDone
		flow.mu.Unlock()

		select {
		case <-doneCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (m *OAuthFlowManager) runSingleFlightExchange(exCtx context.Context, exCancel context.CancelFunc, flow *activeOAuthFlow, code string, doneCh chan struct{}) {
	var settled bool
	defer func() {
		exCancel()
		if !settled {
			flow.mu.Lock()
			if flow.status == OAuthStatusPending {
				flow.status = OAuthStatusFailed
				flow.errMsg = "oauth token exchange interrupted"
				flow.endedAt = time.Now()
			}
			if flow.exchangeErr == nil {
				flow.exchangeErr = errors.New("oauth token exchange interrupted")
			}
			flow.exchangeInFlight = false
			flow.exchangeCancel = nil
			close(doneCh)
			flow.mu.Unlock()
		}
	}()

	tokFile, scopeWarning, err := ExchangeAuthCode(exCtx, m.endpoints, flow.client, code, flow.redirectURI, flow.proxyAddr)
	if err != nil {
		flow.mu.Lock()
		if flow.status == OAuthStatusCanceled {
			flow.exchangeErr = errors.New("oauth flow already canceled")
		} else {
			if flow.status == OAuthStatusPending {
				flow.status = OAuthStatusFailed
				flow.errMsg = err.Error()
				flow.endedAt = time.Now()
			}
			flow.exchangeErr = err
		}
		flow.exchangeInFlight = false
		flow.exchangeCancel = nil
		close(doneCh)
		settled = true
		flow.mu.Unlock()
		return
	}

	email, _ := DecodeIDTokenEmail(tokFile.IDToken)
	if email == "" && tokFile.Token.AccessToken != "" {
		if fetched, uErr := FetchUserInfoEmail(exCtx, m.endpoints, tokFile.Token.AccessToken, flow.proxyAddr); uErr == nil && fetched != "" {
			email = fetched
		}
	}

	meta := CredentialMeta{
		Email:          email,
		AuthSource:     AuthSourceOAuth,
		HasCredentials: true,
		ScopeWarning:   scopeWarning,
	}

	var shouldCloseServer bool
	flow.mu.Lock()
	if flow.status == OAuthStatusCanceled {
		tokFile.Token.AccessToken = ""
		tokFile.Token.RefreshToken = ""
		tokFile.IDToken = ""
		flow.exchangeErr = errors.New("oauth flow already canceled")
	} else {
		flow.status = OAuthStatusCompleted
		flow.errMsg = ""
		flow.completed = true
		flow.endedAt = time.Now()
		flow.token = tokFile
		metaCopy := meta
		flow.meta = &metaCopy
		flow.exchangeErr = nil
		shouldCloseServer = true
	}
	flow.exchangeInFlight = false
	flow.exchangeCancel = nil
	close(doneCh)
	settled = true
	flow.mu.Unlock()

	if shouldCloseServer {
		closeFlowServer(flow)
	}
}

func (m *OAuthFlowManager) failFlow(flow *activeOAuthFlow, msg string) {
	flow.mu.Lock()
	if flow.status == OAuthStatusPending {
		flow.status = OAuthStatusFailed
		flow.errMsg = msg
		flow.endedAt = time.Now()
	}
	flow.mu.Unlock()
}

func closeFlowServer(flow *activeOAuthFlow) {
	if flow == nil {
		return
	}
	flow.closeOnce.Do(func() {
		flow.mu.Lock()
		timer := flow.timer
		flow.timer = nil
		flow.mu.Unlock()
		if timer != nil {
			timer.Stop()
		}
		if flow.server != nil {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = flow.server.Shutdown(ctx)
			cancel()
		}
		for _, ln := range flow.listeners {
			_ = ln.Close()
		}
	})
}

// ExchangeAuthCode 通过强制绑定的本地代理交换授权码，获取 OAuth Token（绝不直连）。
func ExchangeAuthCode(ctx context.Context, endpoints OAuthEndpoints, client OAuthClientConfig, code, redirectURI, proxyAddr string) (*SandboxTokenFile, string, error) {
	if strings.TrimSpace(endpoints.TokenURL) == "" {
		endpoints.TokenURL = DefaultOAuthEndpoints().TokenURL
	}
	hc, err := newProxiedHTTPClient(proxyAddr, defaultHTTPTimeout)
	if err != nil {
		return nil, "", err
	}

	form := url.Values{}
	form.Set("code", strings.TrimSpace(code))
	form.Set("client_id", strings.TrimSpace(client.ClientID))
	form.Set("client_secret", strings.TrimSpace(client.ClientSecret))
	form.Set("redirect_uri", strings.TrimSpace(redirectURI))
	form.Set("grant_type", "authorization_code")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoints.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("OAuth 换票经代理请求失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, "", err
	}
	defer clear(body)

	var tokResp struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Scope        string `json:"scope"`
		IDToken      string `json:"id_token"`
		Error        string `json:"error"`
		ErrorDesc    string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &tokResp); err != nil {
		return nil, "", fmt.Errorf("解析 OAuth 换票响应失败 (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || tokResp.Error != "" {
		msg := tokResp.ErrorDesc
		if msg == "" {
			msg = tokResp.Error
		}
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return nil, "", fmt.Errorf("OAuth 换票失败: %s", msg)
	}
	if strings.TrimSpace(tokResp.RefreshToken) == "" {
		return nil, "", errors.New("OAuth 响应缺少 refresh_token，请确认授权时已包含 access_type=offline 与 prompt=consent")
	}

	expiry := ""
	if tokResp.ExpiresIn > 0 {
		expiry = time.Now().UTC().Add(time.Duration(tokResp.ExpiresIn) * time.Second).Format(time.RFC3339Nano)
	}
	tokType := strings.TrimSpace(tokResp.TokenType)
	if tokType == "" {
		tokType = DefaultTokenType
	}

	tf := &SandboxTokenFile{
		Token: SandboxOAuthToken{
			AccessToken:  strings.TrimSpace(tokResp.AccessToken),
			TokenType:    tokType,
			RefreshToken: strings.TrimSpace(tokResp.RefreshToken),
			Expiry:       expiry,
		},
		AuthMethod: DefaultAuthMethod,
		IDToken:    strings.TrimSpace(tokResp.IDToken),
	}
	return tf, checkScopeWarning(tokResp.Scope), nil
}

// RefreshAccessToken 使用 Refresh Token 经由绑定代理执行标准单次刷新（绝不直连）。
func RefreshAccessToken(ctx context.Context, endpoints OAuthEndpoints, client OAuthClientConfig, refreshToken, proxyAddr string) (*SandboxTokenFile, string, error) {
	if strings.TrimSpace(endpoints.TokenURL) == "" {
		endpoints.TokenURL = DefaultOAuthEndpoints().TokenURL
	}
	rt := strings.TrimSpace(refreshToken)
	if rt == "" {
		return nil, "", errors.New("refresh_token is required")
	}
	hc, err := newProxiedHTTPClient(proxyAddr, defaultHTTPTimeout)
	if err != nil {
		return nil, "", err
	}

	form := url.Values{}
	form.Set("client_id", strings.TrimSpace(client.ClientID))
	form.Set("client_secret", strings.TrimSpace(client.ClientSecret))
	form.Set("refresh_token", rt)
	form.Set("grant_type", "refresh_token")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoints.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("Token 刷新经代理请求失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, "", err
	}
	defer clear(body)

	var tokResp struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Scope        string `json:"scope"`
		IDToken      string `json:"id_token"`
		Error        string `json:"error"`
		ErrorDesc    string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &tokResp); err != nil {
		return nil, "", fmt.Errorf("解析 Token 刷新响应失败 (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || tokResp.Error != "" {
		msg := tokResp.ErrorDesc
		if msg == "" {
			msg = tokResp.Error
		}
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return nil, "", fmt.Errorf("Token 刷新失败: %s", msg)
	}
	finalRT := strings.TrimSpace(tokResp.RefreshToken)
	if finalRT == "" {
		finalRT = rt
	}
	expiry := ""
	if tokResp.ExpiresIn > 0 {
		expiry = time.Now().UTC().Add(time.Duration(tokResp.ExpiresIn) * time.Second).Format(time.RFC3339Nano)
	}
	tokType := strings.TrimSpace(tokResp.TokenType)
	if tokType == "" {
		tokType = DefaultTokenType
	}
	tf := &SandboxTokenFile{
		Token: SandboxOAuthToken{
			AccessToken:  strings.TrimSpace(tokResp.AccessToken),
			TokenType:    tokType,
			RefreshToken: finalRT,
			Expiry:       expiry,
		},
		AuthMethod: DefaultAuthMethod,
		IDToken:    strings.TrimSpace(tokResp.IDToken),
	}
	return tf, checkScopeWarning(tokResp.Scope), nil
}

// FetchUserInfoEmail 经由绑定代理请求标准 Google UserInfo 端点获取用户邮箱（绝不直连）。
func FetchUserInfoEmail(ctx context.Context, endpoints OAuthEndpoints, accessToken, proxyAddr string) (string, error) {
	if strings.TrimSpace(endpoints.UserInfoURL) == "" {
		endpoints.UserInfoURL = DefaultOAuthEndpoints().UserInfoURL
	}
	at := strings.TrimSpace(accessToken)
	if at == "" {
		return "", errors.New("access_token is required")
	}
	hc, err := newProxiedHTTPClient(proxyAddr, defaultHTTPTimeout)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoints.UserInfoURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+at)
	req.Header.Set("Accept", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("userinfo 请求失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return "", err
	}
	defer clear(body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("userinfo 返回 HTTP %d", resp.StatusCode)
	}
	var info struct {
		Email string `json:"email"`
	}
	if err := json.Unmarshal(body, &info); err != nil {
		return "", err
	}
	return strings.TrimSpace(info.Email), nil
}

func newProxiedHTTPClient(proxyAddr string, timeout time.Duration) (*http.Client, error) {
	raw := strings.TrimSpace(proxyAddr)
	if raw == "" {
		return nil, errors.New("代理地址为空：为确保账号安全，认证请求强制走绑定本地代理，禁止直连")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("无效代理地址 %q: %w", proxyAddr, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("不支持的代理协议 %q", u.Scheme)
	}
	if u.Hostname() == "" || u.Port() == "" {
		return nil, fmt.Errorf("代理地址必须包含主机与端口: %q", proxyAddr)
	}

	tr := &http.Transport{
		Proxy:                 http.ProxyURL(u),
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}, nil
}

func buildAuthURL(baseAuthURL, clientID, redirectURI, state string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(baseAuthURL))
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("client_id", strings.TrimSpace(clientID))
	q.Set("redirect_uri", strings.TrimSpace(redirectURI))
	q.Set("response_type", "code")
	q.Set("scope", strings.Join(StandardScopes, " "))
	q.Set("access_type", "offline")
	q.Set("prompt", "consent")
	q.Set("include_granted_scopes", "true")
	q.Set("state", strings.TrimSpace(state))
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func parseManualCallbackQuery(raw string) (url.Values, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("回调链接不能为空")
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "http://") || strings.HasPrefix(strings.ToLower(trimmed), "https://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return nil, fmt.Errorf("解析回调 URL 失败: %w", err)
		}
		if u.Path != "/oauth-callback" {
			return nil, fmt.Errorf("无效回调路径 %q: 必须为 /oauth-callback", u.Path)
		}
		return u.Query(), nil
	}
	if strings.HasPrefix(trimmed, "/") {
		u, err := url.Parse("http://localhost" + trimmed)
		if err != nil {
			return nil, fmt.Errorf("解析回调路径失败: %w", err)
		}
		if u.Path != "/oauth-callback" {
			return nil, fmt.Errorf("无效回调路径 %q: 必须为 /oauth-callback", u.Path)
		}
		return u.Query(), nil
	}
	trimmed = strings.TrimPrefix(trimmed, "?")
	q, err := url.ParseQuery(trimmed)
	if err != nil {
		return nil, fmt.Errorf("解析回调参数失败: %w", err)
	}
	return q, nil
}

func checkScopeWarning(scopeStr string) string {
	s := strings.TrimSpace(scopeStr)
	if s == "" {
		return "授权响应未返回权限作用域（scope）字段，无法确认是否包含 aicode 权限；如 AI 编程能力受限请重新授权"
	}
	for _, item := range strings.Fields(s) {
		if item == RequiredAICodeScope {
			return ""
		}
	}
	return "授权响应未包含 aicode 权限作用域，部分 AI 编程能力可能受限"
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
