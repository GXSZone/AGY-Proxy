//go:build e2e

package e2e

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type t5ProfileView struct {
	ID             string       `json:"id"`
	Name           string       `json:"name"`
	Note           string       `json:"note"`
	UpstreamMode   string       `json:"upstream_mode"`
	CustomUpstream *UpstreamDTO `json:"custom_upstream,omitempty"`
	ListenAddr     string       `json:"listen_addr,omitempty"`
	AccountEmail   string       `json:"account_email,omitempty"`
	AuthSource     string       `json:"auth_source,omitempty"`
	HasCredentials bool         `json:"has_credentials"`
}

type t5MockOAuthServer struct {
	URL            string
	srv            *http.Server
	ln             net.Listener
	tokenCount     atomic.Int32
	userInfoCount  atomic.Int32
	tokenDelay     time.Duration
	accessToken    string
	refreshToken   string
	email          string
	mu             sync.Mutex
	tokenAddrs     []string
	userInfoAddrs  []string
	lastGrantTypes []string
}

func startT5MockOAuthServer(t *testing.T, accessToken, refreshToken, email string, delay time.Duration) *t5MockOAuthServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock oauth: %v", err)
	}
	m := &t5MockOAuthServer{
		URL:          "http://" + ln.Addr().String(),
		ln:           ln,
		tokenDelay:   delay,
		accessToken:  accessToken,
		refreshToken: refreshToken,
		email:        email,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "mock auth ok")
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if m.tokenDelay > 0 {
			time.Sleep(m.tokenDelay)
		}
		_ = r.ParseForm()
		grantType := r.FormValue("grant_type")
		m.tokenCount.Add(1)
		m.mu.Lock()
		m.tokenAddrs = append(m.tokenAddrs, r.RemoteAddr)
		m.lastGrantTypes = append(m.lastGrantTypes, grantType)
		at := m.accessToken
		rt := m.refreshToken
		em := m.email
		m.mu.Unlock()

		idTok := makeT5UnsignedIDToken(em)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  at,
			"token_type":    "Bearer",
			"refresh_token": rt,
			"expires_in":    3600,
			"scope":         "openid https://www.googleapis.com/auth/aicode",
			"id_token":      idTok,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		m.userInfoCount.Add(1)
		m.mu.Lock()
		m.userInfoAddrs = append(m.userInfoAddrs, r.RemoteAddr)
		em := m.email
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"email": em})
	})

	m.srv = &http.Server{Handler: mux}
	go func() {
		_ = m.srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = m.srv.Close()
		_ = ln.Close()
	})
	return m
}

func (m *t5MockOAuthServer) assertAllViaEgress(t *testing.T, egress map[string]struct{}) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.tokenAddrs) == 0 {
		t.Fatalf("expected at least 1 /token request on mock oauth")
	}
	for i, addr := range m.tokenAddrs {
		if _, ok := egress[addr]; !ok {
			t.Fatalf("/token request[%d] came from %s, NOT in proxy egress %v (direct leak!)", i, addr, egress)
		}
	}
	for i, addr := range m.userInfoAddrs {
		if _, ok := egress[addr]; !ok {
			t.Fatalf("/userinfo request[%d] came from %s, NOT in proxy egress %v (direct leak!)", i, addr, egress)
		}
	}
}

func makeT5UnsignedIDToken(email string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payloadBytes, _ := json.Marshal(map[string]any{"email": email, "sub": "t5-sub"})
	pay := base64.RawURLEncoding.EncodeToString(payloadBytes)
	return hdr + "." + pay + ".sig"
}

func t5DirectClientNoProxy(timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: &http.Transport{Proxy: nil},
		Timeout:   timeout,
	}
}

func t5ProxiedHTTPClient(proxyAddr string, pki *TestPKI, timeout time.Duration) *http.Client {
	u, _ := url.Parse("http://" + proxyAddr)
	return &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(u),
			TLSClientConfig: &tls.Config{RootCAs: pki.CertPool()},
		},
		Timeout: timeout,
	}
}

func t5ListProfileViews(t *testing.T, client *WebUIClient) []t5ProfileView {
	t.Helper()
	code, raw, _ := client.Do(t, http.MethodGet, "/api/v1/profiles", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/profiles failed: %d %s", code, string(raw))
	}
	var out []t5ProfileView
	if err := json.Unmarshal(raw, &out); err != nil {
		var wrap struct {
			Profiles []t5ProfileView `json:"profiles"`
		}
		if err2 := json.Unmarshal(raw, &wrap); err2 != nil {
			t.Fatalf("decode /api/v1/profiles failed: %v / %v\nraw=%s", err, err2, string(raw))
		}
		out = wrap.Profiles
	}
	return out
}

func t5FindProfileView(t *testing.T, views []t5ProfileView, id string) t5ProfileView {
	t.Helper()
	for _, v := range views {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("profile %q not found in %+v", id, views)
	return t5ProfileView{}
}

func TestT5_E2E_01_GatewayToggleI18nStatusAndEnvRepair(t *testing.T) {
	sb := NewFullSandbox(t)
	hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
	pki := NewTestPKI(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})

	sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

	// 1. 鉴权、Origin 与非法 action 防线
	if code, _, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/gateway/toggle", map[string]any{"action": "toggle"}, WithToken("")); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token on gateway/toggle, got %d", code)
	}
	if code, _, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/gateway/toggle", map[string]any{"action": "toggle"}, WithOrigin("https://evil.example.test")); code != http.StatusForbidden {
		t.Fatalf("expected 403 on bad Origin on gateway/toggle, got %d", code)
	}
	if code, _, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/env/repair", map[string]any{}, WithToken("")); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token on env/repair, got %d", code)
	}
	if code, _, _ := sh.Client.Do(t, http.MethodGet, "/api/v1/i18n/status", nil, WithToken("")); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token on i18n/status, got %d", code)
	}
	if code, body, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/gateway/toggle", map[string]any{"action": "explode"}); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid toggle action, got %d %s", code, string(body))
	}

	// 2. 配置上行 HTTP 代理，验证停用后不可连、启后恢复转发且经由 hp.EgressAddrs()
	if code, body := sh.Client.SetConfig(t, map[string]any{
		"listen_addr": sh.Ready.ListenAddr,
		"upstream": map[string]any{
			"type": "http",
			"host": hp.Host(),
			"port": hp.Port(),
		},
	}); code != http.StatusOK {
		t.Fatalf("SetConfig failed: %d %s", code, string(body))
	}

	// stop
	code, raw, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/gateway/toggle", map[string]any{"action": "stop"})
	if code != http.StatusOK {
		t.Fatalf("gateway stop failed: %d %s", code, string(raw))
	}
	var st struct {
		Running    bool   `json:"running"`
		ListenAddr string `json:"listen_addr"`
	}
	if err := json.Unmarshal(raw, &st); err != nil || st.Running {
		t.Fatalf("expected running=false after stop, got err=%v body=%s", err, string(raw))
	}
	gwClient := t5ProxiedHTTPClient(sh.Ready.ListenAddr, pki, 2*time.Second)
	if resp, err := gwClient.Get(target.URLForProxy("/echo?after=stop")); err == nil {
		resp.Body.Close()
		t.Fatalf("expected request through stopped gateway to fail, got %d", resp.StatusCode)
	}

	// start
	code, raw, _ = sh.Client.Do(t, http.MethodPost, "/api/v1/gateway/toggle", map[string]any{"action": "start"})
	if code != http.StatusOK {
		t.Fatalf("gateway start failed: %d %s", code, string(raw))
	}
	if err := json.Unmarshal(raw, &st); err != nil || !st.Running || st.ListenAddr == "" {
		t.Fatalf("expected running=true after start, got err=%v body=%s", err, string(raw))
	}
	gwClient = t5ProxiedHTTPClient(st.ListenAddr, pki, 5*time.Second)
	resp, err := gwClient.Get(target.URLForProxy("/echo?after=start"))
	if err != nil {
		t.Fatalf("HTTPS request after gateway start failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after gateway start, got %d", resp.StatusCode)
	}
	target.AssertAllHitsViaEgress(t, hp.EgressAddrs())

	// toggle -> false -> true
	code, raw, _ = sh.Client.Do(t, http.MethodPost, "/api/v1/gateway/toggle", map[string]any{"action": "toggle"})
	if code != http.StatusOK || json.Unmarshal(raw, &st) != nil || st.Running {
		t.Fatalf("expected running=false after first toggle, got code=%d body=%s", code, string(raw))
	}
	code, raw, _ = sh.Client.Do(t, http.MethodPost, "/api/v1/gateway/toggle", map[string]any{"action": "toggle"})
	if code != http.StatusOK || json.Unmarshal(raw, &st) != nil || !st.Running {
		t.Fatalf("expected running=true after second toggle, got code=%d body=%s", code, string(raw))
	}

	// 3. i18n/status 全局 + Profile 隔离 + 不存在 Profile 返回 404
	if code, _, _ := sh.Client.CreateProfile(t, map[string]any{
		"id":            "t5-i18n-p",
		"name":          "T5 I18N",
		"upstream_mode": "global",
	}); code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("CreateProfile failed: %d", code)
	}
	if code, body, _ := sh.Client.Do(t, http.MethodGet, "/api/v1/i18n/status", nil); code != http.StatusOK || !strings.Contains(string(body), "desktop") || !strings.Contains(string(body), "ide") {
		t.Fatalf("GET /api/v1/i18n/status unexpected: %d %s", code, string(body))
	}
	if code, body, _ := sh.Client.Do(t, http.MethodGet, "/api/v1/i18n/status?profile_id=t5-i18n-p", nil); code != http.StatusOK || !strings.Contains(string(body), "desktop") {
		t.Fatalf("GET /api/v1/i18n/status?profile_id failed: %d %s", code, string(body))
	}
	if code, body, _ := sh.Client.Do(t, http.MethodGet, "/api/v1/i18n/status?profile_id=not-exists", nil); code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown profile_id on i18n/status, got %d %s", code, string(body))
	}

	// 4. env/repair 重建用户级 CLI Shim 并包含最新监听端口
	code, body, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/env/repair", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("POST /api/v1/env/repair failed: %d %s", code, string(body))
	}
	shimBytes, err := os.ReadFile(filepath.Join(sb.UserProfile, ".agy-proxy", "bin", "agy.cmd"))
	if err != nil {
		t.Fatalf("expected CLI shim repaired by /api/v1/env/repair: %v", err)
	}
	if !strings.Contains(string(shimBytes), st.ListenAddr) {
		t.Fatalf("expected repaired shim to contain latest listen_addr %q, got:\n%s", st.ListenAddr, string(shimBytes))
	}
}

func TestT5_E2E_02_StopProcessAuthorizationGuard(t *testing.T) {
	sb := NewFullSandbox(t)
	sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

	// 启动非 Antigravity 外部无关进程
	nonTarget := StartManagedProcess(t, sb.NonTargetExe, sb.Env(), "--sleep", "20s")
	// 通过 launch 启动受管 agy 目标进程
	code, launchDTO, lRaw := sh.Client.Launch(t, map[string]any{
		"target_id": "agy",
		"wait":      false,
		"args":      []string{"--sleep", "20s"},
	})
	if code != http.StatusOK || launchDTO.PID <= 0 {
		t.Fatalf("launch agy failed: code=%d raw=%s", code, string(lRaw))
	}
	defer killProcessTree(launchDTO.PID)

	// 鉴权与参数边界
	if c, _, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/processes/stop", map[string]any{"pid": launchDTO.PID}, WithToken("")); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", c)
	}
	if c, _, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/processes/stop", map[string]any{"pid": sh.Ready.PID}); c != http.StatusBadRequest {
		t.Fatalf("expected 400 when trying to stop serve self PID, got %d", c)
	}

	// 越权击杀非 Antigravity 进程必须被拒绝（403）且进程保持存活
	if c, body, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/processes/stop", map[string]any{"pid": nonTarget.PID}); c != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for non-target PID %d, got %d %s", nonTarget.PID, c, string(body))
	}
	time.Sleep(150 * time.Millisecond)
	select {
	case err := <-nonTarget.doneCh:
		t.Fatalf("non-target PID %d exited unexpectedly (%v) after 403 stop attempt", nonTarget.PID, err)
	default:
	}

	// 停止合法受管 agy 进程 -> 200 且进程真实退出
	if c, body, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/processes/stop", map[string]any{"pid": launchDTO.PID}); c != http.StatusOK {
		t.Fatalf("expected 200 stopping valid agy PID %d, got %d %s", launchDTO.PID, c, string(body))
	}
	deadline := time.Now().Add(4 * time.Second)
	stillAlive := true
	for time.Now().Before(deadline) {
		_, det := sh.Client.Targets(t)
		found := false
		for _, tg := range det.Targets {
			for _, p := range tg.Processes {
				if p.PID == launchDTO.PID {
					found = true
				}
			}
		}
		if !found {
			stillAlive = false
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if stillAlive {
		t.Fatalf("expected agy PID %d to be terminated after processes/stop", launchDTO.PID)
	}
}

func TestT5_E2E_03_OAuth2FullFlowProxyEnforcedSingleFlightAndCancel(t *testing.T) {
	sb := NewFullSandbox(t)
	hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
	mockOAuth := startT5MockOAuthServer(t, "t5-oauth-access-token-secret", "1//t5-oauth-refresh-secret", "t5-oauth@example.test", 250*time.Millisecond)

	sh := StartServe(t, sb, []string{
		"AGY_PROXY_OAUTH_CLIENT_ID=123456789012-t5mockclientidabcdefghijklmnopqr.apps.googleusercontent.com",
		"AGY_PROXY_OAUTH_CLIENT_SECRET=t5-mock-client-secret-not-real",
		"AGY_PROXY_OAUTH_AUTH_URL=" + mockOAuth.URL + "/auth",
		"AGY_PROXY_OAUTH_TOKEN_URL=" + mockOAuth.URL + "/token",
		"AGY_PROXY_OAUTH_USERINFO_URL=" + mockOAuth.URL + "/userinfo",
	}, ServeOptions{NoRegistry: true})

	// 1. 制备 custom 代理 OAuth2 授权流程
	prepCode, prepRaw, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/accounts/oauth/prepare", map[string]any{
		"account_name":  "T5-OAuth-Account",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type": "http",
			"host": hp.Host(),
			"port": hp.Port(),
		},
	})
	if prepCode != http.StatusOK {
		t.Fatalf("oauth/prepare failed: %d %s", prepCode, string(prepRaw))
	}
	var prep struct {
		FlowID      string `json:"flow_id"`
		AuthURL     string `json:"auth_url"`
		RedirectURI string `json:"redirect_uri"`
	}
	if err := json.Unmarshal(prepRaw, &prep); err != nil || prep.FlowID == "" || prep.AuthURL == "" || prep.RedirectURI == "" {
		t.Fatalf("unexpected oauth/prepare response: err=%v raw=%s", err, string(prepRaw))
	}
	parsedAuth, err := url.Parse(prep.AuthURL)
	if err != nil {
		t.Fatalf("parse auth_url: %v", err)
	}
	q := parsedAuth.Query()
	state := q.Get("state")
	if state == "" || q.Get("access_type") != "offline" || q.Get("prompt") != "consent" {
		t.Fatalf("invalid OAuth2 params in auth_url: %s", prep.AuthURL)
	}

	// 2. 并发同时触发本地回环回调 GET 与手动 POST /api/v1/accounts/oauth/callback（验证单飞锁）
	callbackURL := prep.RedirectURI + "?code=t5-auth-code&state=" + url.QueryEscape(state)
	direct := t5DirectClientNoProxy(10 * time.Second)

	var wg sync.WaitGroup
	var getStatus atomic.Int32
	var postStatus atomic.Int32
	wg.Add(2)
	go func() {
		defer wg.Done()
		resp, err := direct.Get(callbackURL)
		if err == nil {
			getStatus.Store(int32(resp.StatusCode))
			_ = resp.Body.Close()
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(30 * time.Millisecond)
		c, _, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/accounts/oauth/callback", map[string]any{
			"flow_id":      prep.FlowID,
			"callback_url": callbackURL,
		})
		postStatus.Store(int32(c))
	}()
	wg.Wait()

	if getStatus.Load() != http.StatusOK && postStatus.Load() != http.StatusOK {
		t.Fatalf("expected at least one concurrent callback to succeed, got GET=%d POST=%d", getStatus.Load(), postStatus.Load())
	}
	if mockOAuth.tokenCount.Load() != 1 {
		t.Fatalf("expected single-flight OAuth token exchange count=1, got %d", mockOAuth.tokenCount.Load())
	}
	mockOAuth.assertAllViaEgress(t, hp.EgressAddrs())

	// 3. 确认状态完成、Profile 落盘、零明文 Token 泄露、宿主机凭据未动
	code, stRaw, _ := sh.Client.Do(t, http.MethodGet, "/api/v1/accounts/oauth/status?flow_id="+url.QueryEscape(prep.FlowID), nil)
	if code != http.StatusOK {
		t.Fatalf("oauth/status failed: %d %s", code, string(stRaw))
	}
	if strings.Contains(string(stRaw), "t5-oauth-access-token-secret") || strings.Contains(string(stRaw), "1//t5-oauth-refresh-secret") {
		t.Fatalf("PLAINTEXT TOKEN LEAK in oauth/status response: %s", string(stRaw))
	}

	_, listRaw, _ := sh.Client.Do(t, http.MethodGet, "/api/v1/profiles", nil)
	if strings.Contains(string(listRaw), "t5-oauth-access-token-secret") || strings.Contains(string(listRaw), "1//t5-oauth-refresh-secret") {
		t.Fatalf("PLAINTEXT TOKEN LEAK in /api/v1/profiles response: %s", string(listRaw))
	}
	views := t5ListProfileViews(t, sh.Client)
	var saved t5ProfileView
	for _, v := range views {
		if v.Name == "T5-OAuth-Account" {
			saved = v
			break
		}
	}
	if saved.ID == "" || !saved.HasCredentials || saved.AccountEmail != "t5-oauth@example.test" || saved.AuthSource != "oauth" || saved.UpstreamMode != "custom" {
		t.Fatalf("unexpected OAuth profile: %+v", saved)
	}
	tokBytes, err := os.ReadFile(sb.ProfileTokenPath(saved.ID))
	if err != nil || !strings.Contains(string(tokBytes), "1//t5-oauth-refresh-secret") {
		t.Fatalf("expected sandbox token file at %s, err=%v", sb.ProfileTokenPath(saved.ID), err)
	}
	if _, err := os.Stat(sb.HostTokenPath()); !os.IsNotExist(err) {
		t.Fatalf("host token path should remain untouched, stat err=%v", err)
	}

	// 4. Cancel 立即释放回环回调监听端口与临时网关
	c2, prep2Raw, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/accounts/oauth/prepare", map[string]any{
		"account_name":  "T5-Cancel-Acc",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type": "http",
			"host": hp.Host(),
			"port": hp.Port(),
		},
	})
	if c2 != http.StatusOK {
		t.Fatalf("second oauth/prepare failed: %d %s", c2, string(prep2Raw))
	}
	var prep2 struct {
		FlowID      string `json:"flow_id"`
		RedirectURI string `json:"redirect_uri"`
	}
	_ = json.Unmarshal(prep2Raw, &prep2)
	ru, _ := url.Parse(prep2.RedirectURI)

	cc, _, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/accounts/oauth/cancel", map[string]any{"flow_id": prep2.FlowID})
	if cc != http.StatusOK {
		t.Fatalf("oauth/cancel failed: %d", cc)
	}
	if resp, err := direct.Get(prep2.RedirectURI + "?code=x&state=y"); err == nil {
		resp.Body.Close()
		t.Fatalf("expected canceled OAuth callback listener closed, got HTTP %d", resp.StatusCode)
	}
	if ln, lErr := net.Listen("tcp", ru.Host); lErr != nil {
		t.Fatalf("expected canceled callback port %s released for rebind, got err=%v", ru.Host, lErr)
	} else {
		_ = ln.Close()
	}
}

func TestT5_E2E_04_LocalReadOnlyImportAndTokenJSONGuards(t *testing.T) {
	sb := NewFullSandbox(t)
	hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
	// 设置过期 expiry 触发 ExtractLocalSource 经绑定代理刷新（但不修改宿主机原文件！）
	mockOAuth := startT5MockOAuthServer(t, "t5-refreshed-at", "1//t5-rotated-rt", "local-user@example.test", 0)

	hostTokenJSON := map[string]any{
		"token": map[string]any{
			"access_token":  "",
			"token_type":    "Bearer",
			"refresh_token": "1//host-original-ro-rt",
			"expiry":        time.Now().Add(-1 * time.Hour).UTC().Format(time.RFC3339),
		},
		"auth_method": "consumer",
	}
	hostBytes, _ := json.Marshal(hostTokenJSON)
	writeSandboxFile(t, sb.HostTokenPath(), hostBytes)
	beforeHash := FileSHA256(t, sb.HostTokenPath())

	sh := StartServe(t, sb, []string{
		"AGY_PROXY_OAUTH_CLIENT_ID=123456789012-t5mockclientidabcdefghijklmnopqr.apps.googleusercontent.com",
		"AGY_PROXY_OAUTH_CLIENT_SECRET=t5-mock-client-secret-not-real",
		"AGY_PROXY_OAUTH_TOKEN_URL=" + mockOAuth.URL + "/token",
		"AGY_PROXY_OAUTH_USERINFO_URL=" + mockOAuth.URL + "/userinfo",
	}, ServeOptions{NoRegistry: true})

	// 1. 探查本机源
	code, srcRaw, _ := sh.Client.Do(t, http.MethodGet, "/api/v1/accounts/local-sources", nil)
	if code != http.StatusOK || !strings.Contains(string(srcRaw), "file_jetski") {
		t.Fatalf("local-sources unexpected: %d %s", code, string(srcRaw))
	}

	// 2. 本机只读导入（custom 走 hp），校验宿主原文件 SHA-256 100% 不变且刷新走代理出口
	impCode, impRaw, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/accounts/import/local", map[string]any{
		"source_id":     "file_jetski",
		"account_name":  "Local-RO-Profile",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type": "http",
			"host": hp.Host(),
			"port": hp.Port(),
		},
	})
	if impCode != http.StatusOK {
		t.Fatalf("import/local failed: %d %s", impCode, string(impRaw))
	}
	if strings.Contains(string(impRaw), "t5-refreshed-at") || strings.Contains(string(impRaw), "1//t5-rotated-rt") || strings.Contains(string(impRaw), "1//host-original-ro-rt") {
		t.Fatalf("PLAINTEXT TOKEN LEAK in import/local response: %s", string(impRaw))
	}
	if afterHash := FileSHA256(t, sb.HostTokenPath()); afterHash != beforeHash {
		t.Fatalf("HOST TOKEN MUTATED during read-only import! before=%s after=%s", beforeHash, afterHash)
	}
	mockOAuth.assertAllViaEgress(t, hp.EgressAddrs())

	views := t5ListProfileViews(t, sh.Client)
	var impProf t5ProfileView
	for _, v := range views {
		if v.Name == "Local-RO-Profile" {
			impProf = v
			break
		}
	}
	if impProf.ID == "" || !impProf.HasCredentials || impProf.AuthSource != "local_import" || impProf.AccountEmail != "local-user@example.test" {
		t.Fatalf("unexpected local imported profile: %+v", impProf)
	}
	sbTok, err := os.ReadFile(sb.ProfileTokenPath(impProf.ID))
	if err != nil || !strings.Contains(string(sbTok), "1//t5-rotated-rt") {
		t.Fatalf("expected rotated refresh token persisted to sandbox, err=%v", err)
	}

	// 3. Token/JSON 校验拒收 + 合法导入脱敏
	badTokens := []string{
		"",
		"1//",
		"1//has space",
		"1//has\nnewline",
		`{"token":{"refresh_token":"1//"}}`,
	}
	for _, bad := range badTokens {
		bc, bRaw, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/accounts/import/token", map[string]any{
			"account_name":  "Bad-Tok",
			"raw_input":     bad,
			"upstream_mode": "global",
			"verify_online": false,
		})
		if bc != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting malformed token %q, got %d %s", bad, bc, string(bRaw))
		}
	}

	okJSON, _ := json.Marshal(map[string]any{
		"token": map[string]any{
			"access_token":  "t5-batch-valid-at",
			"token_type":    "Bearer",
			"refresh_token": "1//t5-batch-valid-rt",
		},
		"id_token": makeT5UnsignedIDToken("batch-user@example.test"),
	})
	gc, gRaw, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/accounts/import/token", map[string]any{
		"account_name":  "Valid-JSON-Tok",
		"raw_input":     string(okJSON),
		"upstream_mode": "global",
		"verify_online": false,
	})
	if gc != http.StatusOK {
		t.Fatalf("valid import/token failed: %d %s", gc, string(gRaw))
	}
	if strings.Contains(string(gRaw), "1//t5-batch-valid-rt") {
		t.Fatalf("PLAINTEXT TOKEN LEAK in import/token response: %s", string(gRaw))
	}
}

func TestT5_E2E_05_AtomicProfileEditReauthBypassAndSelfLoopGuards(t *testing.T) {
	sb := NewFullSandbox(t)
	hp1 := NewMockHTTPProxy(t, HTTPProxyOptions{})
	hp2 := NewMockHTTPProxy(t, HTTPProxyOptions{})
	mockOAuth := startT5MockOAuthServer(t, "t5-reauth-at", "1//t5-reauth-oauth-rt", "reauth-user@example.test", 0)

	sh := StartServe(t, sb, []string{
		"AGY_PROXY_OAUTH_CLIENT_ID=123456789012-t5mockclientidabcdefghijklmnopqr.apps.googleusercontent.com",
		"AGY_PROXY_OAUTH_CLIENT_SECRET=t5-mock-client-secret-not-real",
		"AGY_PROXY_OAUTH_AUTH_URL=" + mockOAuth.URL + "/auth",
		"AGY_PROXY_OAUTH_TOKEN_URL=" + mockOAuth.URL + "/token",
		"AGY_PROXY_OAUTH_USERINFO_URL=" + mockOAuth.URL + "/userinfo",
	}, ServeOptions{NoRegistry: true})

	// 1. 创建目标 Profile 并写入初始凭据
	cCode, _, cRaw := sh.Client.CreateProfile(t, map[string]any{
		"id":            "t5-p1",
		"name":          "Initial-P1",
		"note":          "note-1",
		"upstream_mode": "global",
	})
	if cCode != http.StatusOK && cCode != http.StatusCreated {
		t.Fatalf("CreateProfile t5-p1 failed: %d %s", cCode, string(cRaw))
	}
	// 通过重授权 token 先赋予初始凭据（含完整 access_token 离线导入）
	seedJSON, _ := json.Marshal(map[string]any{
		"token": map[string]any{
			"access_token":  "t5-old-at",
			"token_type":    "Bearer",
			"refresh_token": "1//t5-old-rt",
		},
		"id_token": makeT5UnsignedIDToken("old@example.test"),
	})
	if rc, rRaw, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/accounts/import/token", map[string]any{
		"target_profile_id": "t5-p1",
		"raw_input":         string(seedJSON),
		"upstream_mode":     "global",
		"verify_online":     false,
	}); rc != http.StatusOK {
		t.Fatalf("seed reauth token failed: %d %s", rc, string(rRaw))
	}

	// 2. 原子编辑 PUT /api/v1/profiles/t5-p1 切换为 custom -> 失败时零部分落盘
	uCode, uRaw, _ := sh.Client.Do(t, http.MethodPut, "/api/v1/profiles/t5-p1", map[string]any{
		"id":            "t5-p1",
		"name":          "Updated-P1",
		"note":          "note-2",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type": "http",
			"host": hp1.Host(),
			"port": hp1.Port(),
		},
	})
	if uCode != http.StatusOK {
		t.Fatalf("PUT /api/v1/profiles/t5-p1 failed: %d %s", uCode, string(uRaw))
	}
	p1View := t5FindProfileView(t, t5ListProfileViews(t, sh.Client), "t5-p1")
	if p1View.Name != "Updated-P1" || p1View.Note != "note-2" || p1View.UpstreamMode != "custom" {
		t.Fatalf("unexpected updated p1 view: %+v", p1View)
	}

	// 启动一次 t5-p1 使专属网关在线并分配 ListenAddr
	lCode, lDTO, lRaw := sh.Client.Launch(t, map[string]any{
		"target_id":  "agy",
		"profile_id": "t5-p1",
		"wait":       false,
		"args":       []string{"--sleep", "15s"},
	})
	if lCode != http.StatusOK || lDTO.ListenAddr == "" || lDTO.PID <= 0 {
		t.Fatalf("launch t5-p1 failed: code=%d raw=%s", lCode, string(lRaw))
	}
	defer killProcessTree(lDTO.PID)

	p1Running := t5FindProfileView(t, t5ListProfileViews(t, sh.Client), "t5-p1")
	if p1Running.ListenAddr == "" {
		t.Fatalf("expected active ListenAddr for running custom profile: %+v", p1Running)
	}

	// 尝试用自环（指向全局网关端口及专属网关端口）原子更新，必须返回 400 且名称/备注/上游保持 Updated-P1 + hp1 不部分落盘
	_, gwPortStr, _ := net.SplitHostPort(sh.Ready.ListenAddr)
	gwPort, _ := strconv.Atoi(gwPortStr)
	_, p1PortStr, _ := net.SplitHostPort(p1Running.ListenAddr)
	p1Port, _ := strconv.Atoi(p1PortStr)
	for _, loopPort := range []int{gwPort, p1Port} {
		badCode, _, _ := sh.Client.Do(t, http.MethodPut, "/api/v1/profiles/t5-p1", map[string]any{
			"id":            "t5-p1",
			"name":          "Should-Rollback",
			"note":          "dirty-note",
			"upstream_mode": "custom",
			"custom_upstream": map[string]any{
				"type": "http",
				"host": "127.0.0.1",
				"port": loopPort,
			},
		})
		if badCode != http.StatusBadRequest {
			t.Fatalf("expected 400 on self-loop profile update (port=%d), got %d", loopPort, badCode)
		}
	}
	afterFail := t5FindProfileView(t, t5ListProfileViews(t, sh.Client), "t5-p1")
	if afterFail.Name != "Updated-P1" || afterFail.Note != "note-2" || afterFail.CustomUpstream == nil || afterFail.CustomUpstream.Port != hp1.Port() {
		t.Fatalf("atomic rollback violated on failed PUT: %+v", afterFail)
	}

	// 3. 重授权覆盖原 Profile t5-p1（经 hp2）-> 不生成 t5-p1-2，且沙盒凭据与脱敏元数据覆盖更新
	prepCode, prepRaw, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/accounts/oauth/prepare", map[string]any{
		"target_profile_id": "t5-p1",
		"account_name":      "Updated-P1",
		"upstream_mode":     "custom",
		"custom_upstream": map[string]any{
			"type": "http",
			"host": hp2.Host(),
			"port": hp2.Port(),
		},
	})
	if prepCode != http.StatusOK {
		t.Fatalf("reauth oauth/prepare failed: %d %s", prepCode, string(prepRaw))
	}
	var prep struct {
		FlowID      string `json:"flow_id"`
		AuthURL     string `json:"auth_url"`
		RedirectURI string `json:"redirect_uri"`
	}
	_ = json.Unmarshal(prepRaw, &prep)
	au, _ := url.Parse(prep.AuthURL)
	cbResp, err := t5DirectClientNoProxy(10 * time.Second).Get(prep.RedirectURI + "?code=reauth-code&state=" + url.QueryEscape(au.Query().Get("state")))
	if err != nil {
		t.Fatalf("reauth callback failed: %v", err)
	}
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusOK {
		t.Fatalf("reauth callback HTTP %d", cbResp.StatusCode)
	}
	reauthDone := false
	reauthDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(reauthDeadline) {
		sc, sRaw, _ := sh.Client.Do(t, http.MethodGet, "/api/v1/accounts/oauth/status?flow_id="+url.QueryEscape(prep.FlowID), nil)
		if sc == http.StatusOK {
			var stResp struct {
				Status string `json:"status"`
				Error  string `json:"error"`
			}
			if json.Unmarshal(sRaw, &stResp) == nil {
				if stResp.Status == "completed" {
					reauthDone = true
					break
				}
				if stResp.Status == "failed" || stResp.Status == "canceled" {
					t.Fatalf("reauth oauth status %s: %s", stResp.Status, stResp.Error)
				}
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !reauthDone {
		t.Fatalf("timeout waiting for reauth oauth completion")
	}
	mockOAuth.assertAllViaEgress(t, hp2.EgressAddrs())

	viewsAfterReauth := t5ListProfileViews(t, sh.Client)
	if len(viewsAfterReauth) != 1 {
		t.Fatalf("expected exact 1 profile after reauth overwrite (no phantom duplicate), got %d: %+v", len(viewsAfterReauth), viewsAfterReauth)
	}
	reauthed := viewsAfterReauth[0]
	if reauthed.ID != "t5-p1" || reauthed.AccountEmail != "reauth-user@example.test" || reauthed.AuthSource != "oauth" || reauthed.CustomUpstream == nil || reauthed.CustomUpstream.Port != hp2.Port() {
		t.Fatalf("unexpected profile state after reauth overwrite: %+v", reauthed)
	}
	tokBytes, err := os.ReadFile(sb.ProfileTokenPath("t5-p1"))
	if err != nil || !strings.Contains(string(tokBytes), "1//t5-reauth-oauth-rt") {
		t.Fatalf("expected t5-p1 sandbox token overwritten, err=%v body=%s", err, string(tokBytes))
	}

	// 4. 全局配置自环 & BypassHosts 元字符注入拦截
	for _, host := range []string{"127.0.0.1", "localhost", "::1"} {
		c, b := sh.Client.SetConfig(t, map[string]any{
			"listen_addr": sh.Ready.ListenAddr,
			"upstream": map[string]any{
				"type": "http",
				"host": host,
				"port": gwPort,
			},
		})
		if c != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting self-loop upstream host=%q port=%d, got %d %s", host, gwPort, c, string(b))
		}
	}
	for _, badBypass := range []string{"evil&whoami", `a"b`, "x|calc", "127.0.0.1\necho"} {
		c, b := sh.Client.SetConfig(t, map[string]any{
			"listen_addr": sh.Ready.ListenAddr,
			"bypass_hosts": []string{
				"localhost",
				badBypass,
			},
		})
		if c != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting bypass_host injection %q, got %d %s", badBypass, c, string(b))
		}
	}

	// 确认此前所有非法请求均未污染运行中网关或配置
	_, cfgNow := sh.Client.GetConfig(t)
	if cfgNow.Upstream.Host == "localhost" && cfgNow.Upstream.Port == gwPort {
		t.Fatalf("invalid self-loop config leaked into running config: %+v", cfgNow)
	}
}

func TestT5_E2E_06_ConcurrencyAndSelfLoopEdgeHardening(t *testing.T) {
	sb := NewFullSandbox(t)
	hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
	pki := NewTestPKI(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
	mockOAuth := startT5MockOAuthServer(t, "t5-r2-at", "1//t5-r2-rt", "r2@example.test", 0)

	hostTokenJSON, _ := json.Marshal(map[string]any{
		"token": map[string]any{
			"access_token":  "t5-r2-host-at",
			"token_type":    "Bearer",
			"refresh_token": "1//t5-r2-host-rt",
			"expiry":        time.Now().Add(1 * time.Hour).UTC().Format(time.RFC3339),
		},
		"auth_method": "consumer",
		"id_token":    makeT5UnsignedIDToken("r2-host@example.test"),
	})
	writeSandboxFile(t, sb.HostTokenPath(), hostTokenJSON)

	sh := StartServe(t, sb, []string{
		"AGY_PROXY_OAUTH_CLIENT_ID=123456789012-t5mockclientidabcdefghijklmnopqr.apps.googleusercontent.com",
		"AGY_PROXY_OAUTH_CLIENT_SECRET=t5-mock-client-secret-not-real",
		"AGY_PROXY_OAUTH_AUTH_URL=" + mockOAuth.URL + "/auth",
		"AGY_PROXY_OAUTH_TOKEN_URL=" + mockOAuth.URL + "/token",
		"AGY_PROXY_OAUTH_USERINFO_URL=" + mockOAuth.URL + "/userinfo",
	}, ServeOptions{NoRegistry: true})

	_, gwPortStr, _ := net.SplitHostPort(sh.Ready.ListenAddr)
	gwPort, _ := strconv.Atoi(gwPortStr)

	// 1. R2-3, R3-1 & R4-1: "localhost." / "LOCALHOST." / "127.0.0.1."、IPv6 未指定变体与 Zone ID 变体在配置与 Profile 入口均被 400 拦截
	for _, loopHost := range []string{
		"localhost.", "LOCALHOST.", "127.0.0.1.",
		"::0", "[::0]", "0:0:0:0:0:0:0:0", "::ffff:0.0.0.0",
		"::%1", "[::%1]", "::0%1", "0:0:0:0:0:0:0:0%1",
		"::1%lo0", "::1%1", "[::1%lo0]",
		"::ffff:0.0.0.0%1", "::ffff:127.0.0.1%1",
	} {
		if c, b := sh.Client.SetConfig(t, map[string]any{
			"listen_addr": sh.Ready.ListenAddr,
			"upstream": map[string]any{
				"type": "http",
				"host": loopHost,
				"port": gwPort,
			},
		}); c != http.StatusBadRequest {
			t.Fatalf("SetConfig with self-loop host %q expected 400, got %d %s", loopHost, c, string(b))
		}
		if c, _, raw := sh.Client.CreateProfile(t, map[string]any{
			"id":            "t5-r2-dot",
			"name":          "DotLoop",
			"upstream_mode": "custom",
			"custom_upstream": map[string]any{
				"type": "http",
				"host": loopHost,
				"port": gwPort,
			},
		}); c != http.StatusBadRequest {
			t.Fatalf("CreateProfile with self-loop host %q expected 400, got %d %s", loopHost, c, string(raw))
		}
	}

	// 2. R2-2: 创建并启动 custom Profile t5-r2-live，验证 02B 三接口指向全局或自身专属端口均返回 400 且不破坏运行中网关
	if c, _, raw := sh.Client.CreateProfile(t, map[string]any{
		"id":            "t5-r2-live",
		"name":          "T5-R2-Live",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type": "http",
			"host": hp.Host(),
			"port": hp.Port(),
		},
	}); c != http.StatusOK && c != http.StatusCreated {
		t.Fatalf("CreateProfile t5-r2-live failed: %d %s", c, string(raw))
	}
	lCode, lDTO, lRaw := sh.Client.Launch(t, map[string]any{
		"target_id":  "agy",
		"profile_id": "t5-r2-live",
		"wait":       false,
		"args":       []string{"--sleep", "20s"},
	})
	if lCode != http.StatusOK || lDTO.ListenAddr == "" || lDTO.PID <= 0 {
		t.Fatalf("launch t5-r2-live failed: %d %s", lCode, string(lRaw))
	}
	defer killProcessTree(lDTO.PID)

	_, livePortStr, _ := net.SplitHostPort(lDTO.ListenAddr)
	livePort, _ := strconv.Atoi(livePortStr)

	for _, tc := range []struct {
		targetID string
		host     string
		port     int
	}{
		{"", "localhost.", gwPort},
		{"", "::0", gwPort},
		{"", "0:0:0:0:0:0:0:0", gwPort},
		{"t5-r2-live", "127.0.0.1", gwPort},
		{"t5-r2-live", "127.0.0.1", livePort},
		{"t5-r2-live", "localhost.", livePort},
		{"t5-r2-live", "::0", livePort},
		{"t5-r2-live", "0:0:0:0:0:0:0:0", livePort},
		{"t5-r2-live", "::ffff:0.0.0.0", livePort},
		{"", "::%1", gwPort},
		{"", "::0%1", gwPort},
		{"", "::1%lo0", gwPort},
		{"t5-r2-live", "::%1", livePort},
		{"t5-r2-live", "::0%1", livePort},
		{"t5-r2-live", "::1%lo0", livePort},
		{"t5-r2-live", "::ffff:0.0.0.0%1", livePort},
		{"t5-r2-live", "::ffff:127.0.0.1%1", livePort},
		{"t5-r2-live", "[::1%lo0]", livePort},
	} {
		if c, b, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/accounts/oauth/prepare", map[string]any{
			"target_profile_id": tc.targetID,
			"account_name":      "LoopTest",
			"upstream_mode":     "custom",
			"custom_upstream":   map[string]any{"type": "http", "host": tc.host, "port": tc.port},
		}); c != http.StatusBadRequest {
			t.Fatalf("oauth/prepare(%+v) expected 400, got %d %s", tc, c, string(b))
		}
		if c, b, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/accounts/import/local", map[string]any{
			"target_profile_id": tc.targetID,
			"source_id":         "file_jetski",
			"account_name":      "LoopTest",
			"upstream_mode":     "custom",
			"custom_upstream":   map[string]any{"type": "http", "host": tc.host, "port": tc.port},
		}); c != http.StatusBadRequest {
			t.Fatalf("import/local(%+v) expected 400, got %d %s", tc, c, string(b))
		}
		if c, b, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/accounts/import/token", map[string]any{
			"target_profile_id": tc.targetID,
			"account_name":      "LoopTest",
			"raw_input":         string(hostTokenJSON),
			"upstream_mode":     "custom",
			"custom_upstream":   map[string]any{"type": "http", "host": tc.host, "port": tc.port},
			"verify_online":     false,
		}); c != http.StatusBadRequest {
			t.Fatalf("import/token(%+v) expected 400, got %d %s", tc, c, string(b))
		}
	}

	// 验证运行中专属网关依然健在并可转发 HTTPS 请求
	liveClient := t5ProxiedHTTPClient(lDTO.ListenAddr, pki, 5*time.Second)
	resp, err := liveClient.Get(target.URLForProxy("/r2-live-check"))
	if err != nil {
		t.Fatalf("t5-r2-live gateway stopped working after rejected 02B self-loop calls: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("t5-r2-live gateway returned %d", resp.StatusCode)
	}

	// 3. R2-1: wait=true 启动后非零退出不得误杀并发复用同一专属网关的进程 B
	if c, _, raw := sh.Client.CreateProfile(t, map[string]any{
		"id":            "t5-r2-conc",
		"name":          "T5-R2-Conc",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type": "http",
			"host": hp.Host(),
			"port": hp.Port(),
		},
	}); c != http.StatusOK && c != http.StatusCreated {
		t.Fatalf("CreateProfile t5-r2-conc failed: %d %s", c, string(raw))
	}

	readyA := filepath.Join(t.TempDir(), "conc_a.ready")
	readyB := filepath.Join(t.TempDir(), "conc_b.ready")
	type launchOutcome struct {
		code int
		raw  []byte
	}
	resACh := make(chan launchOutcome, 1)
	go func() {
		c, _, r := sh.Client.Launch(t, map[string]any{
			"target_id":  "agy",
			"profile_id": "t5-r2-conc",
			"wait":       true,
			"args":       []string{"--ready-file", readyA, "--sleep", "650ms", "--exit-code", "1"},
		})
		resACh <- launchOutcome{code: c, raw: r}
	}()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyA); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(readyA); err != nil {
		t.Fatalf("timeout waiting for request A stub ready file %s", readyA)
	}

	cB, dtoB, rawB := sh.Client.Launch(t, map[string]any{
		"target_id":  "agy",
		"profile_id": "t5-r2-conc",
		"wait":       false,
		"args":       []string{"--ready-file", readyB, "--sleep", "20s"},
	})
	if cB != http.StatusOK || dtoB.PID <= 0 || dtoB.ListenAddr == "" {
		t.Fatalf("concurrent launch B failed: %d %s", cB, string(rawB))
	}
	defer killProcessTree(dtoB.PID)

	deadlineB := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadlineB) {
		if _, err := os.Stat(readyB); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(readyB); err != nil {
		t.Fatalf("timeout waiting for request B stub ready file %s", readyB)
	}

	resA := <-resACh
	if resA.code != http.StatusBadRequest {
		t.Fatalf("expected wait=true exit 1 request A to return 400, got %d %s", resA.code, string(resA.raw))
	}

	concView := t5FindProfileView(t, t5ListProfileViews(t, sh.Client), "t5-r2-conc")
	if concView.ListenAddr != dtoB.ListenAddr {
		t.Fatalf("shared profile gateway killed by wait=true non-zero exit: want %q, got %+v", dtoB.ListenAddr, concView)
	}
	concClient := t5ProxiedHTTPClient(dtoB.ListenAddr, pki, 5*time.Second)
	respConc, err := concClient.Get(target.URLForProxy("/r2-conc-check"))
	if err != nil {
		t.Fatalf("shared profile gateway stopped forwarding after request A exit 1: %v", err)
	}
	_ = respConc.Body.Close()
	if respConc.StatusCode != http.StatusOK {
		t.Fatalf("shared profile gateway returned %d", respConc.StatusCode)
	}
	target.AssertAllHitsViaEgress(t, hp.EgressAddrs())

	// 4. R3-Obs1: 双并发 wait=true 均非零退出后清理孤儿空闲网关
	if c, _, raw := sh.Client.CreateProfile(t, map[string]any{
		"id":            "t5-r3-orphan",
		"name":          "T5-R3-Orphan",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type": "http",
			"host": hp.Host(),
			"port": hp.Port(),
		},
	}); c != http.StatusOK && c != http.StatusCreated {
		t.Fatalf("CreateProfile t5-r3-orphan failed: %d %s", c, string(raw))
	}

	readyOrphA := filepath.Join(t.TempDir(), "orph_a.ready")
	readyOrphB := filepath.Join(t.TempDir(), "orph_b.ready")
	orphACh := make(chan launchOutcome, 1)
	orphBCh := make(chan launchOutcome, 1)
	go func() {
		c, _, r := sh.Client.Launch(t, map[string]any{
			"target_id":  "agy",
			"profile_id": "t5-r3-orphan",
			"wait":       true,
			"args":       []string{"--ready-file", readyOrphA, "--sleep", "1200ms", "--exit-code", "1"},
		})
		orphACh <- launchOutcome{code: c, raw: r}
	}()
	dlOrphA := time.Now().Add(20 * time.Second)
	for time.Now().Before(dlOrphA) {
		if _, err := os.Stat(readyOrphA); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(readyOrphA); err != nil {
		t.Fatalf("timeout waiting for orphan A ready file %s", readyOrphA)
	}

	go func() {
		c, _, r := sh.Client.Launch(t, map[string]any{
			"target_id":  "agy",
			"profile_id": "t5-r3-orphan",
			"wait":       true,
			"args":       []string{"--ready-file", readyOrphB, "--sleep", "3000ms", "--exit-code", "1"},
		})
		orphBCh <- launchOutcome{code: c, raw: r}
	}()
	dlOrphB := time.Now().Add(20 * time.Second)
	for time.Now().Before(dlOrphB) {
		if _, err := os.Stat(readyOrphB); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(readyOrphB); err != nil {
		t.Fatalf("timeout waiting for orphan B ready file %s", readyOrphB)
	}

	outOrphA := <-orphACh
	if outOrphA.code != http.StatusBadRequest {
		t.Fatalf("expected orphan A exit 1 to return 400, got %d %s", outOrphA.code, string(outOrphA.raw))
	}
	// B 仍在运行期间网关不得被提前停掉
	if midView := t5FindProfileView(t, t5ListProfileViews(t, sh.Client), "t5-r3-orphan"); midView.ListenAddr == "" {
		t.Fatalf("expected orphan gateway still alive while B running, got %+v", midView)
	}

	outOrphB := <-orphBCh
	if outOrphB.code != http.StatusBadRequest {
		t.Fatalf("expected orphan B exit 1 to return 400, got %d %s", outOrphB.code, string(outOrphB.raw))
	}
	// 双并发 wait=true 均非零退出后，孤儿空闲网关必须已清理
	if endView := t5FindProfileView(t, t5ListProfileViews(t, sh.Client), "t5-r3-orphan"); endView.ListenAddr != "" {
		t.Fatalf("expected orphan gateway cleaned after dual wait=true non-zero exit, got %+v", endView)
	}
}

func startT5BracketedIPv6HTTPProxy(t *testing.T) (port int, egress map[string]struct{}, mu *sync.Mutex) {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("listen tcp6 [::1]:0 proxy: %v", err)
	}
	egressMap := make(map[string]struct{})
	var lock sync.Mutex
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "only CONNECT", http.StatusMethodNotAllowed)
				return
			}
			dialAddr := r.Host
			if h, p, err := net.SplitHostPort(r.Host); err == nil && strings.EqualFold(h, "mock-target.agy.test") {
				dialAddr = net.JoinHostPort("127.0.0.1", p)
			}
			dst, err := net.DialTimeout("tcp", dialAddr, 5*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			lock.Lock()
			egressMap[dst.LocalAddr().String()] = struct{}{}
			lock.Unlock()
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = dst.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			c, _, err := hj.Hijack()
			if err != nil {
				_ = dst.Close()
				return
			}
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
			go func() {
				_, _ = io.Copy(dst, c)
				_ = dst.Close()
			}()
			go func() {
				_, _ = io.Copy(c, dst)
				_ = c.Close()
			}()
		}),
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return ln.Addr().(*net.TCPAddr).Port, egressMap, &lock
}

func TestT5_E2E_07_BracketedIPv6UpstreamTunnelAndDiag(t *testing.T) {
	sb := NewFullSandbox(t)
	v6Port, v6Egress, v6Mu := startT5BracketedIPv6HTTPProxy(t)
	pki := NewTestPKI(t)
	caFile := pki.WriteCAFile(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})

	sh := StartServe(t, sb, []string{"AGY_PROXY_PROBE_CA_FILE=" + caFile}, ServeOptions{NoRegistry: true})

	// 1. 以带方括号的 "[::1]" 配置全局 HTTP 上游（校验必须通过，诊断 L2 与实际隧道不得拼出 [[::1]]）
	if c, b := sh.Client.SetConfig(t, map[string]any{
		"listen_addr": sh.Ready.ListenAddr,
		"upstream": map[string]any{
			"type": "http",
			"host": "[::1]",
			"port": v6Port,
		},
	}); c != http.StatusOK {
		t.Fatalf("SetConfig bracketed [::1] failed: %d %s", c, string(b))
	}

	dCode, dRaw, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/diag/run", map[string]any{
		"scan_upstreams": false,
		"probe_url":      target.URLForProxy("/v6-probe"),
	})
	if dCode != http.StatusOK {
		t.Fatalf("diag/run failed: %d %s", dCode, string(dRaw))
	}
	var diagResp struct {
		OverallStatus string `json:"overall_status"`
		Checks        []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(dRaw, &diagResp); err != nil {
		t.Fatalf("decode diagResp: %v raw=%s", err, string(dRaw))
	}
	if diagResp.OverallStatus != "healthy" {
		t.Fatalf("expected healthy diag for bracketed [::1] upstream, got %+v", diagResp)
	}
	for _, ch := range diagResp.Checks {
		if ch.Status != "ok" || strings.Contains(ch.Detail, "[[") {
			t.Fatalf("unexpected diag check item for [::1]: %+v", ch)
		}
	}

	// 2. 通过本地网关发起真实 HTTPS 流量验证经由 [::1] 上游出口抵达靶标
	gwClient := t5ProxiedHTTPClient(sh.Ready.ListenAddr, pki, 5*time.Second)
	resp, err := gwClient.Get(target.URLForProxy("/v6-global-tunnel"))
	if err != nil {
		t.Fatalf("HTTPS via global [::1] upstream failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status via global [::1] upstream: %d", resp.StatusCode)
	}

	// 3. 创建绑定 "[::1]" 专属上游的 Profile 并启动，验证专属网关隧道同样经由 [::1] 出口
	if c, _, raw := sh.Client.CreateProfile(t, map[string]any{
		"id":            "t5-v6-prof",
		"name":          "T5-IPv6-Bracket",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type": "http",
			"host": "[::1]",
			"port": v6Port,
		},
	}); c != http.StatusOK && c != http.StatusCreated {
		t.Fatalf("CreateProfile [::1] failed: %d %s", c, string(raw))
	}
	lCode, lDTO, lRaw := sh.Client.Launch(t, map[string]any{
		"target_id":  "agy",
		"profile_id": "t5-v6-prof",
		"wait":       false,
		"args":       []string{"--sleep", "15s"},
	})
	if lCode != http.StatusOK || lDTO.ListenAddr == "" || lDTO.PID <= 0 {
		t.Fatalf("launch [::1] profile failed: %d %s", lCode, string(lRaw))
	}
	defer killProcessTree(lDTO.PID)

	profClient := t5ProxiedHTTPClient(lDTO.ListenAddr, pki, 5*time.Second)
	pResp, err := profClient.Get(target.URLForProxy("/v6-profile-tunnel"))
	if err != nil {
		t.Fatalf("HTTPS via profile [::1] upstream failed: %v", err)
	}
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status via profile [::1] upstream: %d", pResp.StatusCode)
	}

	v6Mu.Lock()
	egressCopy := make(map[string]struct{}, len(v6Egress))
	for k, v := range v6Egress {
		egressCopy[k] = v
	}
	v6Mu.Unlock()
	target.AssertAllHitsViaEgress(t, egressCopy)
}

type t5CaptureCredProxy struct {
	ln          net.Listener
	mu          sync.Mutex
	hits        int
	authHeaders []string
	passwords   []string
	srv         *http.Server
}

func startT5CaptureHTTPProxy(t *testing.T, listenAddr string) *t5CaptureCredProxy {
	t.Helper()
	network := "tcp"
	if strings.Contains(listenAddr, "[") || strings.Count(listenAddr, ":") > 1 {
		network = "tcp6"
	}
	ln, err := net.Listen(network, listenAddr)
	if err != nil {
		t.Fatalf("listen capture HTTP proxy %s: %v", listenAddr, err)
	}
	cp := &t5CaptureCredProxy{ln: ln}
	cp.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cp.mu.Lock()
			cp.hits++
			if auth := r.Header.Get("Proxy-Authorization"); auth != "" {
				cp.authHeaders = append(cp.authHeaders, auth)
				if strings.HasPrefix(strings.ToLower(auth), "basic ") {
					if raw, dErr := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[6:])); dErr == nil {
						parts := strings.SplitN(string(raw), ":", 2)
						if len(parts) == 2 {
							cp.passwords = append(cp.passwords, parts[1])
						}
					}
				}
			}
			cp.mu.Unlock()

			if r.Method == http.MethodConnect {
				dialAddr := rewriteTargetHost(r.Host, nil)
				dst, dErr := net.DialTimeout("tcp", dialAddr, 5*time.Second)
				if dErr != nil {
					http.Error(w, dErr.Error(), http.StatusBadGateway)
					return
				}
				hj, ok := w.(http.Hijacker)
				if !ok {
					_ = dst.Close()
					http.Error(w, "hijack unsupported", http.StatusInternalServerError)
					return
				}
				c, _, hErr := hj.Hijack()
				if hErr != nil {
					_ = dst.Close()
					return
				}
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(dst, c); _ = dst.Close() }()
				go func() { _, _ = io.Copy(c, dst); _ = c.Close() }()
				return
			}

			targetURL := r.RequestURI
			if !strings.HasPrefix(targetURL, "http") {
				targetURL = "http://" + r.Host + r.RequestURI
			}
			outReq, _ := http.NewRequestWithContext(r.Context(), r.Method, targetURL, r.Body)
			outReq.Header = r.Header.Clone()
			outReq.Header.Del("Proxy-Authorization")
			resp, dErr := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}).Do(outReq)
			if dErr != nil {
				http.Error(w, dErr.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			for k, vs := range resp.Header {
				for _, v := range vs {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		}),
	}
	go func() { _ = cp.srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = cp.srv.Close()
		_ = ln.Close()
	})
	return cp
}

func (c *t5CaptureCredProxy) Port() int {
	return c.ln.Addr().(*net.TCPAddr).Port
}

func (c *t5CaptureCredProxy) Reset() {
	c.mu.Lock()
	c.hits = 0
	c.authHeaders = nil
	c.passwords = nil
	c.mu.Unlock()
}

func (c *t5CaptureCredProxy) AssertHitsAndNoSecret(t *testing.T, secret string) {
	t.Helper()
	c.mu.Lock()
	hits := c.hits
	auths := append([]string(nil), c.authHeaders...)
	pws := append([]string(nil), c.passwords...)
	c.mu.Unlock()
	if hits == 0 {
		t.Fatalf("expected capture proxy to receive at least 1 request, got 0")
	}
	for _, a := range auths {
		if strings.Contains(a, secret) {
			t.Fatalf("raw secret leaked in Proxy-Authorization header %q", a)
		}
	}
	for _, pw := range pws {
		if pw == secret || strings.Contains(pw, secret) {
			t.Fatalf("old proxy secret %q leaked to new upstream proxy (got password %q)", secret, pw)
		}
	}
}

type t5CaptureSOCKS5Proxy struct {
	ln        net.Listener
	mu        sync.Mutex
	hits      int
	passwords []string
	wg        sync.WaitGroup
}

func startT5CaptureSOCKS5Proxy(t *testing.T) *t5CaptureSOCKS5Proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen capture SOCKS5 proxy: %v", err)
	}
	sp := &t5CaptureSOCKS5Proxy{ln: ln}
	sp.wg.Add(1)
	go func() {
		defer sp.wg.Done()
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			sp.wg.Add(1)
			go func(conn net.Conn) {
				defer sp.wg.Done()
				defer conn.Close()
				sp.handle(conn)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		sp.wg.Wait()
	})
	return sp
}

func (s *t5CaptureSOCKS5Proxy) handle(conn net.Conn) {
	br := bufio.NewReader(conn)
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	hasUserPass := false
	for _, m := range methods {
		if m == 0x02 {
			hasUserPass = true
			break
		}
	}
	if hasUserPass {
		if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		var authVer [1]byte
		if _, err := io.ReadFull(br, authVer[:]); err != nil {
			return
		}
		uLen, err := br.ReadByte()
		if err != nil {
			return
		}
		uBuf := make([]byte, int(uLen))
		if _, err := io.ReadFull(br, uBuf); err != nil {
			return
		}
		pLen, err := br.ReadByte()
		if err != nil {
			return
		}
		pBuf := make([]byte, int(pLen))
		if _, err := io.ReadFull(br, pBuf); err != nil {
			return
		}
		s.mu.Lock()
		s.passwords = append(s.passwords, string(pBuf))
		s.mu.Unlock()
		if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil || reqHdr[1] != 0x01 {
		return
	}
	var host string
	switch reqHdr[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		dl, err := br.ReadByte()
		if err != nil {
			return
		}
		db := make([]byte, int(dl))
		if _, err := io.ReadFull(br, db); err != nil {
			return
		}
		host = string(db)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(br, pb[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb[:])
	dialAddr := rewriteTargetHost(net.JoinHostPort(host, strconv.Itoa(int(port))), nil)
	dst, err := net.DialTimeout("tcp", dialAddr, 5*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer dst.Close()
	s.mu.Lock()
	s.hits++
	s.mu.Unlock()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(dst, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, dst); done <- struct{}{} }()
	<-done
}

func (s *t5CaptureSOCKS5Proxy) Port() int {
	return s.ln.Addr().(*net.TCPAddr).Port
}

func (s *t5CaptureSOCKS5Proxy) AssertHitsAndNoSecret(t *testing.T, secret string) {
	t.Helper()
	s.mu.Lock()
	hits := s.hits
	pws := append([]string(nil), s.passwords...)
	s.mu.Unlock()
	if hits == 0 {
		t.Fatalf("expected capture SOCKS5 proxy to receive at least 1 connection, got 0")
	}
	for _, pw := range pws {
		if pw == secret || strings.Contains(pw, secret) {
			t.Fatalf("old proxy secret %q leaked to SOCKS5 proxy (got password %q)", secret, pw)
		}
	}
}

func TestT5_E2E_08_CrossHostUpstreamChangeNeverLeaksOldPassword(t *testing.T) {
	sb := NewFullSandbox(t)
	pki := NewTestPKI(t)
	target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
	mockOAuth := startT5MockOAuthServer(t, "t5-r6-at", "1//t5-r6-new-rt", "r6-e2e@example.test", 0)

	const oldGlobalSecret = "OLD-GLOBAL-SECRET-R6"
	const oldProfSecret = "OLD-PROF-SECRET-R6"
	oldGlobalProxy := NewMockHTTPProxy(t, HTTPProxyOptions{
		RequireAuth: true,
		Username:    "global-u",
		Password:    oldGlobalSecret,
	})
	oldGlobalProxyPort2 := NewMockHTTPProxy(t, HTTPProxyOptions{
		RequireAuth: true,
		Username:    "global-u",
		Password:    oldGlobalSecret,
	})
	oldProfProxy := NewMockHTTPProxy(t, HTTPProxyOptions{
		RequireAuth: true,
		Username:    "prof-u",
		Password:    oldProfSecret,
	})

	capLocalHTTP := startT5CaptureHTTPProxy(t, "127.0.0.1:0")
	capV6HTTP := startT5CaptureHTTPProxy(t, "[::1]:0")
	capS5 := startT5CaptureSOCKS5Proxy(t)

	sh := StartServe(t, sb, []string{
		"AGY_PROXY_OAUTH_CLIENT_ID=123456789012-t5mockclientidabcdefghijklmnopqr.apps.googleusercontent.com",
		"AGY_PROXY_OAUTH_CLIENT_SECRET=t5-mock-client-secret-not-real",
		"AGY_PROXY_OAUTH_AUTH_URL=" + mockOAuth.URL + "/auth",
		"AGY_PROXY_OAUTH_TOKEN_URL=" + mockOAuth.URL + "/token",
		"AGY_PROXY_OAUTH_USERINFO_URL=" + mockOAuth.URL + "/userinfo",
	}, ServeOptions{NoRegistry: true})

	newNoKeepAliveProxiedClient := func(addr string) *http.Client {
		u, _ := url.Parse("http://" + addr)
		return &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(u),
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{RootCAs: pki.CertPool()},
			},
			Timeout: 5 * time.Second,
		}
	}

	// --- 1. POST /api/v1/config：同主机改端口兼容 vs 跨主机/跨协议绝不回填旧密码 ---
	if c, b := sh.Client.SetConfig(t, map[string]any{
		"listen_addr": sh.Ready.ListenAddr,
		"upstream": map[string]any{
			"type":     "http",
			"host":     "127.0.0.1",
			"port":     oldGlobalProxy.Port(),
			"username": "global-u",
			"password": oldGlobalSecret,
		},
	}); c != http.StatusOK {
		t.Fatalf("SetConfig old global proxy failed: %d %s", c, string(b))
	}

	// 同协议同主机改端口带 password_set=true 必须保持可用
	if c, b := sh.Client.SetConfig(t, map[string]any{
		"listen_addr": sh.Ready.ListenAddr,
		"upstream": map[string]any{
			"type":         "http",
			"host":         "127.0.0.1",
			"port":         oldGlobalProxyPort2.Port(),
			"username":     "global-u",
			"password":     "",
			"password_set": true,
		},
	}); c != http.StatusOK {
		t.Fatalf("SetConfig same-host port change failed: %d %s", c, string(b))
	}
	if resp, err := newNoKeepAliveProxiedClient(sh.Ready.ListenAddr).Get(target.URLForProxy("/r6-same-host")); err != nil {
		t.Fatalf("same-host port change tunnel failed: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("unexpected status on same-host port change: %d", resp.StatusCode)
		}
	}
	if oldGlobalProxyPort2.AuthSuccessCount() < 1 {
		t.Fatalf("expected oldGlobalProxyPort2 auth success after same-host port change")
	}

	// 更换 Host（127.0.0.1 -> localhost）带 password_set=true，新 HTTP 代理绝不可收到 oldGlobalSecret
	capLocalHTTP.Reset()
	if c, b := sh.Client.SetConfig(t, map[string]any{
		"listen_addr": sh.Ready.ListenAddr,
		"upstream": map[string]any{
			"type":         "http",
			"host":         "localhost",
			"port":         capLocalHTTP.Port(),
			"username":     "global-u",
			"password":     "",
			"password_set": true,
		},
	}); c != http.StatusOK {
		t.Fatalf("SetConfig cross-host failed: %d %s", c, string(b))
	}
	if resp, err := newNoKeepAliveProxiedClient(sh.Ready.ListenAddr).Get(target.URLForProxy("/r6-diff-host")); err != nil {
		t.Fatalf("cross-host tunnel failed: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("unexpected status on cross-host: %d", resp.StatusCode)
		}
	}
	capLocalHTTP.AssertHitsAndNoSecret(t, oldGlobalSecret)

	// 重设旧密码后更换协议（http -> socks5），新 SOCKS5 代理绝不可收到 oldGlobalSecret
	if c, b := sh.Client.SetConfig(t, map[string]any{
		"listen_addr": sh.Ready.ListenAddr,
		"upstream": map[string]any{
			"type":     "http",
			"host":     "127.0.0.1",
			"port":     oldGlobalProxy.Port(),
			"username": "global-u",
			"password": oldGlobalSecret,
		},
	}); c != http.StatusOK {
		t.Fatalf("re-seed global config failed: %d %s", c, string(b))
	}
	if c, b := sh.Client.SetConfig(t, map[string]any{
		"listen_addr": sh.Ready.ListenAddr,
		"upstream": map[string]any{
			"type":         "socks5",
			"host":         "127.0.0.1",
			"port":         capS5.Port(),
			"username":     "global-u",
			"password":     "",
			"password_set": true,
		},
	}); c != http.StatusOK {
		t.Fatalf("SetConfig cross-type failed: %d %s", c, string(b))
	}
	if resp, err := newNoKeepAliveProxiedClient(sh.Ready.ListenAddr).Get(target.URLForProxy("/r6-diff-type")); err != nil {
		t.Fatalf("cross-type socks5 tunnel failed: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("unexpected status on cross-type: %d", resp.StatusCode)
		}
	}
	capS5.AssertHitsAndNoSecret(t, oldGlobalSecret)

	// --- 2. PUT /api/v1/profiles/{id}：跨主机更换绝不回填旧密码 ---
	if c, _, raw := sh.Client.CreateProfile(t, map[string]any{
		"id":            "t5-r6-prof",
		"name":          "T5-R6-Prof",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type":     "http",
			"host":     "127.0.0.1",
			"port":     oldProfProxy.Port(),
			"username": "prof-u",
			"password": oldProfSecret,
		},
	}); c != http.StatusOK && c != http.StatusCreated {
		t.Fatalf("CreateProfile t5-r6-prof failed: %d %s", c, string(raw))
	}

	capV6HTTP.Reset()
	if c, raw, _ := sh.Client.Do(t, http.MethodPut, "/api/v1/profiles/t5-r6-prof", map[string]any{
		"id":            "t5-r6-prof",
		"name":          "T5-R6-Prof-Switched",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type":         "http",
			"host":         "[::1]",
			"port":         capV6HTTP.Port(),
			"username":     "prof-u",
			"password":     "",
			"password_set": true,
		},
	}); c != http.StatusOK {
		t.Fatalf("PUT profile cross-host failed: %d %s", c, string(raw))
	}
	lCode, lDTO, lRaw := sh.Client.Launch(t, map[string]any{
		"target_id":  "agy",
		"profile_id": "t5-r6-prof",
		"wait":       false,
		"args":       []string{"--sleep", "15s"},
	})
	if lCode != http.StatusOK || lDTO.ListenAddr == "" || lDTO.PID <= 0 {
		t.Fatalf("launch switched profile failed: %d %s", lCode, string(lRaw))
	}
	profClient1 := t5ProxiedHTTPClient(lDTO.ListenAddr, pki, 5*time.Second)
	if resp, err := profClient1.Get(target.URLForProxy("/r6-put-prof")); err != nil {
		killProcessTree(lDTO.PID)
		t.Fatalf("HTTPS via PUT-switched profile gateway failed: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			killProcessTree(lDTO.PID)
			t.Fatalf("unexpected status via PUT-switched profile: %d", resp.StatusCode)
		}
	}
	capV6HTTP.AssertHitsAndNoSecret(t, oldProfSecret)
	killProcessTree(lDTO.PID)

	// --- 3. /api/v1/accounts/import/token 重授权切换主机（R6-1 黑盒实证） ---
	// 先恢复旧档案带密码绑定 oldProfProxy
	if c, raw, _ := sh.Client.Do(t, http.MethodPut, "/api/v1/profiles/t5-r6-prof", map[string]any{
		"id":            "t5-r6-prof",
		"name":          "T5-R6-Prof",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type":     "http",
			"host":     "127.0.0.1",
			"port":     oldProfProxy.Port(),
			"username": "prof-u",
			"password": oldProfSecret,
		},
	}); c != http.StatusOK {
		t.Fatalf("re-seed profile old secret failed: %d %s", c, string(raw))
	}

	capV6HTTP.Reset()
	if c, raw, _ := sh.Client.Do(t, http.MethodPost, "/api/v1/accounts/import/token", map[string]any{
		"target_profile_id": "t5-r6-prof",
		"raw_input":         "1//t5-r6-reauth-token",
		"upstream_mode":     "custom",
		"verify_online":     true,
		"custom_upstream": map[string]any{
			"type":         "http",
			"host":         "[::1]",
			"port":         capV6HTTP.Port(),
			"username":     "prof-u",
			"password":     "",
			"password_set": true,
		},
	}); c != http.StatusOK {
		t.Fatalf("import/token switch host failed: %d %s", c, string(raw))
	} else if strings.Contains(string(raw), oldProfSecret) || strings.Contains(string(raw), "1//t5-r6-reauth-token") {
		t.Fatalf("sensitive credential leaked in import/token response: %s", string(raw))
	}
	capV6HTTP.AssertHitsAndNoSecret(t, oldProfSecret)

	// 验证持久化后的专属网关（经运行中/重拉起 Profile 转发）同样绝不发旧密码
	capV6HTTP.Reset()
	lCode2, lDTO2, lRaw2 := sh.Client.Launch(t, map[string]any{
		"target_id":  "agy",
		"profile_id": "t5-r6-prof",
		"wait":       false,
		"args":       []string{"--sleep", "15s"},
	})
	if lCode2 != http.StatusOK || lDTO2.ListenAddr == "" || lDTO2.PID <= 0 {
		t.Fatalf("launch after import/token failed: %d %s", lCode2, string(lRaw2))
	}
	defer killProcessTree(lDTO2.PID)
	profClient2 := t5ProxiedHTTPClient(lDTO2.ListenAddr, pki, 5*time.Second)
	if resp, err := profClient2.Get(target.URLForProxy("/r6-after-import-token")); err != nil {
		t.Fatalf("HTTPS via post-import/token profile gateway failed: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("unexpected status via post-import/token profile: %d", resp.StatusCode)
		}
	}
	capV6HTTP.AssertHitsAndNoSecret(t, oldProfSecret)

	// 检查落盘 config.json 与 profiles.json 绝不含旧密码
	if cfgRaw, err := os.ReadFile(filepath.Join(sb.ConfigDir, "config.json")); err == nil && strings.Contains(string(cfgRaw), oldGlobalSecret) {
		t.Fatalf("old global secret persisted in config.json")
	}
	if profRaw, err := os.ReadFile(filepath.Join(sb.ConfigDir, "profiles.json")); err == nil && strings.Contains(string(profRaw), oldProfSecret) {
		t.Fatalf("old profile secret persisted in profiles.json")
	}
	_ = textproto.MIMEHeader{}
}
