package accountauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

func makeTestJWT(email string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	plBytes, _ := json.Marshal(map[string]any{"email": email, "sub": "12345"})
	pl := base64.RawURLEncoding.EncodeToString(plBytes)
	return hdr + "." + pl + ".sig"
}

// startMockHTTPForwardProxy 启动仅记录请求并转发至 HTTP 目标的极简测试正向代理，用于断言认证请求绝不直连。
func startMockHTTPForwardProxy(t *testing.T) (addr string, hits *atomic.Int32, closeFn func()) {
	t.Helper()
	var count atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.Method == http.MethodConnect {
			dst, err := net.DialTimeout("tcp", r.Host, 3*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = dst.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
			conn, buf, err := hj.Hijack()
			if err != nil {
				_ = dst.Close()
				return
			}
			if buf.Reader.Buffered() > 0 {
				buffered, _ := buf.Peek(buf.Reader.Buffered())
				_, _ = dst.Write(buffered)
			}
			go func() { _, _ = io.Copy(dst, conn); _ = dst.Close() }()
			go func() { _, _ = io.Copy(conn, dst); _ = conn.Close() }()
			return
		}
		targetURL := r.RequestURI
		if !strings.HasPrefix(targetURL, "http") {
			targetURL = "http://" + r.Host + r.RequestURI
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req.Header = r.Header.Clone()
		hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
		resp, err := hc.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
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
	}))
	u, _ := url.Parse(srv.URL)
	return u.Host, &count, srv.Close
}

// buildSyntheticPE64 构造包含 .text 与 .rdata 的最小 64 位 PE 文件，用于验证多组 OAuth Client 的精确成对提取。
func buildSyntheticPE64(t *testing.T, rdata []byte, text []byte) string {
	t.Helper()
	const (
		imageBase   = uint64(0x140000000)
		textRVA     = uint32(0x1000)
		rdataRVA    = uint32(0x2000)
		fileAlign   = 0x200
		textFileOff = 0x200
	)
	padAlign := func(n, align int) int {
		if n == 0 {
			return align
		}
		return ((n + align - 1) / align) * align
	}
	textRawLen := padAlign(len(text), fileAlign)
	rdataFileOff := textFileOff + textRawLen
	rdataRawLen := padAlign(len(rdata), fileAlign)
	totalSize := rdataFileOff + rdataRawLen

	buf := make([]byte, totalSize)
	// DOS Header
	buf[0], buf[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], 0x80)

	// PE Signature + FileHeader (20B) + OptionalHeader64 (240B)
	peOff := 0x80
	copy(buf[peOff:], []byte{'P', 'E', 0, 0})
	fhOff := peOff + 4
	binary.LittleEndian.PutUint16(buf[fhOff:], 0x8664)    // Machine: AMD64
	binary.LittleEndian.PutUint16(buf[fhOff+2:], 2)       // NumberOfSections
	binary.LittleEndian.PutUint16(buf[fhOff+16:], 240)    // SizeOfOptionalHeader
	binary.LittleEndian.PutUint16(buf[fhOff+18:], 0x0022) // Characteristics

	ohOff := fhOff + 20
	binary.LittleEndian.PutUint16(buf[ohOff:], 0x020b)       // Magic: PE32+
	binary.LittleEndian.PutUint64(buf[ohOff+24:], imageBase) // ImageBase
	binary.LittleEndian.PutUint32(buf[ohOff+32:], 0x1000)    // SectionAlignment
	binary.LittleEndian.PutUint32(buf[ohOff+36:], fileAlign) // FileAlignment
	binary.LittleEndian.PutUint32(buf[ohOff+56:], 0x10000)   // SizeOfImage
	binary.LittleEndian.PutUint32(buf[ohOff+60:], 0x200)     // SizeOfHeaders
	binary.LittleEndian.PutUint32(buf[ohOff+108:], 16)       // NumberOfRvaAndSizes

	shOff := ohOff + 240
	// Section 1: .text
	copy(buf[shOff:], []byte(".text"))
	binary.LittleEndian.PutUint32(buf[shOff+8:], uint32(len(text)))
	binary.LittleEndian.PutUint32(buf[shOff+12:], textRVA)
	binary.LittleEndian.PutUint32(buf[shOff+16:], uint32(textRawLen))
	binary.LittleEndian.PutUint32(buf[shOff+20:], textFileOff)
	binary.LittleEndian.PutUint32(buf[shOff+36:], 0x60000020)

	// Section 2: .rdata
	sh2 := shOff + 40
	copy(buf[sh2:], []byte(".rdata"))
	binary.LittleEndian.PutUint32(buf[sh2+8:], uint32(len(rdata)))
	binary.LittleEndian.PutUint32(buf[sh2+12:], rdataRVA)
	binary.LittleEndian.PutUint32(buf[sh2+16:], uint32(rdataRawLen))
	binary.LittleEndian.PutUint32(buf[sh2+20:], uint32(rdataFileOff))
	binary.LittleEndian.PutUint32(buf[sh2+36:], 0x40000040)

	copy(buf[textFileOff:], text)
	copy(buf[rdataFileOff:], rdata)

	p := filepath.Join(t.TempDir(), "mock-agy.exe")
	if err := os.WriteFile(p, buf, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func appendLEA(code []byte, textBaseVA uint64, targetVA uint64) []byte {
	nextRIP := textBaseVA + uint64(len(code)+7)
	disp := int32(int64(targetVA) - int64(nextRIP))
	var insn [7]byte
	insn[0] = 0x48
	insn[1] = 0x8d
	insn[2] = 0x05 // RAX, [RIP+disp32]
	binary.LittleEndian.PutUint32(insn[3:7], uint32(disp))
	return append(code, insn[:]...)
}

func TestResolveOAuthClient_EnvAndSyntheticPE(t *testing.T) {
	// 1. 环境变量优先
	t.Setenv(EnvOAuthClientID, "111111111111-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.apps.googleusercontent.com")
	t.Setenv(EnvOAuthClientSecret, "mock-env-secret")
	cfgEnv, err := ResolveOAuthClient(context.Background(), config.DefaultConfig(), ClientResolveOptions{NoRegistry: true})
	if err != nil {
		t.Fatalf("ResolveOAuthClient env failed: %v", err)
	}
	if cfgEnv.Source != "env" || cfgEnv.ClientSecret != "mock-env-secret" {
		t.Fatalf("unexpected env client config: %+v", cfgEnv)
	}

	// 清空环境变量以测试合成 PE 二进制提取
	t.Setenv(EnvOAuthClientID, "")
	t.Setenv(EnvOAuthClientSecret, "")

	entCID := "100000000001-enterprise0000000000000000000001.apps.googleusercontent.com"
	entSEC := "GOCSPX" + "-" + strings.Repeat("E", 28)
	consCID := "200000000002-consumer000000000000000000000002.apps.googleusercontent.com"
	consSEC := "GOCSPX" + "-" + strings.Repeat("C", 28)
	mcpCID := "300000000003-mcpclient00000000000000000000003.apps.googleusercontent.com"
	mcpSEC := "GOCSPX" + "-" + strings.Repeat("M", 28)

	var rdata bytes.Buffer
	const rdataBaseVA = uint64(0x140002000)
	const textBaseVA = uint64(0x140001000)

	writeStr := func(s string) uint64 {
		va := rdataBaseVA + uint64(rdata.Len())
		rdata.WriteString(s)
		rdata.WriteByte(0)
		return va
	}

	entCIDVA := writeStr(entCID)
	entSECVA := writeStr(entSEC)
	entLabelVA := writeStr("enterpriseFlowBase")
	consCIDVA := writeStr(consCID)
	consSECVA := writeStr(consSEC)
	aicodeVA := writeStr(RequiredAICodeScope)
	mcpCIDVA := writeStr(mcpCID)
	mcpSECVA := writeStr(mcpSEC)
	mcpLabelVA := writeStr("cortex/utils/mcp")

	// .text 构造三个间隔 >4KB 的代码块，分别引用 Enterprise / Consumer(+aicode) / MCP
	var text []byte
	text = appendLEA(text, textBaseVA, entLabelVA)
	text = appendLEA(text, textBaseVA, entCIDVA)
	text = appendLEA(text, textBaseVA, entSECVA)
	text = append(text, make([]byte, 5000)...) // 隔离窗口

	text = appendLEA(text, textBaseVA, aicodeVA)
	text = appendLEA(text, textBaseVA, consCIDVA)
	text = appendLEA(text, textBaseVA, consSECVA)
	text = append(text, make([]byte, 5000)...)

	text = appendLEA(text, textBaseVA, mcpLabelVA)
	text = appendLEA(text, textBaseVA, mcpCIDVA)
	text = appendLEA(text, textBaseVA, mcpSECVA)

	pePath := buildSyntheticPE64(t, rdata.Bytes(), text)
	resolved, err := ResolveOAuthClient(context.Background(), nil, ClientResolveOptions{
		BinaryPaths: []string{pePath},
		NoRegistry:  true,
	})
	if err != nil {
		t.Fatalf("ResolveOAuthClient synthetic PE failed: %v", err)
	}
	if resolved.ClientID != consCID || resolved.ClientSecret != consSEC {
		t.Fatalf("expected consumer pair (%s, %s), got (%s, %s) from %s", consCID, consSEC, resolved.ClientID, resolved.ClientSecret, resolved.Source)
	}
}

func TestOAuthFlowManager_ProxyEnforcedCallbackAndManualFallback(t *testing.T) {
	proxyAddr, proxyHits, closeProxy := startMockHTTPForwardProxy(t)
	defer closeProxy()

	var tokenScope atomic.Value
	tokenScope.Store(strings.Join(StandardScopes, " "))

	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = r.ParseForm()
			if r.FormValue("grant_type") == "authorization_code" && r.FormValue("code") == "valid-code" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "mock-at-123",
					"token_type":    "Bearer",
					"refresh_token": "1//mock-rt-123",
					"expires_in":    3600,
					"scope":         tokenScope.Load().(string),
					"id_token":      makeTestJWT("oauth-user@example.com"),
				})
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "oauth-user@example.com"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOAuth.Close()

	mgr := NewOAuthFlowManager(OAuthEndpoints{
		AuthURL:     mockOAuth.URL + "/auth",
		TokenURL:    mockOAuth.URL + "/token",
		UserInfoURL: mockOAuth.URL + "/userinfo",
	})
	clientCfg := OAuthClientConfig{ClientID: "test-cid", ClientSecret: "test-sec"}

	// 1. 代理为空必须立即报错
	if _, err := mgr.Prepare(context.Background(), PrepareOAuthOptions{Client: clientCfg, ProxyAddr: ""}); err == nil {
		t.Fatalf("expected error when proxy address is empty")
	}

	// 2. 正常 Prepare + 校验 URL 参数 + 自动回调
	prep, err := mgr.Prepare(context.Background(), PrepareOAuthOptions{
		Client:    clientCfg,
		ProxyAddr: proxyAddr,
	})
	if err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	u, err := url.Parse(prep.AuthURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("access_type") != "offline" || q.Get("prompt") != "consent" || q.Get("include_granted_scopes") != "true" {
		t.Fatalf("auth URL missing standard parameters: %s", prep.AuthURL)
	}
	if !strings.Contains(q.Get("scope"), RequiredAICodeScope) {
		t.Fatalf("auth URL missing aicode scope: %s", q.Get("scope"))
	}
	state := q.Get("state")

	// 错误 state 应返回 400
	hcDirect := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
	badResp, err := hcDirect.Get(prep.RedirectURI + "?code=valid-code&state=wrong-state")
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad state, got %d", badResp.StatusCode)
	}

	// 正确回调应完成换票并经过 mock 代理
	okResp, err := hcDirect.Get(prep.RedirectURI + "?code=valid-code&state=" + url.QueryEscape(state))
	if err != nil {
		t.Fatal(err)
	}
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid callback, got %d", okResp.StatusCode)
	}

	deadline := time.Now().Add(4 * time.Second)
	var st *OAuthFlowStatus
	for time.Now().Before(deadline) {
		st, err = mgr.Status(prep.FlowID)
		if err == nil && st.Status == OAuthStatusCompleted {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if st == nil || st.Status != OAuthStatusCompleted || st.Meta == nil || st.Meta.Email != "oauth-user@example.com" {
		t.Fatalf("expected completed oauth flow with email, got %+v (err=%v)", st, err)
	}
	if proxyHits.Load() == 0 {
		t.Fatalf("OAuth exchange bypassed configured proxy!")
	}
	tok, meta, ok := mgr.ConsumeCompletedToken(prep.FlowID)
	if !ok || tok.Token.RefreshToken != "1//mock-rt-123" || meta.Email != "oauth-user@example.com" {
		t.Fatalf("ConsumeCompletedToken failed: ok=%v tok=%+v meta=%+v", ok, tok, meta)
	}

	// 3. 手动回调兜底 + 缺失 aicode scope 告警
	tokenScope.Store("openid https://www.googleapis.com/auth/userinfo.email")
	prep2, err := mgr.Prepare(context.Background(), PrepareOAuthOptions{
		Client:    clientCfg,
		ProxyAddr: proxyAddr,
	})
	if err != nil {
		t.Fatal(err)
	}
	u2, _ := url.Parse(prep2.AuthURL)
	state2 := u2.Query().Get("state")

	res2, err := mgr.SubmitManualCallback(context.Background(), prep2.FlowID, "/oauth-callback?code=valid-code&state="+url.QueryEscape(state2))
	if err != nil {
		t.Fatalf("SubmitManualCallback failed: %v", err)
	}
	if res2.Meta.ScopeWarning == "" {
		t.Fatalf("expected ScopeWarning when aicode scope is missing")
	}

	// 4. 代理不可达时绝不静默直连
	closeProxy()
	if _, _, err := ExchangeAuthCode(context.Background(), OAuthEndpoints{
		TokenURL: mockOAuth.URL + "/token",
	}, clientCfg, "valid-code", "http://localhost:1234/oauth-callback", proxyAddr); err == nil {
		t.Fatalf("expected error when proxy is down, must not fall back to direct")
	}
}

func TestSandboxTokensAndLocalImport(t *testing.T) {
	hostHome := t.TempDir()
	profileHome := t.TempDir()

	idTok := makeTestJWT("local-user@example.com")
	srcToken := &SandboxTokenFile{
		Token: SandboxOAuthToken{
			AccessToken:  "at-local",
			TokenType:    "Bearer",
			RefreshToken: "1//rt-local",
			Expiry:       time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		},
		AuthMethod: "consumer",
		IDToken:    idTok,
	}
	if err := WriteSandboxTokens(hostHome, srcToken); err != nil {
		t.Fatalf("WriteSandboxTokens host failed: %v", err)
	}

	sources, err := ProbeLocalSources(context.Background(), hostHome)
	if err != nil {
		t.Fatalf("ProbeLocalSources failed: %v", err)
	}
	var foundJetski, foundCLI bool
	for _, s := range sources {
		if s.SourceID == LocalSourceJetski && s.Available && s.AccountEmail == "local-user@example.com" {
			foundJetski = true
		}
		if s.SourceID == LocalSourceCLI && s.Available && s.AccountEmail == "local-user@example.com" {
			foundCLI = true
		}
	}
	if !foundJetski || !foundCLI {
		t.Fatalf("expected both local file sources available with decoded email, got %+v", sources)
	}

	extracted, meta, err := ExtractLocalSource(context.Background(), LocalSourceJetski, hostHome, "", nil, OAuthEndpoints{})
	if err != nil {
		t.Fatalf("ExtractLocalSource failed: %v", err)
	}
	if err := WriteSandboxTokens(profileHome, extracted); err != nil {
		t.Fatalf("WriteSandboxTokens profile failed: %v", err)
	}
	if meta.Email != "local-user@example.com" || !HasSandboxCredentials(profileHome) {
		t.Fatalf("unexpected meta or missing sandbox creds: %+v", meta)
	}
	gotEmail, hasCreds := ReadSandboxMeta(profileHome)
	if !hasCreds || gotEmail != "local-user@example.com" {
		t.Fatalf("ReadSandboxMeta mismatch: %q %v", gotEmail, hasCreds)
	}
}

func TestTokenImport_RejectsBatchFormatAndThrottlesViaProxy(t *testing.T) {
	// 1. 严格拒绝 ---- 批号格式
	if _, err := ParseTokenInputs("acc@example.com----pass123----1//abc"); err == nil {
		t.Fatalf("expected ---- delimiter to be rejected")
	}

	// 2. 拒绝超额批导 (>20)
	var many []string
	for i := 0; i < MaxBatchTokenLines+2; i++ {
		many = append(many, "1//refresh-item-"+string(rune('a'+i)))
	}
	if _, err := ParseTokenInputs(strings.Join(many, "\n")); err == nil {
		t.Fatalf("expected >%d lines to be rejected", MaxBatchTokenLines)
	}

	// 3. 解析驼峰/嵌套 JSON
	jsonInputs, err := ParseTokenInputs(`[{"token":{"refresh_token":"1//rt-nested"},"idToken":"` + makeTestJWT("j1@example.com") + `"},{"refreshToken":"1//rt-camel"}]`)
	if err != nil || len(jsonInputs) != 2 {
		t.Fatalf("ParseTokenInputs JSON failed: len=%d err=%v", len(jsonInputs), err)
	}
	if jsonInputs[0].Email != "j1@example.com" || !jsonInputs[0].NeedsOnline {
		t.Fatalf("unexpected first json item: %+v", jsonInputs[0])
	}

	// 4. 串行限速 (>=300ms) + 强制代理刷新
	proxyAddr, proxyHits, closeProxy := startMockHTTPForwardProxy(t)
	defer closeProxy()

	var mu sync.Mutex
	var reqTimes []time.Time
	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			mu.Lock()
			reqTimes = append(reqTimes, time.Now())
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "at-ref",
				"token_type":    "Bearer",
				"refresh_token": "1//rt-out",
				"expires_in":    3600,
				"scope":         strings.Join(StandardScopes, " "),
				"id_token":      makeTestJWT("batch@example.com"),
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockOAuth.Close()

	parsed, err := ParseTokenInputs("1//batch-1\n1//batch-2\n1//batch-1\n")
	if err != nil || len(parsed) != 2 {
		t.Fatalf("expected 2 deduped lines, got %d err=%v", len(parsed), err)
	}
	results, err := ImportParsedTokens(context.Background(), parsed, TokenImportOptions{
		ProxyAddr:   proxyAddr,
		Client:      &OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"},
		Endpoints:   OAuthEndpoints{TokenURL: mockOAuth.URL + "/token", UserInfoURL: mockOAuth.URL + "/userinfo"},
		MinInterval: 300 * time.Millisecond,
	})
	if err != nil || len(results) != 2 {
		t.Fatalf("ImportParsedTokens failed: %v", err)
	}
	for _, r := range results {
		if r.Error != "" || r.Meta.Email != "batch@example.com" {
			t.Fatalf("unexpected import item result: %+v", r)
		}
	}
	if proxyHits.Load() < 2 {
		t.Fatalf("expected all token refreshes to go through proxy, hits=%d", proxyHits.Load())
	}
	if len(reqTimes) != 2 || reqTimes[1].Sub(reqTimes[0]) < 270*time.Millisecond {
		t.Fatalf("expected >=300ms serial throttling between token requests, got %v", reqTimes)
	}
}

func TestOAuthFlow_ErrorCallbackFastReturnAndEmptyScopeWarning(t *testing.T) {
	proxyAddr, _, closeProxy := startMockHTTPForwardProxy(t)
	defer closeProxy()

	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "at-empty-scope",
				"token_type":    "Bearer",
				"refresh_token": "1//rt-empty-scope",
				"expires_in":    3600,
				"scope":         "",
				"id_token":      makeTestJWT("empty-scope@example.com"),
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockOAuth.Close()

	// 1. ?error=access_denied 必须在 < 500ms 内返回 HTTP 400 并关闭监听端口
	mgr := NewOAuthFlowManager(OAuthEndpoints{
		AuthURL:     mockOAuth.URL + "/auth",
		TokenURL:    mockOAuth.URL + "/token",
		UserInfoURL: mockOAuth.URL + "/userinfo",
	})
	prep, err := mgr.Prepare(context.Background(), PrepareOAuthOptions{
		Client:    OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"},
		ProxyAddr: proxyAddr,
	})
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
	start := time.Now()
	resp, err := hc.Get(prep.RedirectURI + "?error=access_denied")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("GET error callback failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on error callback, got %d", resp.StatusCode)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("error callback blocked too long: %v (expected < 500ms)", elapsed)
	}
	st, err := mgr.Status(prep.FlowID)
	if err != nil || st.Status != OAuthStatusFailed {
		t.Fatalf("expected status=failed, got %+v err=%v", st, err)
	}
	// 等待后台 goroutine 完成监听关闭
	uCB, _ := url.Parse(prep.RedirectURI)
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		c, dialErr := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", uCB.Port()), 50*time.Millisecond)
		if dialErr != nil {
			break
		}
		_ = c.Close()
		time.Sleep(15 * time.Millisecond)
	}
	if c, dialErr := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", uCB.Port()), 50*time.Millisecond); dialErr == nil {
		_ = c.Close()
		t.Fatalf("callback listener port %s remained open after error callback", uCB.Port())
	}

	// 2. checkScopeWarning("") 与空 scope 换票/刷新提示（不阻断落盘）
	if w := checkScopeWarning(""); w == "" {
		t.Fatalf("expected non-empty warning when scope is empty")
	}
	tf, warn, err := ExchangeAuthCode(context.Background(), OAuthEndpoints{
		TokenURL: mockOAuth.URL + "/token",
	}, OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"}, "c1", "http://localhost:1234/oauth-callback", proxyAddr)
	if err != nil || tf == nil || tf.Token.RefreshToken != "1//rt-empty-scope" {
		t.Fatalf("ExchangeAuthCode with empty scope should still succeed: tf=%+v err=%v", tf, err)
	}
	if warn == "" {
		t.Fatalf("expected non-empty ScopeWarning on empty scope response")
	}
	tf2, warn2, err := RefreshAccessToken(context.Background(), OAuthEndpoints{
		TokenURL: mockOAuth.URL + "/token",
	}, OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"}, "1//rt-empty-scope", proxyAddr)
	if err != nil || tf2 == nil || warn2 == "" {
		t.Fatalf("RefreshAccessToken empty scope expected success+warning, got warn=%q err=%v", warn2, err)
	}
}

func startMockSOCKS5AuthProxy(t *testing.T, wantUser, wantPass string) (addr string, hits *atomic.Int32, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var count atomic.Int32
	done := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				select {
				case <-done:
					return
				default:
					return
				}
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				// 1. Greeting: VER(1) NMETHODS(1) METHODS(...)
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				hasUserPass := false
				for _, m := range methods {
					if m == 0x02 {
						hasUserPass = true
						break
					}
				}
				if !hasUserPass {
					_, _ = conn.Write([]byte{0x05, 0xff})
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x02})

				// 2. RFC 1929 Username/Password subnegotiation
				var uHdr [2]byte
				if _, err := io.ReadFull(conn, uHdr[:]); err != nil || uHdr[0] != 0x01 {
					return
				}
				uBuf := make([]byte, uHdr[1])
				if _, err := io.ReadFull(conn, uBuf); err != nil {
					return
				}
				var pLen [1]byte
				if _, err := io.ReadFull(conn, pLen[:]); err != nil {
					return
				}
				pBuf := make([]byte, pLen[0])
				if _, err := io.ReadFull(conn, pBuf); err != nil {
					return
				}
				if string(uBuf) != wantUser || string(pBuf) != wantPass {
					_, _ = conn.Write([]byte{0x01, 0x01})
					return
				}
				_, _ = conn.Write([]byte{0x01, 0x00})

				// 3. CONNECT request
				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
					return
				}
				var targetHost string
				switch reqHdr[3] {
				case 0x01:
					var ip4 [4]byte
					if _, err := io.ReadFull(conn, ip4[:]); err != nil {
						return
					}
					targetHost = net.IP(ip4[:]).String()
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(conn, l[:]); err != nil {
						return
					}
					hb := make([]byte, l[0])
					if _, err := io.ReadFull(conn, hb); err != nil {
						return
					}
					targetHost = string(hb)
				case 0x04:
					var ip6 [16]byte
					if _, err := io.ReadFull(conn, ip6[:]); err != nil {
						return
					}
					targetHost = net.IP(ip6[:]).String()
				default:
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
					return
				}
				targetPort := binary.BigEndian.Uint16(portBuf[:])
				dst, err := net.DialTimeout("tcp", net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort))), 3*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer dst.Close()
				count.Add(1)
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				_ = conn.SetDeadline(time.Time{})
				go func() { _, _ = io.Copy(dst, conn); _ = dst.Close() }()
				_, _ = io.Copy(conn, dst)
			}(c)
		}
	}()
	return ln.Addr().String(), &count, func() {
		close(done)
		_ = ln.Close()
	}
}

func TestAccountAuth_SOCKS5WithRFC1929AuthNoDirectLeak(t *testing.T) {
	socksAddr, hits, closeSocks := startMockSOCKS5AuthProxy(t, "proxyuser", "proxypass")
	defer closeSocks()

	var oauthHits atomic.Int32
	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oauthHits.Add(1)
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "at-socks",
				"token_type":    "Bearer",
				"refresh_token": "1//rt-socks",
				"expires_in":    3600,
				"scope":         strings.Join(StandardScopes, " "),
				"id_token":      makeTestJWT("socks-user@example.com"),
			})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "socks-user@example.com"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOAuth.Close()

	// 1. 错误密码必须明确失败，绝不退回直连
	badProxy := "socks5://proxyuser:wrongpass@" + socksAddr
	if _, _, err := ExchangeAuthCode(context.Background(), OAuthEndpoints{
		TokenURL: mockOAuth.URL + "/token",
	}, OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"}, "c1", "http://localhost:1234/oauth-callback", badProxy); err == nil {
		t.Fatalf("expected SOCKS5 auth error with wrong password")
	}
	if oauthHits.Load() != 0 {
		t.Fatalf("direct leak detected on SOCKS5 auth failure: oauthHits=%d", oauthHits.Load())
	}

	// 2. 正确用户名密码经由 SOCKS5 代理完成换票与 userinfo
	goodProxy := "socks5://proxyuser:proxypass@" + socksAddr
	tf, warn, err := ExchangeAuthCode(context.Background(), OAuthEndpoints{
		TokenURL: mockOAuth.URL + "/token",
	}, OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"}, "c1", "http://localhost:1234/oauth-callback", goodProxy)
	if err != nil || tf == nil || tf.Token.RefreshToken != "1//rt-socks" || warn != "" {
		t.Fatalf("SOCKS5 auth ExchangeAuthCode failed: tf=%+v warn=%q err=%v", tf, warn, err)
	}
	email, err := FetchUserInfoEmail(context.Background(), OAuthEndpoints{
		UserInfoURL: mockOAuth.URL + "/userinfo",
	}, tf.Token.AccessToken, goodProxy)
	if err != nil || email != "socks-user@example.com" {
		t.Fatalf("SOCKS5 auth FetchUserInfoEmail failed: email=%q err=%v", email, err)
	}
	if hits.Load() < 2 {
		t.Fatalf("expected >=2 SOCKS5 proxy hits, got %d", hits.Load())
	}
}

func buildSyntheticELF64WithInit(t *testing.T, rodata []byte, text []byte) string {
	t.Helper()
	const (
		initAddr = uint64(0x400500)
		textAddr = uint64(0x401000)
		roAddr   = uint64(0x405000)
	)
	initData := []byte{0x90, 0xc3} // nop; ret
	shstrtab := []byte("\x00.shstrtab\x00.init\x00.text\x00.rodata\x00")
	nameShstr := uint32(1)
	nameInit := uint32(len("\x00.shstrtab\x00"))
	nameText := uint32(len("\x00.shstrtab\x00.init\x00"))
	nameRodata := uint32(len("\x00.shstrtab\x00.init\x00.text\x00"))

	const ehdrSize = 64
	shstrOff := uint64(ehdrSize)
	initOff := shstrOff + uint64(len(shstrtab))
	textOff := (initOff + uint64(len(initData)) + 15) &^ 15
	roOff := (textOff + uint64(len(text)) + 15) &^ 15
	shOff := (roOff + uint64(len(rodata)) + 15) &^ 15
	totalSize := shOff + 5*64

	buf := make([]byte, totalSize)
	// ELF64 Header
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = 2                                    // ELFCLASS64
	buf[5] = 1                                    // ELFDATA2LSB
	buf[6] = 1                                    // EV_CURRENT
	binary.LittleEndian.PutUint16(buf[16:18], 2)  // ET_EXEC
	binary.LittleEndian.PutUint16(buf[18:20], 62) // EM_X86_64
	binary.LittleEndian.PutUint32(buf[20:24], 1)
	binary.LittleEndian.PutUint64(buf[24:32], textAddr)
	binary.LittleEndian.PutUint64(buf[40:48], shOff)
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(buf[58:60], 64)
	binary.LittleEndian.PutUint16(buf[60:62], 5)
	binary.LittleEndian.PutUint16(buf[62:64], 1)

	copy(buf[shstrOff:], shstrtab)
	copy(buf[initOff:], initData)
	copy(buf[textOff:], text)
	copy(buf[roOff:], rodata)

	writeShdr := func(idx int, name uint32, typ uint32, flags, addr, off, size uint64) {
		p := shOff + uint64(idx*64)
		binary.LittleEndian.PutUint32(buf[p:], name)
		binary.LittleEndian.PutUint32(buf[p+4:], typ)
		binary.LittleEndian.PutUint64(buf[p+8:], flags)
		binary.LittleEndian.PutUint64(buf[p+16:], addr)
		binary.LittleEndian.PutUint64(buf[p+24:], off)
		binary.LittleEndian.PutUint64(buf[p+32:], size)
		binary.LittleEndian.PutUint64(buf[p+48:], 16)
	}
	// 0: NULL
	writeShdr(1, nameShstr, 3, 0, 0, shstrOff, uint64(len(shstrtab)))        // .shstrtab
	writeShdr(2, nameInit, 1, 0x6, initAddr, initOff, uint64(len(initData))) // .init (SHF_ALLOC|SHF_EXECINSTR) before .text
	writeShdr(3, nameText, 1, 0x6, textAddr, textOff, uint64(len(text)))     // .text
	writeShdr(4, nameRodata, 1, 0x2, roAddr, roOff, uint64(len(rodata)))     // .rodata

	p := filepath.Join(t.TempDir(), "mock-agy-elf64")
	if err := os.WriteFile(p, buf, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func appendARM64ADRPADD(code []byte, textBaseVA uint64, targetVA uint64) []byte {
	pc := textBaseVA + uint64(len(code))
	targetPage := targetVA &^ uint64(0xfff)
	pcPage := pc &^ uint64(0xfff)
	pageDelta := int64(targetPage) - int64(pcPage)
	imm21 := pageDelta >> 12
	immlo := uint32(imm21 & 0x3)
	immhi := uint32((imm21 >> 2) & 0x7ffff)
	rd := uint32(0) // X0
	adrp := uint32(0x90000000) | (immlo << 29) | (immhi << 5) | rd

	imm12 := uint32(targetVA & 0xfff)
	add := uint32(0x91000000) | (imm12 << 10) | (rd << 5) | rd

	var insns [8]byte
	binary.LittleEndian.PutUint32(insns[0:4], adrp)
	binary.LittleEndian.PutUint32(insns[4:8], add)
	return append(code, insns[:]...)
}

func buildSyntheticMachO64Bytes(cpu uint32, textVA, rodataVA uint64, text, rodata []byte) []byte {
	const (
		hdrSize  = 32
		segSize  = 72
		sectSize = 80
	)
	cmdsSize := uint32(segSize + 2*sectSize)
	textOff := uint32(0x1000)
	roOff := uint32((int(textOff) + len(text) + 0xfff) &^ 0xfff)
	totalSize := int(roOff) + len(rodata)

	buf := make([]byte, totalSize)
	// mach_header_64
	binary.LittleEndian.PutUint32(buf[0:4], 0xfeedfacf) // Magic64
	binary.LittleEndian.PutUint32(buf[4:8], cpu)
	binary.LittleEndian.PutUint32(buf[8:12], 0)
	binary.LittleEndian.PutUint32(buf[12:16], 2) // MH_EXECUTE
	binary.LittleEndian.PutUint32(buf[16:20], 1) // ncmds
	binary.LittleEndian.PutUint32(buf[20:24], cmdsSize)

	// LC_SEGMENT_64
	lc := hdrSize
	binary.LittleEndian.PutUint32(buf[lc:], 0x19) // LC_SEGMENT_64
	binary.LittleEndian.PutUint32(buf[lc+4:], cmdsSize)
	copy(buf[lc+8:lc+24], []byte("__TEXT"))
	binary.LittleEndian.PutUint64(buf[lc+24:], 0x100000000)
	binary.LittleEndian.PutUint64(buf[lc+32:], 0x20000)
	binary.LittleEndian.PutUint64(buf[lc+40:], 0)
	binary.LittleEndian.PutUint64(buf[lc+48:], uint64(totalSize))
	binary.LittleEndian.PutUint32(buf[lc+56:], 7)
	binary.LittleEndian.PutUint32(buf[lc+60:], 5)
	binary.LittleEndian.PutUint32(buf[lc+64:], 2) // nsects

	writeSect := func(idx int, sectName, segName string, addr, size uint64, off, flags uint32) {
		s := lc + segSize + idx*sectSize
		copy(buf[s:s+16], []byte(sectName))
		copy(buf[s+16:s+32], []byte(segName))
		binary.LittleEndian.PutUint64(buf[s+32:], addr)
		binary.LittleEndian.PutUint64(buf[s+40:], size)
		binary.LittleEndian.PutUint32(buf[s+48:], off)
		binary.LittleEndian.PutUint32(buf[s+52:], 4)
		binary.LittleEndian.PutUint32(buf[s+64:], flags)
	}
	writeSect(0, "__text", "__TEXT", textVA, uint64(len(text)), textOff, 0x80000400)
	writeSect(1, "__rodata", "__TEXT", rodataVA, uint64(len(rodata)), roOff, 0)

	copy(buf[textOff:], text)
	copy(buf[roOff:], rodata)
	return buf
}

func TestResolveOAuthClient_ELFAndMachOFatMultiClient(t *testing.T) {
	t.Setenv(EnvOAuthClientID, "")
	t.Setenv(EnvOAuthClientSecret, "")

	entCID := "100000000011-elfent00000000000000000000000011.apps.googleusercontent.com"
	entSEC := "GOCSPX" + "-" + strings.Repeat("A", 28)
	consCID := "200000000022-elfcons0000000000000000000000022.apps.googleusercontent.com"
	consSEC := "GOCSPX" + "-" + strings.Repeat("B", 28)
	mcpCID := "300000000033-elfmcp00000000000000000000000033.apps.googleusercontent.com"
	mcpSEC := "GOCSPX" + "-" + strings.Repeat("D", 28)

	buildMultiClientDataAndCode := func(textBaseVA, rodataBaseVA uint64, emitRef func(code []byte, base, target uint64) []byte) ([]byte, []byte) {
		var ro bytes.Buffer
		wStr := func(s string) uint64 {
			va := rodataBaseVA + uint64(ro.Len())
			ro.WriteString(s)
			ro.WriteByte(0)
			return va
		}
		entCIDVA := wStr(entCID)
		entSECVA := wStr(entSEC)
		entLblVA := wStr("enterpriseFlowBase")
		consCIDVA := wStr(consCID)
		consSECVA := wStr(consSEC)
		aicodeVA := wStr(RequiredAICodeScope)
		mcpCIDVA := wStr(mcpCID)
		mcpSECVA := wStr(mcpSEC)
		mcpLblVA := wStr("cortex/utils/mcp")

		var code []byte
		code = emitRef(code, textBaseVA, entLblVA)
		code = emitRef(code, textBaseVA, entCIDVA)
		code = emitRef(code, textBaseVA, entSECVA)
		code = append(code, make([]byte, 5000)...)

		code = emitRef(code, textBaseVA, aicodeVA)
		code = emitRef(code, textBaseVA, consCIDVA)
		code = emitRef(code, textBaseVA, consSECVA)
		code = append(code, make([]byte, 5000)...)

		code = emitRef(code, textBaseVA, mcpLblVA)
		code = emitRef(code, textBaseVA, mcpCIDVA)
		code = emitRef(code, textBaseVA, mcpSECVA)
		return ro.Bytes(), code
	}

	// 1. 合成 ELF64（含前置 .init SHF_EXECINSTR 节）验证 pb.textStart 精确锚定 .text 并提取 Consumer 对
	elfRo, elfText := buildMultiClientDataAndCode(0x401000, 0x405000, appendLEA)
	elfPath := buildSyntheticELF64WithInit(t, elfRo, elfText)
	pbELF, err := loadBinarySections(elfPath)
	if err != nil {
		t.Fatalf("loadBinarySections ELF64 failed: %v", err)
	}
	if pbELF.textStart != 0x401000 {
		t.Fatalf("ELF textStart must anchor .text (0x401000), got 0x%x", pbELF.textStart)
	}
	gotELF, err := ResolveOAuthClient(context.Background(), nil, ClientResolveOptions{
		BinaryPaths: []string{elfPath},
		NoRegistry:  true,
	})
	if err != nil || gotELF.ClientID != consCID || gotELF.ClientSecret != consSEC {
		t.Fatalf("ELF64 ResolveOAuthClient failed: got=%+v err=%v", gotELF, err)
	}

	// 2. 合成 Mach-O 64 (arm64) 单架构与 Universal Fat Binary（arm64 + amd64）
	const machoTextVA = uint64(0x100001000)
	const machoRoVA = uint64(0x100005000)
	armRo, armText := buildMultiClientDataAndCode(machoTextVA, machoRoVA, appendARM64ADRPADD)
	amdRo, amdText := buildMultiClientDataAndCode(machoTextVA, machoRoVA, appendLEA)
	armMachO := buildSyntheticMachO64Bytes(0x0100000c, machoTextVA, machoRoVA, armText, armRo)
	amdMachO := buildSyntheticMachO64Bytes(0x01000007, machoTextVA, machoRoVA, amdText, amdRo)

	machoSinglePath := filepath.Join(t.TempDir(), "mock-agy-macho-arm64")
	if err := os.WriteFile(machoSinglePath, armMachO, 0o755); err != nil {
		t.Fatal(err)
	}
	gotMachO, err := ResolveOAuthClient(context.Background(), nil, ClientResolveOptions{
		BinaryPaths: []string{machoSinglePath},
		NoRegistry:  true,
	})
	if err != nil || gotMachO.ClientID != consCID || gotMachO.ClientSecret != consSEC {
		t.Fatalf("Mach-O 64 ResolveOAuthClient failed: got=%+v err=%v", gotMachO, err)
	}

	// 构造 Universal Fat Binary (0xcafebabe, big-endian header, 2 arches aligned at 0x1000)
	armOff := 0x1000
	amdOff := (armOff + len(armMachO) + 0xfff) &^ 0xfff
	fatBuf := make([]byte, amdOff+len(amdMachO))
	binary.BigEndian.PutUint32(fatBuf[0:4], 0xcafebabe)
	binary.BigEndian.PutUint32(fatBuf[4:8], 2)
	// Arch 0: arm64
	binary.BigEndian.PutUint32(fatBuf[8:12], 0x0100000c)
	binary.BigEndian.PutUint32(fatBuf[16:20], uint32(armOff))
	binary.BigEndian.PutUint32(fatBuf[20:24], uint32(len(armMachO)))
	binary.BigEndian.PutUint32(fatBuf[24:28], 12)
	// Arch 1: amd64
	binary.BigEndian.PutUint32(fatBuf[28:32], 0x01000007)
	binary.BigEndian.PutUint32(fatBuf[36:40], uint32(amdOff))
	binary.BigEndian.PutUint32(fatBuf[40:44], uint32(len(amdMachO)))
	binary.BigEndian.PutUint32(fatBuf[44:48], 12)
	copy(fatBuf[armOff:], armMachO)
	copy(fatBuf[amdOff:], amdMachO)

	fatPath := filepath.Join(t.TempDir(), "mock-agy-universal")
	if err := os.WriteFile(fatPath, fatBuf, 0o755); err != nil {
		t.Fatal(err)
	}
	gotFat, err := ResolveOAuthClient(context.Background(), nil, ClientResolveOptions{
		BinaryPaths: []string{fatPath},
		NoRegistry:  true,
	})
	if err != nil || gotFat.ClientID != consCID || gotFat.ClientSecret != consSEC {
		t.Fatalf("Mach-O Universal Fat ResolveOAuthClient failed: got=%+v err=%v", gotFat, err)
	}
}

func TestCrossPlatformCredentialParsingAndVSCDBCandidates(t *testing.T) {
	// 1. 系统凭据输出清洗与解码
	raw := []byte("  \n\t {\"token\":{\"refresh_token\":\"1//demo-rt\"},\"auth_method\":\"consumer\"} \r\n ")
	cleaned, ok := parseSystemCredentialOutput(raw)
	if !ok {
		t.Fatalf("expected parseSystemCredentialOutput ok=true")
	}
	tf, err := parseAnySandboxCredentialBytes(cleaned)
	if err != nil || tf.Token.RefreshToken != "1//demo-rt" {
		t.Fatalf("parsed credential mismatch: tf=%+v err=%v", tf, err)
	}
	// 修改原始 buffer 不影响已拷贝返回值
	clear(raw)
	if !bytes.Contains(cleaned, []byte("1//demo-rt")) {
		t.Fatalf("parseSystemCredentialOutput returned aliased slice instead of copy")
	}

	if out, ok := parseSystemCredentialOutput([]byte("  \n\t ")); ok || out != nil {
		t.Fatalf("expected empty output to return nil, false")
	}

	// 2. macOS / Linux 探测降级与提示文案
	if avail, note := buildMacOSSecurityProbeNote(false); avail || !strings.Contains(note, "security") {
		t.Fatalf("unexpected macOS missing security note: avail=%v note=%q", avail, note)
	}
	if avail, note := buildMacOSSecurityProbeNote(true); !avail || !strings.Contains(note, "Keychain") {
		t.Fatalf("unexpected macOS security probe note: avail=%v note=%q", avail, note)
	}
	if note := buildLinuxSecretToolProbeNote(false); !strings.Contains(note, "secret-tool") {
		t.Fatalf("unexpected Linux missing secret-tool note: %q", note)
	}
	if note := buildLinuxSecretToolProbeNote(true); !strings.Contains(note, "secret-tool") {
		t.Fatalf("unexpected Linux secret-tool note: %q", note)
	}

	// 3. 三端 state.vscdb 候选路径
	winPaths := StateVSCDBCandidatePaths("windows", `C:\Users\example`, "", "")
	if len(winPaths) != 2 || winPaths[0] != "C:/Users/example/AppData/Roaming/Antigravity IDE/User/globalStorage/state.vscdb" {
		t.Fatalf("unexpected windows state.vscdb paths: %v", winPaths)
	}
	macPaths := StateVSCDBCandidatePaths("darwin", "/Users/example", "", "")
	if len(macPaths) != 2 || macPaths[0] != "/Users/example/Library/Application Support/Antigravity IDE/User/globalStorage/state.vscdb" {
		t.Fatalf("unexpected darwin state.vscdb paths: %v", macPaths)
	}
	linXDG := StateVSCDBCandidatePaths("linux", "/home/example", "", "/home/example/.xdgcfg")
	if len(linXDG) != 2 || linXDG[0] != "/home/example/.xdgcfg/Antigravity IDE/User/globalStorage/state.vscdb" {
		t.Fatalf("unexpected linux XDG state.vscdb paths: %v", linXDG)
	}
	linHome := StateVSCDBCandidatePaths("linux", "/home/example", "", "")
	if len(linHome) != 2 || linHome[1] != "/home/example/.config/Antigravity/User/globalStorage/state.vscdb" {
		t.Fatalf("unexpected linux HOME state.vscdb paths: %v", linHome)
	}
}

func TestOAuthFlow_ConcurrentCompleteWithCodeSingleFlightAndCancel(t *testing.T) {
	proxyAddr, _, closeProxy := startMockHTTPForwardProxy(t)
	defer closeProxy()

	// 1. 并发回调与手动 SubmitManualCallback 竞争同一 flowID：/token 必须严格只收到 1 次请求，且 Status() 零阻塞
	var tokenHits atomic.Int32
	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			n := tokenHits.Add(1)
			if n > 1 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
				return
			}
			time.Sleep(250 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "sf-access",
				"token_type":    "Bearer",
				"refresh_token": "1//sf-refresh",
				"expires_in":    3600,
				"scope":         strings.Join(StandardScopes, " "),
				"id_token":      makeTestJWT("singleflight@example.com"),
			})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "singleflight@example.com"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOAuth.Close()

	mgr := NewOAuthFlowManager(OAuthEndpoints{
		AuthURL:     mockOAuth.URL + "/auth",
		TokenURL:    mockOAuth.URL + "/token",
		UserInfoURL: mockOAuth.URL + "/userinfo",
	})
	prep, err := mgr.Prepare(context.Background(), PrepareOAuthOptions{
		Client:    OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"},
		ProxyAddr: proxyAddr,
	})
	if err != nil {
		t.Fatal(err)
	}
	uAuth, _ := url.Parse(prep.AuthURL)
	state := uAuth.Query().Get("state")
	cbURL := prep.RedirectURI + "?code=one-time-code&state=" + url.QueryEscape(state)

	// 触发浏览器回环回调，随后并发 8 路 SubmitManualCallback + Status 探测
	hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
	resp, err := hc.Get(cbURL)
	if err != nil {
		t.Fatalf("browser callback failed: %v", err)
	}
	_ = resp.Body.Close()

	const waiters = 8
	var wg sync.WaitGroup
	errs := make(chan error, waiters)
	for i := 0; i < waiters; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			res, sErr := mgr.SubmitManualCallback(ctx, prep.FlowID, cbURL)
			if sErr != nil {
				errs <- sErr
				return
			}
			if res == nil || res.Meta.Email != "singleflight@example.com" {
				errs <- os.ErrInvalid
			}
		}()
	}

	// 换票阻塞期间调用 Status 必须非阻塞快速返回
	stStart := time.Now()
	stDuring, stErr := mgr.Status(prep.FlowID)
	stElapsed := time.Since(stStart)
	if stErr != nil || stDuring == nil {
		t.Fatalf("Status during in-flight exchange failed: %v", stErr)
	}
	if stElapsed > 100*time.Millisecond {
		t.Fatalf("Status blocked by in-flight token exchange: %v", stElapsed)
	}

	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent SubmitManualCallback failed: %v", e)
	}
	if gotHits := tokenHits.Load(); gotHits != 1 {
		t.Fatalf("expected exactly 1 /token request (single-flight), got %d", gotHits)
	}
	stFinal, err := mgr.Status(prep.FlowID)
	if err != nil || stFinal.Status != OAuthStatusCompleted {
		t.Fatalf("expected final flow status=completed, got %+v err=%v", stFinal, err)
	}

	// 2. Cancel 中断正在阻塞中的单飞换票：Waiter 与 Cancel 均快速退出且状态严格保持 canceled
	exchangeStarted := make(chan struct{})
	var startOnce sync.Once
	slowOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			startOnce.Do(func() { close(exchangeStarted) })
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
			return
		}
		http.NotFound(w, r)
	}))
	defer slowOAuth.Close()

	mgr2 := NewOAuthFlowManager(OAuthEndpoints{
		AuthURL:     slowOAuth.URL + "/auth",
		TokenURL:    slowOAuth.URL + "/token",
		UserInfoURL: slowOAuth.URL + "/userinfo",
	})
	prep2, err := mgr2.Prepare(context.Background(), PrepareOAuthOptions{
		Client:    OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"},
		ProxyAddr: proxyAddr,
	})
	if err != nil {
		t.Fatal(err)
	}
	uAuth2, _ := url.Parse(prep2.AuthURL)
	cbURL2 := prep2.RedirectURI + "?code=cancel-code&state=" + url.QueryEscape(uAuth2.Query().Get("state"))

	waiterDone := make(chan error, 1)
	go func() {
		_, cErr := mgr2.SubmitManualCallback(context.Background(), prep2.FlowID, cbURL2)
		waiterDone <- cErr
	}()

	select {
	case <-exchangeStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("slow /token did not start in time")
	}

	cancelStart := time.Now()
	if err := mgr2.Cancel(prep2.FlowID); err != nil {
		t.Fatalf("Cancel failed: %v", err)
	}
	if time.Since(cancelStart) > 500*time.Millisecond {
		t.Fatalf("Cancel blocked on in-flight exchange: %v", time.Since(cancelStart))
	}
	select {
	case wErr := <-waiterDone:
		if wErr == nil {
			t.Fatalf("expected waiter to fail after Cancel")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("SubmitManualCallback waiter did not unblock after Cancel")
	}
	stCanceled, err := mgr2.Status(prep2.FlowID)
	if err != nil || stCanceled.Status != OAuthStatusCanceled {
		t.Fatalf("expected status=canceled after Cancel, got %+v err=%v", stCanceled, err)
	}
}

func TestTokenValidationErrorsLocalImportRotationAndAtomicOverwrite(t *testing.T) {
	// 1. ParseTokenInputs 拒绝 "1//" 空载荷、空白字符与 JSON 控制字符
	badInputs := []string{
		"1//",
		"1//abc def",
		"1//abc\tdef",
		`{"refresh_token":"1//"}`,
		`{"refresh_token":"1//bad\r\ninject"}`,
		`{"refresh_token":"1//bad space"}`,
		`{"refresh_token":"1//ok-rt","access_token":"at\nX-Inject: 1"}`,
	}
	for _, raw := range badInputs {
		if _, err := ParseTokenInputs(raw); err == nil {
			t.Fatalf("expected ParseTokenInputs(%q) to fail", raw)
		}
	}

	// 2. OAuthFlowManager FlowParams & OnExpire 超时回调触发
	proxyAddr, _, closeProxy := startMockHTTPForwardProxy(t)
	defer closeProxy()

	mgr := NewOAuthFlowManager(OAuthEndpoints{})
	expiredCh := make(chan string, 1)
	prep, err := mgr.Prepare(context.Background(), PrepareOAuthOptions{
		Client:       OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"},
		ProxyAddr:    proxyAddr,
		Timeout:      40 * time.Millisecond,
		AccountName:  "exp-acct",
		UpstreamMode: "custom",
		CustomType:   "http",
		CustomHost:   "127.0.0.1",
		CustomPort:   18888,
		OnExpire: func(fid string) {
			expiredCh <- fid
		},
	})
	if err != nil {
		t.Fatalf("Prepare with OnExpire failed: %v", err)
	}
	name, mode, cType, cHost, cPort, ok := mgr.FlowParams(prep.FlowID)
	if !ok || name != "exp-acct" || mode != "custom" || cType != "http" || cHost != "127.0.0.1" || cPort != 18888 {
		t.Fatalf("FlowParams mismatch: ok=%v (%q,%q,%q,%q,%d)", ok, name, mode, cType, cHost, cPort)
	}
	if _, _, _, _, _, okMissing := mgr.FlowParams("missing-flow"); okMissing {
		t.Fatalf("expected FlowParams(missing) ok=false")
	}

	select {
	case gotID := <-expiredCh:
		if gotID != prep.FlowID {
			t.Fatalf("OnExpire flowID mismatch: got %q want %q", gotID, prep.FlowID)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for OnExpire callback")
	}
	if st, err := mgr.Status(prep.FlowID); err != nil || st.Status != OAuthStatusCanceled {
		t.Fatalf("expected expired flow status=canceled, got %+v err=%v", st, err)
	}

	// 3. ExtractLocalSource: access_token 为空且刷新失败必须显式报错；刷新成功必须保留轮换后的新 RefreshToken
	hostHome := t.TempDir()
	noATToken := &SandboxTokenFile{
		Token: SandboxOAuthToken{
			AccessToken:  "",
			TokenType:    "Bearer",
			RefreshToken: "1//old-rt-1",
		},
		AuthMethod: "consumer",
	}
	if err := WriteSandboxTokens(hostHome, noATToken); err != nil {
		t.Fatal(err)
	}

	var returnFail atomic.Bool
	returnFail.Store(true)
	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if returnFail.Load() {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "at-rotated",
				"token_type":    "Bearer",
				"refresh_token": "1//rotated-rt-2",
				"expires_in":    3600,
				"scope":         strings.Join(StandardScopes, " "),
				"id_token":      makeTestJWT("rotated@example.com"),
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockOAuth.Close()

	clientCfg := &OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"}
	endpoints := OAuthEndpoints{TokenURL: mockOAuth.URL + "/token", UserInfoURL: mockOAuth.URL + "/userinfo"}
	if _, _, err := ExtractLocalSource(context.Background(), LocalSourceJetski, hostHome, proxyAddr, clientCfg, endpoints); err == nil {
		t.Fatalf("expected ExtractLocalSource error when access_token is empty and refresh fails")
	}

	returnFail.Store(false)
	tfRot, metaRot, err := ExtractLocalSource(context.Background(), LocalSourceJetski, hostHome, proxyAddr, clientCfg, endpoints)
	if err != nil {
		t.Fatalf("ExtractLocalSource rotated refresh failed: %v", err)
	}
	if tfRot.Token.RefreshToken != "1//rotated-rt-2" || tfRot.Token.AccessToken != "at-rotated" || metaRot.Email != "rotated@example.com" {
		t.Fatalf("ExtractLocalSource did not preserve rotated RefreshToken: tf=%+v meta=%+v", tfRot, metaRot)
	}

	// 4. WriteSandboxTokens 原子覆写已存在文件且不残留 .tmp
	profHome := t.TempDir()
	if err := WriteSandboxTokens(profHome, tfRot); err != nil {
		t.Fatal(err)
	}
	tfRot.Token.AccessToken = "at-overwrite-2"
	tfRot.Token.RefreshToken = "1//rt-overwrite-2"
	if err := WriteSandboxTokens(profHome, tfRot); err != nil {
		t.Fatalf("overwrite WriteSandboxTokens failed: %v", err)
	}
	rawAfter, err := os.ReadFile(filepath.Join(profHome, filepath.FromSlash(jetskiTokenRelPath)))
	if err != nil || !strings.Contains(string(rawAfter), "1//rt-overwrite-2") {
		t.Fatalf("overwritten sandbox token mismatch: err=%v body=%s", err, string(rawAfter))
	}

	// 5. DefaultOAuthEndpoints 回环覆盖允许与明文非回环拒绝
	t.Setenv("AGY_PROXY_OAUTH_AUTH_URL", "http://127.0.0.1:19999/auth")
	t.Setenv("AGY_PROXY_OAUTH_TOKEN_URL", "http://evil.example.com/token")
	t.Setenv("AGY_PROXY_OAUTH_USERINFO_URL", "https://mock.agy.test/userinfo")
	eps := DefaultOAuthEndpoints()
	if eps.AuthURL != "http://127.0.0.1:19999/auth" {
		t.Fatalf("expected loopback auth override, got %q", eps.AuthURL)
	}
	if !strings.HasPrefix(eps.TokenURL, "https://") {
		t.Fatalf("expected non-loopback http token override rejected, got %q", eps.TokenURL)
	}
	if eps.UserInfoURL != "https://mock.agy.test/userinfo" {
		t.Fatalf("expected https userinfo override, got %q", eps.UserInfoURL)
	}
}

func TestResolveOAuthClient_DiscoverCacheRespectsEnvChanges(t *testing.T) {
	t.Setenv(EnvOAuthClientID, "")
	t.Setenv(EnvOAuthClientSecret, "")
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")

	cid1 := "111111111111-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.apps.googleusercontent.com"
	sec1 := "GOCSPX" + "-" + strings.Repeat("A", 28)
	cid2 := "222222222222-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.apps.googleusercontent.com"
	sec2 := "GOCSPX" + "-" + strings.Repeat("B", 28)

	buildPE := func(cid, sec string) []byte {
		var ro bytes.Buffer
		wStr := func(s string) uint32 {
			va := uint32(0x3000) + uint32(ro.Len())
			ro.WriteString(s)
			ro.WriteByte(0)
			return va
		}
		cidVA := wStr(cid)
		secVA := wStr(sec)
		scopeVA := wStr(RequiredAICodeScope)
		text := make([]byte, 0, 64)
		text = append(text, 0x48, 0x8d, 0x05)
		var disp [4]byte
		binary.LittleEndian.PutUint32(disp[:], scopeVA-0x1007)
		text = append(text, disp[:]...)
		text = append(text, 0x48, 0x8d, 0x05)
		binary.LittleEndian.PutUint32(disp[:], cidVA-0x100e)
		text = append(text, disp[:]...)
		text = append(text, 0x48, 0x8d, 0x05)
		binary.LittleEndian.PutUint32(disp[:], secVA-0x1015)
		text = append(text, disp[:]...)
		tmpPE := buildSyntheticPE64(t, ro.Bytes(), text)
		b, err := os.ReadFile(tmpPE)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	root := t.TempDir()
	dir1 := filepath.Join(root, "dir1")
	dir2 := filepath.Join(root, "dir2")
	emptyDir := filepath.Join(root, "empty")
	for _, d := range []string{dir1, dir2, emptyDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	binName := "agy"
	if strconv.IntSize > 0 && os.PathSeparator == '\\' {
		binName = "agy.exe"
	}
	if err := os.WriteFile(filepath.Join(dir1, binName), buildPE(cid1, sec1), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, binName), buildPE(cid2, sec2), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("LOCALAPPDATA", emptyDir)
	t.Setenv("APPDATA", emptyDir)
	t.Setenv("USERPROFILE", emptyDir)
	t.Setenv("HOME", emptyDir)

	// 1. 空 PATH 下探测失败且绝不缓存失败结果
	t.Setenv("PATH", emptyDir)
	if _, err := ResolveOAuthClient(context.Background(), nil, ClientResolveOptions{NoRegistry: true}); err == nil {
		t.Fatalf("expected error with empty PATH")
	}

	// 2. 切到 dir1 -> 应立即提取 cid1
	t.Setenv("PATH", dir1)
	got1, err := ResolveOAuthClient(context.Background(), nil, ClientResolveOptions{NoRegistry: true})
	if err != nil || got1.ClientID != cid1 || got1.ClientSecret != sec1 {
		t.Fatalf("expected cid1 after setting PATH=dir1, got=%+v err=%v", got1, err)
	}

	// 3. dir1/agy 仍在磁盘上，同进程切换 PATH=dir2 -> 绝不能命中旧缓存 cid1
	t.Setenv("PATH", dir2)
	got2, err := ResolveOAuthClient(context.Background(), nil, ClientResolveOptions{NoRegistry: true})
	if err != nil || got2.ClientID != cid2 || got2.ClientSecret != sec2 {
		t.Fatalf("stale discoveredCache hit after PATH switch! got=%+v want=%s err=%v", got2, cid2, err)
	}
}
