package webui

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/accountauth"
	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/diag"
	"github.com/agy-proxy/agy-proxy/internal/launcher"
	"github.com/agy-proxy/agy-proxy/internal/proxy"
)

func TestMain(m *testing.M) {
	if os.Getenv("AGY_WEBUI_TEST_STUB") == "1" {
		os.Exit(runWebUITestStub(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func runWebUITestStub(args []string) int {
	var sleepDur time.Duration
	var readyFile string
	var stopFile string
	exitCode := 0
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--sleep":
			if i+1 < len(args) {
				sleepDur, _ = time.ParseDuration(args[i+1])
				i++
			}
		case "--ready-file":
			if i+1 < len(args) {
				readyFile = args[i+1]
				i++
			}
		case "--stop-file":
			if i+1 < len(args) {
				stopFile = args[i+1]
				i++
			}
		case "--exit-code":
			if i+1 < len(args) {
				exitCode, _ = strconv.Atoi(args[i+1])
				i++
			}
		}
	}
	if readyFile != "" {
		_ = os.MkdirAll(filepath.Dir(readyFile), 0o755)
		_ = os.WriteFile(readyFile, []byte(strconv.Itoa(os.Getpid())), 0o644)
	}
	if stopFile != "" {
		maxWait := sleepDur
		if maxWait <= 0 {
			maxWait = 30 * time.Second
		}
		deadline := time.Now().Add(maxWait)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(stopFile); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	} else if sleepDur > 0 {
		time.Sleep(sleepDur)
	}
	return exitCode
}

func setupTestServer(t *testing.T, opts ...func(*Options, string)) (*Server, string, *proxy.Gateway) {
	t.Helper()
	cfgDir := t.TempDir()
	t.Setenv("AGY_PROXY_CONFIG_DIR", cfgDir)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("LOCALAPPDATA", filepath.Join(cfgDir, "empty-local"))
	t.Setenv("APPDATA", filepath.Join(cfgDir, "empty-roaming"))
	t.Setenv("USERPROFILE", filepath.Join(cfgDir, "empty-home"))
	t.Setenv("PATH", "")

	cfg := config.DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	cfgPath := filepath.Join(cfgDir, config.ConfigFileName)

	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	if err := gw.Start(); err != nil {
		t.Fatalf("Gateway.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = gw.Stop(ctx)
	})

	o := Options{
		ListenAddr: "127.0.0.1:0",
		ConfigDir:  cfgDir,
		ConfigPath: cfgPath,
		Token:      "test-secret-token-123456",
		NoRegistry: true,
		Gateway:    gw,
		Config:     cfg,
	}
	for _, fn := range opts {
		fn(&o, cfgDir)
	}
	if err := config.Save(cfgPath, o.Config); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	srv, err := NewServer(o)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Server.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})
	return srv, cfgDir, gw
}

func doReq(t *testing.T, method, url, token, origin string, body io.Reader) (int, []byte, http.Header) {
	t.Helper()
	return doReqWithTimeout(t, method, url, token, origin, body, 30*time.Second)
}

func doReqWithTimeout(t *testing.T, method, url, token, origin string, body io.Reader, timeout time.Duration) (int, []byte, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if token != "" {
		req.Header.Set("X-AGY-Token", token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: timeout}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("HTTP %s %s failed: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header
}

func TestWebUI_IndexAndAuthCSRFAndMalformedRequests(t *testing.T) {
	srv, _, _ := setupTestServer(t)
	base := "http://" + srv.Addr()

	// 1. GET / 无需 Token 返回自包含中文 HTML
	code, body, hdr := doReq(t, http.MethodGet, base+"/", "", "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET / status=%d", code)
	}
	if !strings.Contains(strings.ToLower(hdr.Get("Content-Type")), "text/html") {
		t.Fatalf("unexpected Content-Type: %q", hdr.Get("Content-Type"))
	}
	html := string(body)
	for _, kw := range []string{"<!DOCTYPE html", "代理", "诊断", "汉化", "校验", "antigravity.plugins"} {
		if !strings.Contains(html, kw) {
			t.Fatalf("index.html missing %q", kw)
		}
	}
	if strings.Contains(html, "https://cdn.") || strings.Contains(html, "unpkg.com") {
		t.Fatalf("index.html must not depend on external CDNs")
	}

	// 2. 缺失或错误 Token 对所有 /api/v1/* 返回 401
	for _, ep := range []struct{ m, p string }{
		{http.MethodGet, "/api/v1/health"},
		{http.MethodGet, "/api/v1/config"},
		{http.MethodGet, "/api/v1/profiles"},
		{http.MethodPost, "/api/v1/config"},
	} {
		c1, _, _ := doReq(t, ep.m, base+ep.p, "", "", strings.NewReader("{}"))
		if c1 != http.StatusUnauthorized {
			t.Fatalf("%s %s without token expected 401, got %d", ep.m, ep.p, c1)
		}
		c2, _, _ := doReq(t, ep.m, base+ep.p, "wrong-token", "", strings.NewReader("{}"))
		if c2 != http.StatusUnauthorized {
			t.Fatalf("%s %s wrong token expected 401, got %d", ep.m, ep.p, c2)
		}
	}

	// 3. 即使 Token 合法，跨站/null/异端口 Origin 必须返回 403
	for _, badOrigin := range []string{"https://evil.example.com", "null", "http://127.0.0.1:9999", "http://localhost:9999"} {
		c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/shutdown", srv.Token(), badOrigin, strings.NewReader("{}"))
		if c != http.StatusForbidden {
			t.Fatalf("Origin=%q expected 403, got %d (%s)", badOrigin, c, string(b))
		}
	}

	// 同源 Origin 放行
	cHealth, _, _ := doReq(t, http.MethodGet, base+"/api/v1/health", srv.Token(), base, nil)
	if cHealth != http.StatusOK {
		t.Fatalf("same-origin health expected 200, got %d", cHealth)
	}

	// 4. 坏 JSON 返回 400
	cBad, bBad, _ := doReq(t, http.MethodPost, base+"/api/v1/config", srv.Token(), base, strings.NewReader("{bad json"))
	if cBad != http.StatusBadRequest {
		t.Fatalf("bad JSON expected 400, got %d (%s)", cBad, string(bBad))
	}
	assertNoPanicLeak(t, bBad)

	// 5. 超大 2MB 请求体返回 413
	huge := bytes.Repeat([]byte("a"), 2*1024*1024)
	cHuge, bHuge, _ := doReq(t, http.MethodPost, base+"/api/v1/config", srv.Token(), base, bytes.NewReader(huge))
	if cHuge != http.StatusRequestEntityTooLarge {
		t.Fatalf("2MB body expected 413, got %d (%s)", cHuge, string(bHuge))
	}
	assertNoPanicLeak(t, bHuge)

	// 6. 未知路径 404，错误方法 405
	c404, b404, _ := doReq(t, http.MethodGet, base+"/api/v1/not_exist", srv.Token(), "", nil)
	if c404 != http.StatusNotFound {
		t.Fatalf("unknown endpoint expected 404, got %d", c404)
	}
	assertNoPanicLeak(t, b404)

	c405, b405, _ := doReq(t, http.MethodDelete, base+"/api/v1/health", srv.Token(), "", nil)
	if c405 != http.StatusMethodNotAllowed {
		t.Fatalf("wrong method expected 405, got %d", c405)
	}
	assertNoPanicLeak(t, b405)
}

func TestWebUI_ConfigPasswordBackfillAndHotReload(t *testing.T) {
	srv, _, gw := setupTestServer(t, func(o *Options, _ string) {
		o.Config.BypassHosts = []string{"localhost", "127.0.0.1", "::1", "corp.internal"}
		o.Config.TargetOverrides = map[string]string{"agy": `C:\Custom\agy.exe`}
		o.Config.Upstream = config.UpstreamConfig{
			Type:     "http",
			Host:     "127.0.0.1",
			Port:     19001,
			Username: "alice",
			Password: "super-secret-password",
		}
		_ = o.Gateway.SetUpstream(o.Config.Upstream)
	})
	base := "http://" + srv.Addr()

	// GET /api/v1/config 必须脱敏
	code, body, _ := doReq(t, http.MethodGet, base+"/api/v1/config", srv.Token(), "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET config status=%d", code)
	}
	if strings.Contains(string(body), "super-secret-password") {
		t.Fatalf("plaintext password leaked in GET /api/v1/config")
	}
	var got config.Config
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Upstream.Password != "" || !got.Upstream.PasswordSet {
		t.Fatalf("expected redacted password with password_set=true, got %+v", got.Upstream)
	}

	// 局部提交脱敏后的 upstream（password="", password_set=true），同时不传 bypass_hosts / target_overrides
	partial := map[string]any{
		"listen_addr": gw.ListenAddr(),
		"upstream": map[string]any{
			"type":         "http",
			"host":         "127.0.0.1",
			"port":         19002,
			"username":     "alice",
			"password":     "",
			"password_set": true,
		},
	}
	rawPartial, _ := json.Marshal(partial)
	cPost, bPost, _ := doReq(t, http.MethodPost, base+"/api/v1/config", srv.Token(), base, bytes.NewReader(rawPartial))
	if cPost != http.StatusOK {
		t.Fatalf("POST config failed: %d (%s)", cPost, string(bPost))
	}
	if strings.Contains(string(bPost), "super-secret-password") {
		t.Fatalf("plaintext password leaked in POST /api/v1/config response")
	}

	// 验证网关已热更新到 19002 且保留了未脱敏密码！
	liveUp := gw.Upstream()
	if liveUp.Port != 19002 || liveUp.Password != "super-secret-password" {
		t.Fatalf("expected hot-updated gateway upstream port=19002 with preserved password, got %+v", liveUp)
	}
	// 验证局部更新保留了 bypass_hosts 与 target_overrides
	savedCfg, err := config.Load(srv.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(savedCfg.BypassHosts) != 4 || savedCfg.TargetOverrides["agy"] != `C:\Custom\agy.exe` {
		t.Fatalf("partial POST /api/v1/config clobbered existing fields: %+v", savedCfg)
	}
}

func TestWebUI_ProfilesIntegrityDiagLaunchI18nAndShutdown(t *testing.T) {
	// 启动本地 mock 上游（用于验证 custom Profile 专属网关可达性）
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, aErr := upLn.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	upPort := upLn.Addr().(*net.TCPAddr).Port

	var shutdownCalled atomic.Bool
	srv, cfgDir, _ := setupTestServer(t, func(o *Options, dir string) {
		// 创建模拟目标安装目录供 integrity & launch 使用
		cliDir := filepath.Join(dir, "mock-cli")
		_ = os.MkdirAll(cliDir, 0o755)
		_ = os.WriteFile(filepath.Join(cliDir, "agy.exe"), []byte("MZ-mock-agy"), 0o755)
		o.Config.TargetOverrides["agy"] = filepath.Join(cliDir, "agy.exe")
		o.OnShutdown = func() {
			shutdownCalled.Store(true)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = o.Gateway.Stop(ctx)
		}
	})
	base := "http://" + srv.Addr()

	// 1. Profile CRUD + 专属网关生命周期
	profPayload := map[string]any{
		"id":            "acct-custom",
		"name":          "测试账号",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type":     "http",
			"host":     "127.0.0.1",
			"port":     upPort,
			"username": "u1",
			"password": "secret-pw-991",
		},
	}
	rawProf, _ := json.Marshal(profPayload)
	cProf, bProf, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base, bytes.NewReader(rawProf))
	if cProf != http.StatusCreated {
		t.Fatalf("create profile status=%d body=%s", cProf, string(bProf))
	}
	if strings.Contains(string(bProf), "secret-pw-991") {
		t.Fatalf("profile password leaked in response")
	}

	// 重复 ID 返回 409
	cDup, _, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base, bytes.NewReader(rawProf))
	if cDup != http.StatusConflict {
		t.Fatalf("duplicate profile expected 409, got %d", cDup)
	}
	// 非法 ID 返回 400
	cBadID, _, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base, strings.NewReader(`{"id":"../bad","name":"x"}`))
	if cBadID != http.StatusBadRequest {
		t.Fatalf("invalid profile id expected 400, got %d", cBadID)
	}

	// 2. POST /api/v1/launch (dry_run=false? 用 dry_run 测路由先；若非 dry_run 会尝试启动假 MZ 会报 exec error，
	// 所以测试托管网关可以先在 ensureProfileGateway 测试，再测 dry_run launch；同时也验证 custom 专属网关创建与更新/删除同步)
	addr1, err := srv.ensureProfileGateway(&launcher.Profile{
		ID:           "acct-custom",
		UpstreamMode: launcher.UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type: "http", Host: "127.0.0.1", Port: upPort,
		},
	})
	if err != nil || addr1 == "" {
		t.Fatalf("ensureProfileGateway failed: addr=%q err=%v", addr1, err)
	}
	rt, err := launcher.LoadRuntimeState(cfgDir)
	if err != nil || rt.ProfileListeners["acct-custom"] != addr1 {
		t.Fatalf("expected runtime.json to record profile_listeners[acct-custom]=%q, got %+v err=%v", addr1, rt, err)
	}

	// GET /api/v1/profiles 应包含 listen_addr 且已脱敏
	cList, bList, _ := doReq(t, http.MethodGet, base+"/api/v1/profiles", srv.Token(), "", nil)
	if cList != http.StatusOK || !strings.Contains(string(bList), addr1) || strings.Contains(string(bList), `"secret-pw-991"`) {
		t.Fatalf("GET profiles unexpected: code=%d body=%s", cList, string(bList))
	}

	// Dry-run launch
	cLaunch, bLaunch, _ := doReq(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base,
		strings.NewReader(`{"target_id":"agy","profile_id":"acct-custom","dry_run":true}`))
	if cLaunch != http.StatusOK {
		t.Fatalf("POST /api/v1/launch dry_run failed: %d (%s)", cLaunch, string(bLaunch))
	}

	// 更新 Profile 为 global 应关闭专属网关并移除 runtime.json 对应条目
	cUpd, bUpd, _ := doReq(t, http.MethodPut, base+"/api/v1/profiles/acct-custom", srv.Token(), base,
		strings.NewReader(`{"id":"acct-custom","name":"改全局","upstream_mode":"global"}`))
	if cUpd != http.StatusOK {
		t.Fatalf("PUT profile failed: %d (%s)", cUpd, string(bUpd))
	}
	if snap := srv.ProfileListenersSnapshot(); len(snap) != 0 {
		t.Fatalf("expected profile gateway stopped when switched to global, got %+v", snap)
	}

	// 删除 Profile
	cDel, _, _ := doReq(t, http.MethodDelete, base+"/api/v1/profiles/acct-custom", srv.Token(), base, nil)
	if cDel != http.StatusOK {
		t.Fatalf("DELETE profile failed: %d", cDel)
	}
	cDel404, _, _ := doReq(t, http.MethodDelete, base+"/api/v1/profiles/acct-custom", srv.Token(), base, nil)
	if cDel404 != http.StatusNotFound {
		t.Fatalf("DELETE missing profile expected 404, got %d", cDel404)
	}

	// 3. Integrity snapshot & verify 默认 baseline.json
	cSnap, bSnap, _ := doReq(t, http.MethodPost, base+"/api/v1/integrity/snapshot", srv.Token(), base, strings.NewReader("{}"))
	if cSnap != http.StatusOK {
		t.Fatalf("snapshot failed: %d (%s)", cSnap, string(bSnap))
	}
	var snapResp SnapshotResponseDTO
	if err := json.Unmarshal(bSnap, &snapResp); err != nil || len(snapResp.Snapshots) != 1 || snapResp.Snapshots[0].CoreBinaryCount != 1 {
		t.Fatalf("unexpected SnapshotResponseDTO: %s (err=%v)", string(bSnap), err)
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "baseline.json")); err != nil {
		t.Fatalf("expected default baseline.json created: %v", err)
	}

	cVer, bVer, _ := doReq(t, http.MethodPost, base+"/api/v1/integrity/verify", srv.Token(), base, strings.NewReader("{}"))
	if cVer != http.StatusOK || !strings.Contains(string(bVer), `"all_intact":true`) {
		t.Fatalf("verify failed: %d (%s)", cVer, string(bVer))
	}

	// 4. Diag run 在上游未配置时仍然返回 HTTP 200 OK
	cDiag, bDiag, _ := doReq(t, http.MethodPost, base+"/api/v1/diag/run", srv.Token(), base, strings.NewReader(`{"scan_upstreams":false}`))
	if cDiag != http.StatusOK || !strings.Contains(string(bDiag), `"overall_status":"error"`) {
		t.Fatalf("diag expected HTTP 200 with overall_status=error, got %d (%s)", cDiag, string(bDiag))
	}

	// 5. Proxy stats / logs & I18n boundaries / apply
	cStats, _, _ := doReq(t, http.MethodGet, base+"/api/v1/proxy/stats", srv.Token(), "", nil)
	cLogs, _, _ := doReq(t, http.MethodGet, base+"/api/v1/proxy/logs?limit=10", srv.Token(), "", nil)
	cBound, bBound, _ := doReq(t, http.MethodGet, base+"/api/v1/i18n/boundaries", srv.Token(), "", nil)
	if cStats != http.StatusOK || cLogs != http.StatusOK || cBound != http.StatusOK || !strings.Contains(string(bBound), "antigravity_ide") {
		t.Fatalf("stats=%d logs=%d boundaries=%d", cStats, cLogs, cBound)
	}

	cI18n, bI18n, _ := doReq(t, http.MethodPost, base+"/api/v1/i18n/apply", srv.Token(), base, strings.NewReader(`{"target_id":"antigravity_ide"}`))
	if cI18n != http.StatusOK || !strings.Contains(string(bI18n), `"applied":true`) {
		t.Fatalf("i18n apply IDE failed: %d (%s)", cI18n, string(bI18n))
	}
	cRev, bRev, _ := doReq(t, http.MethodPost, base+"/api/v1/i18n/revert", srv.Token(), base, strings.NewReader(`{"target_id":"antigravity_ide"}`))
	if cRev != http.StatusOK || !strings.Contains(string(bRev), `"applied":false`) {
		t.Fatalf("i18n revert IDE failed: %d (%s)", cRev, string(bRev))
	}

	// 6. Shutdown
	cShut, _, _ := doReq(t, http.MethodPost, base+"/api/v1/shutdown", srv.Token(), base, strings.NewReader("{}"))
	if cShut != http.StatusOK {
		t.Fatalf("shutdown status=%d", cShut)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if shutdownCalled.Load() {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !shutdownCalled.Load() {
		t.Fatalf("expected OnShutdown callback invoked")
	}
}

func TestWebUI_DiagProbeURLMock(t *testing.T) {
	var targetHits atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	// 启动本地 Mock HTTP 上游代理（同时处理 HTTP CONNECT 与普通绝对 URI 请求）
	var upstreamHits atomic.Int64
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, aErr := upLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, rErr := http.ReadRequest(br)
				if rErr != nil {
					return
				}
				defer req.Body.Close()
				upstreamHits.Add(1)

				if strings.EqualFold(req.Method, http.MethodConnect) {
					dst, dErr := net.DialTimeout("tcp", req.RequestURI, 2*time.Second)
					if dErr != nil {
						_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
						return
					}
					defer dst.Close()
					_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
					var wg sync.WaitGroup
					wg.Add(2)
					go func() {
						defer wg.Done()
						_, _ = io.Copy(dst, br)
					}()
					go func() {
						defer wg.Done()
						_, _ = io.Copy(conn, dst)
					}()
					wg.Wait()
					return
				}

				targetURL := req.URL
				if targetURL.Host == "" {
					targetURL.Scheme = "http"
					targetURL.Host = req.Host
				}
				outReq, cErr := http.NewRequest(req.Method, targetURL.String(), req.Body)
				if cErr != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
					return
				}
				outReq.Header = req.Header.Clone()
				outReq.Header.Del("Proxy-Connection")
				hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
				resp, doErr := hc.Do(outReq)
				if doErr != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
					return
				}
				defer resp.Body.Close()
				_ = resp.Write(conn)
			}(c)
		}
	}()
	upPort := upLn.Addr().(*net.TCPAddr).Port

	srv, _, gw := setupTestServer(t, func(o *Options, _ string) {
		o.Config.Upstream = config.UpstreamConfig{
			Type: "http",
			Host: "127.0.0.1",
			Port: upPort,
		}
		_ = o.Gateway.SetUpstream(o.Config.Upstream)
	})
	_ = gw
	base := "http://" + srv.Addr()

	probePayload, _ := json.Marshal(map[string]any{
		"probe_url":      ts.URL + "/generate_204",
		"scan_upstreams": false,
		"timeout":        "4s",
	})
	code, body, _ := doReq(t, http.MethodPost, base+"/api/v1/diag/run", srv.Token(), base, bytes.NewReader(probePayload))
	if code != http.StatusOK {
		t.Fatalf("POST /api/v1/diag/run status=%d body=%s", code, string(body))
	}

	var rep diag.DiagReport
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatalf("unmarshal DiagReport: %v (%s)", err, string(body))
	}
	if rep.OverallStatus != diag.OverallHealthy {
		t.Fatalf("expected healthy diag report, got %+v", rep)
	}
	var e2eCheck *diag.CheckItem
	for i := range rep.Checks {
		if rep.Checks[i].Name == "e2e_probe" {
			e2eCheck = &rep.Checks[i]
			break
		}
	}
	if e2eCheck == nil || e2eCheck.Status != diag.CheckStatusOK {
		t.Fatalf("expected e2e_probe status=ok, got %+v (all=%+v)", e2eCheck, rep.Checks)
	}
	if targetHits.Load() < 1 || upstreamHits.Load() < 1 {
		t.Fatalf("expected mock target and upstream hit >= 1, got targetHits=%d upstreamHits=%d", targetHits.Load(), upstreamHits.Load())
	}
}

func TestWebUI_PostConfigConcurrentMergeNoRollback(t *testing.T) {
	srv, _, gw := setupTestServer(t, func(o *Options, _ string) {
		o.Config.Upstream = config.UpstreamConfig{
			Type:     "http",
			Host:     "127.0.0.1",
			Port:     19900,
			Username: "init-user",
			Password: "init-password",
		}
		o.Config.BypassHosts = []string{"localhost", "127.0.0.1", "::1"}
		_ = o.Gateway.SetUpstream(o.Config.Upstream)
	})
	base := "http://" + srv.Addr()

	const rounds = 12
	for r := 0; r < rounds; r++ {
		wantPort := 20000 + r
		wantUser := fmt.Sprintf("user-%d", r)
		wantPass := fmt.Sprintf("pass-%d", r)
		wantBypass := fmt.Sprintf("keep-%d.local", r)

		upPayload, _ := json.Marshal(map[string]any{
			"upstream": map[string]any{
				"type":     "http",
				"host":     "127.0.0.1",
				"port":     wantPort,
				"username": wantUser,
				"password": wantPass,
			},
		})
		bypassPayload, _ := json.Marshal(map[string]any{
			"bypass_hosts": []string{"localhost", "127.0.0.1", "::1", wantBypass},
		})

		startGate := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		var codeA, codeB int
		var bodyA, bodyB []byte

		go func() {
			defer wg.Done()
			<-startGate
			codeA, bodyA, _ = doReq(t, http.MethodPost, base+"/api/v1/config", srv.Token(), base, bytes.NewReader(upPayload))
		}()
		go func() {
			defer wg.Done()
			<-startGate
			codeB, bodyB, _ = doReq(t, http.MethodPost, base+"/api/v1/config", srv.Token(), base, bytes.NewReader(bypassPayload))
		}()

		close(startGate)
		wg.Wait()

		if codeA != http.StatusOK || codeB != http.StatusOK {
			t.Fatalf("round %d failed: codeA=%d (%s) codeB=%d (%s)", r, codeA, string(bodyA), codeB, string(bodyB))
		}

		// 1. 校验 GET /api/v1/config 同时保留最新 upstream 与 bypass_hosts
		gCode, gBody, _ := doReq(t, http.MethodGet, base+"/api/v1/config", srv.Token(), "", nil)
		if gCode != http.StatusOK {
			t.Fatalf("round %d GET config status=%d", r, gCode)
		}
		var apiCfg config.Config
		if err := json.Unmarshal(gBody, &apiCfg); err != nil {
			t.Fatalf("round %d unmarshal GET config: %v", r, err)
		}
		if apiCfg.Upstream.Port != wantPort || apiCfg.Upstream.Username != wantUser || !apiCfg.Upstream.PasswordSet {
			t.Fatalf("round %d API upstream lost or rolled back: got=%+v wantPort=%d wantUser=%q", r, apiCfg.Upstream, wantPort, wantUser)
		}
		if !containsStr(apiCfg.BypassHosts, wantBypass) {
			t.Fatalf("round %d API bypass_hosts lost %q: got=%v", r, wantBypass, apiCfg.BypassHosts)
		}

		// 2. 校验磁盘 config.json 与内存网关同时一致
		diskCfg, err := config.Load(srv.configPath)
		if err != nil {
			t.Fatalf("round %d config.Load: %v", r, err)
		}
		if diskCfg.Upstream.Port != wantPort || diskCfg.Upstream.Username != wantUser || diskCfg.Upstream.Password != wantPass {
			t.Fatalf("round %d disk upstream mismatch: got=%+v", r, diskCfg.Upstream)
		}
		if !containsStr(diskCfg.BypassHosts, wantBypass) {
			t.Fatalf("round %d disk bypass_hosts lost %q: got=%v", r, wantBypass, diskCfg.BypassHosts)
		}
		gwUp := gw.Upstream()
		if gwUp.Port != wantPort || gwUp.Username != wantUser || gwUp.Password != wantPass {
			t.Fatalf("round %d gateway upstream diverged from config: got=%+v", r, gwUp)
		}
	}
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func assertNoPanicLeak(t *testing.T, body []byte) {
	t.Helper()
	s := string(body)
	if strings.Contains(s, "goroutine ") || strings.Contains(s, "panic:") {
		t.Fatalf("response leaked panic/stacktrace: %s", s)
	}
}

func TestWebUI_ExtendedEndpointsAndAccountAuthNoTokenLeak(t *testing.T) {
	// 启动 mock 上游代理 + mock OAuth2 桩
	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "secret-at-never-leak",
				"token_type":    "Bearer",
				"refresh_token": "1//secret-rt-never-leak",
				"expires_in":    3600,
				"scope":         strings.Join(accountauth.StandardScopes, " "),
				"id_token": func() string {
					h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
					p := base64.RawURLEncoding.EncodeToString([]byte(`{"email":"webui-oauth@example.com"}`))
					return h + "." + p + ".sig"
				}(),
			})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "webui-oauth@example.com"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOAuth.Close()

	// 本地 mock HTTP 上游代理
	mockUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			dst, err := net.DialTimeout("tcp", r.Host, 3*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj := w.(http.Hijacker)
			w.WriteHeader(http.StatusOK)
			c, _, _ := hj.Hijack()
			go func() { _, _ = io.Copy(dst, c); _ = dst.Close() }()
			go func() { _, _ = io.Copy(c, dst); _ = c.Close() }()
			return
		}
		targetURL := r.RequestURI
		if !strings.HasPrefix(targetURL, "http") {
			targetURL = "http://" + r.Host + r.RequestURI
		}
		req, _ := http.NewRequestWithContext(r.Context(), r.Method, targetURL, r.Body)
		req.Header = r.Header.Clone()
		hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 15 * time.Second}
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
	defer mockUp.Close()
	upURL, _ := url.Parse(mockUp.URL)
	upHost, upPortStr, _ := net.SplitHostPort(upURL.Host)
	var upPort int
	_, _ = fmt.Sscanf(upPortStr, "%d", &upPort)

	hostHome := t.TempDir()
	_ = accountauth.WriteSandboxTokens(hostHome, &accountauth.SandboxTokenFile{
		Token: accountauth.SandboxOAuthToken{
			AccessToken:  "local-at-never-leak",
			TokenType:    "Bearer",
			RefreshToken: "1//local-rt-never-leak",
		},
		AuthMethod: "consumer",
		IDToken: func() string {
			h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
			p := base64.RawURLEncoding.EncodeToString([]byte(`{"email":"host-local@example.com"}`))
			return h + "." + p + ".sig"
		}(),
	})

	srv, _, gw := setupTestServer(t, func(o *Options, _ string) {
		o.HostHome = hostHome
		o.OAuthClient = &accountauth.OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"}
		o.OAuthEndpoints = accountauth.OAuthEndpoints{
			AuthURL:     mockOAuth.URL + "/auth",
			TokenURL:    mockOAuth.URL + "/token",
			UserInfoURL: mockOAuth.URL + "/userinfo",
		}
		o.Config.Upstream = config.UpstreamConfig{
			Type: "http",
			Host: upHost,
			Port: upPort,
		}
		_ = o.Gateway.SetUpstream(o.Config.Upstream)
	})
	base := "http://" + srv.Addr()

	// 1. GET /api/v1/health 新增 memory_mb 与 upstream_summary
	c, b, _ := doReq(t, http.MethodGet, base+"/api/v1/health", srv.Token(), "", nil)
	if c != http.StatusOK || !strings.Contains(string(b), "memory_mb") || !strings.Contains(string(b), "upstream_summary") {
		t.Fatalf("health missing extended fields: code=%d body=%s", c, string(b))
	}

	// 2. POST /api/v1/config ui 局部合并（设置 auto_start=true 保留 close_to_tray=true）
	c, b, _ = doReq(t, http.MethodPost, base+"/api/v1/config", srv.Token(), base, strings.NewReader(`{"ui":{"auto_start":true}}`))
	if c != http.StatusOK {
		t.Fatalf("POST ui config failed: %d (%s)", c, string(b))
	}
	var cfgResp config.Config
	_ = json.Unmarshal(b, &cfgResp)
	if !cfgResp.UI.AutoStart || !cfgResp.UI.CloseToTray {
		t.Fatalf("partial ui config merge mismatch: %+v", cfgResp.UI)
	}

	// 3. POST /api/v1/gateway/toggle 停止与重启
	c, b, _ = doReq(t, http.MethodPost, base+"/api/v1/gateway/toggle", srv.Token(), base, strings.NewReader(`{"action":"stop"}`))
	if c != http.StatusOK || gw.Stats().Running {
		t.Fatalf("gateway toggle stop failed: code=%d running=%v body=%s", c, gw.Stats().Running, string(b))
	}
	c, b, _ = doReq(t, http.MethodPost, base+"/api/v1/gateway/toggle", srv.Token(), base, strings.NewReader(`{"action":"start"}`))
	if c != http.StatusOK || !gw.Stats().Running {
		t.Fatalf("gateway toggle start failed: code=%d running=%v body=%s", c, gw.Stats().Running, string(b))
	}

	// 4. GET /api/v1/i18n/status
	c, b, _ = doReq(t, http.MethodGet, base+"/api/v1/i18n/status", srv.Token(), "", nil)
	if c != http.StatusOK || !strings.Contains(string(b), `"cli"`) {
		t.Fatalf("i18n status failed: %d (%s)", c, string(b))
	}

	// 5. POST /api/v1/processes/stop 拒绝非目标 PID
	c, _, _ = doReq(t, http.MethodPost, base+"/api/v1/processes/stop", srv.Token(), base, strings.NewReader(`{"pid":999999}`))
	if c != http.StatusForbidden {
		t.Fatalf("expected 403 for non-target PID, got %d", c)
	}

	// 6. 02B Local Sources & Import（绝不回传 Token）
	c, b, _ = doReq(t, http.MethodGet, base+"/api/v1/accounts/local-sources", srv.Token(), "", nil)
	if c != http.StatusOK || !strings.Contains(string(b), "host-local@example.com") {
		t.Fatalf("local-sources failed: %d (%s)", c, string(b))
	}
	if strings.Contains(string(b), "local-rt-never-leak") || strings.Contains(string(b), "local-at-never-leak") {
		t.Fatalf("token leaked in local-sources: %s", string(b))
	}
	c, b, _ = doReq(t, http.MethodPost, base+"/api/v1/accounts/import/local", srv.Token(), base, strings.NewReader(`{"source_id":"file_jetski","account_name":"本机导入号"}`))
	if c != http.StatusOK || !strings.Contains(string(b), "host-local@example.com") {
		t.Fatalf("import/local failed: %d (%s)", c, string(b))
	}
	if strings.Contains(string(b), "local-rt-never-leak") || strings.Contains(string(b), "local-at-never-leak") {
		t.Fatalf("token leaked in import/local response: %s", string(b))
	}

	// 7. 02B OAuth Prepare + 手动 Callback + 绝不回传 Token
	c, b, _ = doReq(t, http.MethodPost, base+"/api/v1/accounts/oauth/prepare", srv.Token(), base, strings.NewReader(`{"account_name":"OAuth号"}`))
	if c != http.StatusOK {
		t.Fatalf("oauth/prepare failed: %d (%s)", c, string(b))
	}
	var prep accountauth.PreparedOAuthFlow
	_ = json.Unmarshal(b, &prep)
	uAuth, _ := url.Parse(prep.AuthURL)
	state := uAuth.Query().Get("state")

	cbBody, _ := json.Marshal(map[string]string{
		"flow_id":      prep.FlowID,
		"callback_url": prep.RedirectURI + "?code=c1&state=" + url.QueryEscape(state),
	})
	c, b, _ = doReq(t, http.MethodPost, base+"/api/v1/accounts/oauth/callback", srv.Token(), base, bytes.NewReader(cbBody))
	if c != http.StatusOK || !strings.Contains(string(b), "webui-oauth@example.com") {
		t.Fatalf("oauth/callback failed: %d (%s)", c, string(b))
	}
	if strings.Contains(string(b), "secret-rt-never-leak") || strings.Contains(string(b), "secret-at-never-leak") {
		t.Fatalf("token leaked in oauth/callback response: %s", string(b))
	}

	// 8. 02B Token Import（拒绝 ---- & 正常导入不回传 Token）
	c, _, _ = doReq(t, http.MethodPost, base+"/api/v1/accounts/import/token", srv.Token(), base, strings.NewReader(`{"raw_input":"a----b----1//x"}`))
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 for ---- format, got %d", c)
	}
	c, b, _ = doReq(t, http.MethodPost, base+"/api/v1/accounts/import/token", srv.Token(), base, strings.NewReader(`{"account_name":"Token号","raw_input":"1//my-rt","verify_online":true}`))
	if c != http.StatusOK || !strings.Contains(string(b), "webui-oauth@example.com") {
		t.Fatalf("import/token failed: %d (%s)", c, string(b))
	}
	if strings.Contains(string(b), "secret-rt-never-leak") || strings.Contains(string(b), "secret-at-never-leak") {
		t.Fatalf("token leaked in import/token response: %s", string(b))
	}

	// 9. 本机导入指定 custom 上游配置非法时必须直接返回 400 JSON，绝不静默吞错退回无代理
	c, b, _ = doReq(t, http.MethodPost, base+"/api/v1/accounts/import/local", srv.Token(), base, strings.NewReader(`{"source_id":"file_jetski","account_name":"坏代理","upstream_mode":"custom","custom_upstream":{"type":"ftp","host":"127.0.0.1","port":18080}}`))
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 when custom upstream in import/local is invalid, got %d (%s)", c, string(b))
	}
	c, b, _ = doReq(t, http.MethodPost, base+"/api/v1/accounts/import/local", srv.Token(), base, strings.NewReader(`{"source_id":"file_jetski","account_name":"缺代理","upstream_mode":"custom"}`))
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 when custom upstream is nil in import/local, got %d (%s)", c, string(b))
	}

	// 10. GET /api/v1/targets 后连续调用 GET /api/v1/profiles 命中基线缓存且结构完整
	c, _, _ = doReq(t, http.MethodGet, base+"/api/v1/targets", srv.Token(), "", nil)
	if c != http.StatusOK {
		t.Fatalf("GET targets failed: %d", c)
	}
	c, b, _ = doReq(t, http.MethodGet, base+"/api/v1/profiles", srv.Token(), "", nil)
	if c != http.StatusOK || !strings.Contains(string(b), `"profiles"`) {
		t.Fatalf("GET profiles after targets failed: %d (%s)", c, string(b))
	}
}

func TestWebUI_DeleteActiveProfile409KeepsManagedGatewayAndHandlesRace(t *testing.T) {
	goExe, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("LookPath(go): %v", err)
	}

	// 1. 编译长驻睡眠 stub，用于触发活跃 Profile 检测
	stubDir := t.TempDir()
	stopDir := t.TempDir()
	stopFlag := filepath.Join(stopDir, "stop.flag")
	t.Cleanup(func() {
		_ = os.WriteFile(stopFlag, []byte("stop"), 0o644)
		time.Sleep(150 * time.Millisecond)
	})
	stubSrc := filepath.Join(stubDir, "stub_sleep_ide.go")
	stubName := "antigravity-ide"
	if runtime.GOOS == "windows" {
		stubName = "Antigravity IDE.exe"
	}
	stubExe := filepath.Join(stubDir, stubName)
	stubCode := fmt.Sprintf("package main\nimport (\n\t\"os\"\n\t\"time\"\n)\nfunc main() {\n\tfor i := 0; i < 300; i++ {\n\t\tif _, err := os.Stat(%q); err == nil {\n\t\t\treturn\n\t\t}\n\t\ttime.Sleep(100 * time.Millisecond)\n\t}\n}\n", stopFlag)
	_ = os.WriteFile(stubSrc, []byte(stubCode), 0o644)
	buildCmd := exec.Command(goExe, "build", "-o", stubExe, stubSrc)
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build sleep stub failed: %v\n%s", bErr, string(out))
	}

	// 2. 启动本地 mock 目标服务与 mock HTTP 上游代理
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "upstream-alive")
	}))
	defer ts.Close()

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, aErr := upLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, rErr := http.ReadRequest(br)
				if rErr != nil {
					return
				}
				defer req.Body.Close()
				if strings.EqualFold(req.Method, http.MethodConnect) {
					dst, dErr := net.DialTimeout("tcp", req.RequestURI, 2*time.Second)
					if dErr != nil {
						_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
						return
					}
					defer dst.Close()
					_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
					var wg sync.WaitGroup
					wg.Add(2)
					go func() { defer wg.Done(); _, _ = io.Copy(dst, br) }()
					go func() { defer wg.Done(); _, _ = io.Copy(conn, dst) }()
					wg.Wait()
					return
				}
				targetURL := req.URL
				if targetURL.Host == "" {
					targetURL.Scheme = "http"
					targetURL.Host = req.Host
				}
				outReq, _ := http.NewRequest(req.Method, targetURL.String(), req.Body)
				hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
				resp, doErr := hc.Do(outReq)
				if doErr != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer resp.Body.Close()
				_ = resp.Write(conn)
			}(c)
		}
	}()
	upPort := upLn.Addr().(*net.TCPAddr).Port

	srv, _, _ := setupTestServer(t, func(o *Options, _ string) {
		o.Config.TargetOverrides["antigravity_ide"] = stubExe
		o.Config.TargetOverrides["antigravity"] = filepath.Join(stubDir, "unused-desktop.exe")
		o.Config.TargetOverrides["agy"] = filepath.Join(stubDir, "unused-cli.exe")
	})
	base := "http://" + srv.Addr()

	profBody, _ := json.Marshal(map[string]any{
		"id":            "race-prof",
		"name":          "并发防误停测试",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type": "http",
			"host": "127.0.0.1",
			"port": upPort,
		},
	})
	cProf, bProf, _ := doReqWithTimeout(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base, bytes.NewReader(profBody), 30*time.Second)
	if cProf != http.StatusCreated {
		t.Fatalf("create profile failed: %d (%s)", cProf, string(bProf))
	}

	// 3. 启动绑定该 Profile 的活跃进程，触发按需创建专属托管网关
	cLaunch, bLaunch, _ := doReqWithTimeout(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base,
		strings.NewReader(`{"target_id":"antigravity_ide","profile_id":"race-prof"}`), 30*time.Second)
	if cLaunch != http.StatusOK {
		t.Fatalf("launch active profile failed: %d (%s)", cLaunch, string(bLaunch))
	}
	var launchResp struct {
		PID        int    `json:"pid"`
		ListenAddr string `json:"listen_addr"`
	}
	if err := json.Unmarshal(bLaunch, &launchResp); err != nil || launchResp.PID <= 0 || launchResp.ListenAddr == "" {
		t.Fatalf("unexpected launch response: %s (err=%v)", string(bLaunch), err)
	}
	t.Cleanup(func() {
		if p, fErr := os.FindProcess(launchResp.PID); fErr == nil {
			defer p.Release()
			_ = p.Kill()
		}
	})

	psInit, _ := exec.Command("ps", "-ww", "-p", strconv.Itoa(launchResp.PID), "-o", "pid=,ppid=,stat=,comm=,args=").CombinedOutput()
	actInit, actInitErr := launcher.IsProfileActive(context.Background(), srv.configDir, "race-prof", launcher.ProfileActiveOptions{NoRegistry: true})

	// 4. 并发调用 DELETE 与 UPDATE：必须全部拒绝删除 (409) 且绝不误停活跃专属托管网关
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, body, _ := doReqWithTimeout(t, http.MethodDelete, base+"/api/v1/profiles/race-prof", srv.Token(), base, nil, 30*time.Second)
			if code != http.StatusConflict {
				psOut, _ := exec.Command("ps", "-ww", "-p", strconv.Itoa(launchResp.PID), "-o", "pid=,ppid=,stat=,comm=,args=").CombinedOutput()
				t.Errorf("expected 409 Conflict deleting active profile, got %d (%s) pid=%d psInit=%q actInit=(%v,%v) ps=%q", code, string(body), launchResp.PID, string(psInit), actInit, actInitErr, string(psOut))
			}
		}()
	}
	wg.Wait()

	snap := srv.ProfileListenersSnapshot()
	if gotAddr, ok := snap["race-prof"]; !ok || gotAddr != launchResp.ListenAddr {
		t.Fatalf("managed gateway was stopped or removed on 409 Conflict! want=%q snap=%+v", launchResp.ListenAddr, snap)
	}

	// 验证专属托管网关仍然真实存活并能穿透代理流量
	gwURL, _ := url.Parse("http://" + launchResp.ListenAddr)
	proxiedHC := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(gwURL)},
		Timeout:   4 * time.Second,
	}
	resp, err := proxiedHC.Get(ts.URL + "/ping")
	if err != nil {
		t.Fatalf("managed profile gateway stopped responding after 409 DELETE: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(respBody) != "upstream-alive" {
		t.Fatalf("unexpected proxied response after 409 DELETE: status=%d body=%q", resp.StatusCode, string(respBody))
	}

	// 5. 停止活跃进程后，再次 DELETE 应返回 200 并清理回收专属网关
	cStop, bStop, _ := doReq(t, http.MethodPost, base+"/api/v1/processes/stop", srv.Token(), base,
		strings.NewReader(fmt.Sprintf(`{"pid":%d}`, launchResp.PID)))
	if cStop != http.StatusOK {
		t.Fatalf("stop process failed: %d (%s)", cStop, string(bStop))
	}

	deadline := time.Now().Add(5 * time.Second)
	var deleted bool
	for time.Now().Before(deadline) {
		cDel, _, _ := doReq(t, http.MethodDelete, base+"/api/v1/profiles/race-prof", srv.Token(), base, nil)
		if cDel == http.StatusOK {
			deleted = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !deleted {
		t.Fatalf("expected DELETE /api/v1/profiles/race-prof to succeed after process exited")
	}
	if snapAfter := srv.ProfileListenersSnapshot(); len(snapAfter) != 0 {
		t.Fatalf("expected managed gateway removed after successful DELETE, got %+v", snapAfter)
	}
}

func startTestMockCDP(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]string{
			{
				"id":                   "page-1",
				"type":                 "page",
				"title":                "Antigravity",
				"url":                  "http://127.0.0.1/app",
				"webSocketDebuggerUrl": fmt.Sprintf("ws://127.0.0.1:%d/devtools/page/page-1", port),
			},
		})
	})
	mux.HandleFunc("/devtools/page/", func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Sec-WebSocket-Key")
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, rw, hErr := hj.Hijack()
		if hErr != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")
		br := rw.Reader
		for {
			var hdr [2]byte
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				return
			}
			op := hdr[0] & 0x0F
			masked := (hdr[1] & 0x80) != 0
			n := uint64(hdr[1] & 0x7F)
			if n == 126 {
				var ext [2]byte
				if _, err := io.ReadFull(br, ext[:]); err != nil {
					return
				}
				n = uint64(binary.BigEndian.Uint16(ext[:]))
			} else if n == 127 {
				var ext [8]byte
				if _, err := io.ReadFull(br, ext[:]); err != nil {
					return
				}
				n = binary.BigEndian.Uint64(ext[:])
			}
			var mask [4]byte
			if masked {
				if _, err := io.ReadFull(br, mask[:]); err != nil {
					return
				}
			}
			payload := make([]byte, n)
			if _, err := io.ReadFull(br, payload); err != nil {
				return
			}
			if masked {
				for i := range payload {
					payload[i] ^= mask[i%4]
				}
			}
			if op == 0x8 {
				return
			}
			var req struct {
				ID     int64  `json:"id"`
				Method string `json:"method"`
			}
			if json.Unmarshal(payload, &req) != nil {
				continue
			}
			var result any = map[string]any{}
			if req.Method == "Page.addScriptToEvaluateOnNewDocument" {
				result = map[string]any{"identifier": "mock-s1"}
			} else if req.Method == "Runtime.evaluate" {
				result = map[string]any{"result": map[string]any{"type": "boolean", "value": true}}
			}
			respBytes, _ := json.Marshal(map[string]any{"id": req.ID, "result": result})
			var outHdr [10]byte
			outHdr[0] = 0x81
			hlen := 2
			if len(respBytes) <= 125 {
				outHdr[1] = byte(len(respBytes))
			} else {
				outHdr[1] = 126
				binary.BigEndian.PutUint16(outHdr[2:4], uint16(len(respBytes)))
				hlen = 4
			}
			_, _ = conn.Write(outHdr[:hlen])
			_, _ = conn.Write(respBytes)
		}
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = ln.Close()
	})
	return port
}

func TestWebUI_I18nApplyAndStatusProfileIgnoresGlobalCDPPort(t *testing.T) {
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := deadLn.Addr().(*net.TCPAddr).Port
	_ = deadLn.Close()

	cdpPort := startTestMockCDP(t)

	srv, cfgDir, _ := setupTestServer(t, func(o *Options, _ string) {
		o.Config.Localization.DesktopCDPPort = deadPort
	})
	base := "http://" + srv.Addr()

	// 创建 Profile 并写入其隔离 desktop-data/DevToolsActivePort
	cProf, bProf, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base,
		strings.NewReader(`{"id":"prof-cdp","name":"CDP隔离"}`))
	if cProf != http.StatusCreated {
		t.Fatalf("create profile failed: %d (%s)", cProf, string(bProf))
	}
	dirs, err := launcher.EnsureProfileDirs(cfgDir, "prof-cdp")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dirs.DesktopData, "DevToolsActivePort"),
		[]byte(fmt.Sprintf("%d\n/devtools/browser/1\n", cdpPort)), 0o644)

	// 1. GET /api/v1/i18n/status?profile_id=prof-cdp 必须解析 Profile DevToolsActivePort 而非全局 deadPort
	cSt, bSt, _ := doReq(t, http.MethodGet, base+"/api/v1/i18n/status?profile_id=prof-cdp", srv.Token(), "", nil)
	if cSt != http.StatusOK || !strings.Contains(string(bSt), `"applied":true`) {
		t.Fatalf("expected profile i18n status applied=true via profile DevToolsActivePort, got %d (%s)", cSt, string(bSt))
	}

	// 2. POST /api/v1/i18n/apply (profile_id=prof-cdp, cdp_port=0) 必须命中 cdpPort 而非 deadPort
	cApp, bApp, _ := doReq(t, http.MethodPost, base+"/api/v1/i18n/apply", srv.Token(), base,
		strings.NewReader(`{"target_id":"antigravity","profile_id":"prof-cdp","cdp_port":0}`))
	if cApp != http.StatusOK || !strings.Contains(string(bApp), fmt.Sprintf("CDP 端口 %d", cdpPort)) {
		t.Fatalf("expected profile i18n apply on %d, got %d (%s)", cdpPort, cApp, string(bApp))
	}

	cRev, bRev, _ := doReq(t, http.MethodPost, base+"/api/v1/i18n/revert", srv.Token(), base,
		strings.NewReader(`{"target_id":"antigravity","profile_id":"prof-cdp"}`))
	if cRev != http.StatusOK || !strings.Contains(string(bRev), fmt.Sprintf("CDP 端口 %d", cdpPort)) {
		t.Fatalf("expected profile i18n revert on %d, got %d (%s)", cdpPort, cRev, string(bRev))
	}

	// 3. 未指定 profile_id 时仍回退全局 DesktopCDPPort (deadPort) 并报错
	cGlobal, _, _ := doReq(t, http.MethodPost, base+"/api/v1/i18n/apply", srv.Token(), base,
		strings.NewReader(`{"target_id":"antigravity"}`))
	if cGlobal != http.StatusBadRequest {
		t.Fatalf("expected global i18n apply without profile_id to hit dead global port and fail 400, got %d", cGlobal)
	}
}

func TestWebUI_ConcurrentWaitLaunchAndDeleteProfileNoTOCTOU(t *testing.T) {
	goExe, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("LookPath(go): %v", err)
	}

	stubDir := t.TempDir()
	stubSrc := filepath.Join(stubDir, "stub_wait_ide.go")
	stubName := "antigravity-ide"
	if runtime.GOOS == "windows" {
		stubName = "Antigravity IDE.exe"
	}
	stubExe := filepath.Join(stubDir, stubName)
	_ = os.WriteFile(stubSrc, []byte("package main\nimport \"time\"\nfunc main() { time.Sleep(900 * time.Millisecond) }\n"), 0o644)
	buildCmd := exec.Command(goExe, "build", "-o", stubExe, stubSrc)
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build wait stub failed: %v\n%s", bErr, string(out))
	}

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, aErr := upLn.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	upPort := upLn.Addr().(*net.TCPAddr).Port

	srv, _, _ := setupTestServer(t, func(o *Options, _ string) {
		o.Config.TargetOverrides["antigravity_ide"] = stubExe
	})
	base := "http://" + srv.Addr()

	for round := 0; round < 3; round++ {
		pid := fmt.Sprintf("wait-toctou-%d", round)
		profBody, _ := json.Marshal(map[string]any{
			"id":            pid,
			"name":          pid,
			"upstream_mode": "custom",
			"custom_upstream": map[string]any{
				"type": "http",
				"host": "127.0.0.1",
				"port": upPort,
			},
		})
		cCreate, bCreate, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base, bytes.NewReader(profBody))
		if cCreate != http.StatusCreated {
			t.Fatalf("round %d create failed: %d (%s)", round, cCreate, string(bCreate))
		}

		type resPair struct {
			code    int
			body    string
			elapsed time.Duration
		}
		launchCh := make(chan resPair, 1)
		delCh := make(chan resPair, 1)
		tRound := time.Now()
		var psSnap []byte

		go func() {
			c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base,
				strings.NewReader(fmt.Sprintf(`{"target_id":"antigravity_ide","profile_id":%q,"wait":true}`, pid)))
			launchCh <- resPair{code: c, body: string(b), elapsed: time.Since(tRound)}
		}()
		go func(delay time.Duration) {
			if delay > 0 {
				time.Sleep(delay)
			}
			psSnap, _ = exec.Command("ps", "-axww", "-o", "pid=,ppid=,stat=,comm=,args=").CombinedOutput()
			c, b, _ := doReq(t, http.MethodDelete, base+"/api/v1/profiles/"+pid, srv.Token(), base, nil)
			delCh <- resPair{code: c, body: string(b), elapsed: time.Since(tRound)}
		}(time.Duration(round*15) * time.Millisecond)

		delRes := <-delCh
		launchRes := <-launchCh

		// 不变量：绝不可能出现 launch=200 且同时 delete=200 的 TOCTOU 竞争结果
		if delRes.code == http.StatusOK && launchRes.code == http.StatusOK {
			t.Fatalf("round %d TOCTOU detected: both wait-launch (%s) and DELETE (%s) succeeded concurrently! launchBody=%s delBody=%s psHasIDE=%v",
				round, launchRes.elapsed, delRes.elapsed, launchRes.body, delRes.body, strings.Contains(string(psSnap), "antigravity-ide"))
		}
		if launchRes.code == http.StatusOK && delRes.code != http.StatusConflict {
			t.Fatalf("round %d expected 409 Conflict when DELETE raced with active wait-launch, got del=%d (%s)", round, delRes.code, delRes.body)
		}
		if delRes.code == http.StatusOK && launchRes.code != http.StatusNotFound {
			t.Fatalf("round %d expected 404 when DELETE won lock before launch, got launch=%d (%s)", round, launchRes.code, launchRes.body)
		}

		// 若本轮 launch 赢了（del 返回 409），等待进程退出后应可正常删除并清理托管网关
		if delRes.code != http.StatusOK {
			cDel2, bDel2, _ := doReq(t, http.MethodDelete, base+"/api/v1/profiles/"+pid, srv.Token(), base, nil)
			if cDel2 != http.StatusOK {
				t.Fatalf("round %d cleanup DELETE after wait finished failed: %d (%s)", round, cDel2, string(bDel2))
			}
		}
	}
	if snap := srv.ProfileListenersSnapshot(); len(snap) != 0 {
		t.Fatalf("expected all managed profile gateways cleaned up, got %+v", snap)
	}
}

func TestWebUI_OAuthStatusAndManualCallbackConcurrencyIdempotent(t *testing.T) {
	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			time.Sleep(35 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "race-at-never-leak",
				"token_type":    "Bearer",
				"refresh_token": "1//race-rt-never-leak",
				"expires_in":    3600,
				"scope":         strings.Join(accountauth.StandardScopes, " "),
				"id_token": func() string {
					h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
					p := base64.RawURLEncoding.EncodeToString([]byte(`{"email":"race-oauth@example.com"}`))
					return h + "." + p + ".sig"
				}(),
			})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "race-oauth@example.com"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOAuth.Close()

	mockUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			dst, err := net.DialTimeout("tcp", r.Host, 3*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj := w.(http.Hijacker)
			w.WriteHeader(http.StatusOK)
			c, _, _ := hj.Hijack()
			go func() { _, _ = io.Copy(dst, c); _ = dst.Close() }()
			go func() { _, _ = io.Copy(c, dst); _ = c.Close() }()
			return
		}
		targetURL := r.RequestURI
		if !strings.HasPrefix(targetURL, "http") {
			targetURL = "http://" + r.Host + r.RequestURI
		}
		req, _ := http.NewRequestWithContext(r.Context(), r.Method, targetURL, r.Body)
		req.Header = r.Header.Clone()
		hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 10 * time.Second}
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
	defer mockUp.Close()
	upURL, _ := url.Parse(mockUp.URL)
	upHost, upPortStr, _ := net.SplitHostPort(upURL.Host)
	var upPort int
	_, _ = fmt.Sscanf(upPortStr, "%d", &upPort)

	srv, _, _ := setupTestServer(t, func(o *Options, _ string) {
		o.OAuthClient = &accountauth.OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"}
		o.OAuthEndpoints = accountauth.OAuthEndpoints{
			AuthURL:     mockOAuth.URL + "/auth",
			TokenURL:    mockOAuth.URL + "/token",
			UserInfoURL: mockOAuth.URL + "/userinfo",
		}
		o.Config.Upstream = config.UpstreamConfig{Type: "http", Host: upHost, Port: upPort}
		_ = o.Gateway.SetUpstream(o.Config.Upstream)
	})
	base := "http://" + srv.Addr()

	cPrep, bPrep, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/oauth/prepare", srv.Token(), base,
		strings.NewReader(`{"account_name":"并发OAuth号"}`))
	if cPrep != http.StatusOK {
		t.Fatalf("oauth prepare failed: %d (%s)", cPrep, string(bPrep))
	}
	var prep accountauth.PreparedOAuthFlow
	if err := json.Unmarshal(bPrep, &prep); err != nil {
		t.Fatal(err)
	}
	uAuth, _ := url.Parse(prep.AuthURL)
	state := uAuth.Query().Get("state")
	cbURL := prep.RedirectURI + "?code=c-race&state=" + url.QueryEscape(state)

	// 先触发浏览器回环回调，再立刻高并发压测 /status 与手动 /callback 抢占
	respBrowser, err := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}).Get(cbURL)
	if err != nil {
		t.Fatalf("browser callback request failed: %v", err)
	}
	_ = respBrowser.Body.Close()

	const workers = 8
	var wg sync.WaitGroup
	profileIDs := make(chan string, workers*2)
	cbBody, _ := json.Marshal(map[string]string{
		"flow_id":      prep.FlowID,
		"callback_url": cbURL,
	})

	for i := 0; i < workers; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for tries := 0; tries < 25; tries++ {
				c, b, _ := doReq(t, http.MethodGet, base+"/api/v1/accounts/oauth/status?flow_id="+url.QueryEscape(prep.FlowID), srv.Token(), "", nil)
				if c != http.StatusOK {
					t.Errorf("oauth/status unexpected HTTP %d: %s", c, string(b))
					return
				}
				if strings.Contains(string(b), "race-rt-never-leak") || strings.Contains(string(b), "race-at-never-leak") {
					t.Errorf("token leaked in oauth/status: %s", string(b))
				}
				var st struct {
					Status  string            `json:"status"`
					Profile *launcher.Profile `json:"profile"`
				}
				_ = json.Unmarshal(b, &st)
				if st.Status == accountauth.OAuthStatusCompleted {
					if st.Profile == nil || st.Profile.ID == "" || st.Profile.Name != "并发OAuth号" {
						t.Errorf("completed oauth/status returned nil or zero-value profile: %+v", st.Profile)
					} else {
						profileIDs <- st.Profile.ID
					}
					return
				}
				time.Sleep(15 * time.Millisecond)
			}
			t.Errorf("oauth/status did not observe completed state in time")
		}()
		go func() {
			defer wg.Done()
			c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/oauth/callback", srv.Token(), base, bytes.NewReader(cbBody))
			if c != http.StatusOK {
				t.Errorf("oauth/callback unexpected HTTP %d: %s", c, string(b))
				return
			}
			if strings.Contains(string(b), "race-rt-never-leak") || strings.Contains(string(b), "race-at-never-leak") {
				t.Errorf("token leaked in oauth/callback: %s", string(b))
			}
			var cbResp struct {
				Profile *launcher.Profile `json:"profile"`
			}
			_ = json.Unmarshal(b, &cbResp)
			if cbResp.Profile == nil || cbResp.Profile.ID == "" || cbResp.Profile.Name != "并发OAuth号" {
				t.Errorf("oauth/callback returned nil or zero-value profile: %+v", cbResp.Profile)
			} else {
				profileIDs <- cbResp.Profile.ID
			}
		}()
	}
	wg.Wait()
	close(profileIDs)

	var firstID string
	for id := range profileIDs {
		if firstID == "" {
			firstID = id
		} else if id != firstID {
			t.Fatalf("concurrent status/callback produced multiple profiles: %q vs %q", firstID, id)
		}
	}
	if firstID == "" {
		t.Fatalf("expected at least one completed profile ID")
	}

	cList, bList, _ := doReq(t, http.MethodGet, base+"/api/v1/profiles", srv.Token(), "", nil)
	if cList != http.StatusOK {
		t.Fatalf("list profiles failed: %d (%s)", cList, string(bList))
	}
	var listResp struct {
		Profiles []launcher.Profile `json:"profiles"`
	}
	_ = json.Unmarshal(bList, &listResp)
	if len(listResp.Profiles) != 1 || listResp.Profiles[0].ID != firstID || listResp.Profiles[0].Name != "并发OAuth号" {
		t.Fatalf("expected exactly 1 deduplicated profile %q, got %+v", firstID, listResp.Profiles)
	}
}

func TestWebUI_DeleteActiveProfileDefaultModeNonStandardPathReturns409(t *testing.T) {
	if runtime.GOOS != "windows" {
		return
	}
	goExe, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("LookPath(go): %v", err)
	}

	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	t.Setenv("AGY_PROXY_CONFIG_DIR", cfgDir)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "")
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "empty-local"))
	t.Setenv("APPDATA", filepath.Join(root, "empty-roaming"))
	t.Setenv("USERPROFILE", filepath.Join(root, "empty-home"))
	t.Setenv("PATH", "")

	// 编译位于非 LOCALAPPDATA 目录且未配置 target_overrides 的 Antigravity.exe
	stubDir := filepath.Join(root, "nonstd-install", "Antigravity")
	_ = os.MkdirAll(stubDir, 0o755)
	stubSrc := filepath.Join(root, "stub_desk_sleep.go")
	stubExe := filepath.Join(stubDir, "Antigravity.exe")
	_ = os.WriteFile(stubSrc, []byte("package main\nimport \"time\"\nfunc main() { time.Sleep(30 * time.Second) }\n"), 0o644)
	buildCmd := exec.Command(goExe, "build", "-o", stubExe, stubSrc)
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build desktop stub failed: %v\n%s", bErr, string(out))
	}

	cfg := config.DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	cfgPath := filepath.Join(cfgDir, config.ConfigFileName)
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = gw.Stop(ctx)
	})

	srv, err := NewServer(Options{
		ListenAddr: "127.0.0.1:0",
		ConfigDir:  cfgDir,
		ConfigPath: cfgPath,
		Token:      "test-default-mode-token",
		NoRegistry: false,
		Gateway:    gw,
		Config:     cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})
	base := "http://" + srv.Addr()

	// 创建 Profile 并直接启动绑定到该 Profile 的非标准路径 Antigravity.exe 主进程
	cProf, bProf, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base,
		strings.NewReader(`{"id":"p-reg-default","name":"默认模式活跃检查"}`))
	if cProf != http.StatusCreated {
		t.Fatalf("create profile failed: %d (%s)", cProf, string(bProf))
	}
	dirs, err := launcher.EnsureProfileDirs(cfgDir, "p-reg-default")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(stubExe, "--user-data-dir="+dirs.DesktopData)
	cmd.Env = []string{
		"USERPROFILE=" + dirs.Home,
		"HOME=" + dirs.Home,
		"APPDATA=" + dirs.Roaming,
		"LOCALAPPDATA=" + dirs.Local,
		"SystemRoot=" + os.Getenv("SystemRoot"),
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	cleaned := false
	t.Cleanup(func() {
		if !cleaned && cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})

	// 等待进程进入系统快照
	targetPID := cmd.Process.Pid
	deadline := time.Now().Add(5 * time.Second)
	enteredSnapshot := false
	for time.Now().Before(deadline) {
		cTgt, bTgt, _ := doReq(t, http.MethodGet, base+"/api/v1/targets", srv.Token(), base, nil)
		if cTgt == http.StatusOK {
			var tgtResp struct {
				Targets []struct {
					ID        string `json:"id"`
					Running   bool   `json:"running"`
					MainPIDs  []int  `json:"main_pids"`
					Processes []struct {
						PID int `json:"pid"`
					} `json:"processes"`
				} `json:"targets"`
			}
			if json.Unmarshal(bTgt, &tgtResp) == nil {
				for _, tgt := range tgtResp.Targets {
					if tgt.ID == "antigravity" && tgt.Running {
						for _, pid := range tgt.MainPIDs {
							if pid == targetPID {
								enteredSnapshot = true
								break
							}
						}
						if !enteredSnapshot {
							for _, pr := range tgt.Processes {
								if pr.PID == targetPID {
									enteredSnapshot = true
									break
								}
							}
						}
					}
				}
			}
		}
		if enteredSnapshot {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !enteredSnapshot {
		t.Fatalf("stub process pid=%d did not appear in /api/v1/targets snapshot before timeout", targetPID)
	}

	// 在 NoRegistry: false 默认模式下，DELETE 必须检出该非标准路径活跃进程并返回 409 Conflict
	cDel, bDel, _ := doReq(t, http.MethodDelete, base+"/api/v1/profiles/p-reg-default", srv.Token(), base, nil)
	if cDel != http.StatusConflict {
		t.Fatalf("expected 409 Conflict deleting active non-standard path profile in default mode, got %d (%s)", cDel, string(bDel))
	}

	// 终止进程后再次 DELETE 应返回 200 OK
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
	cleaned = true

	cDel2, bDel2, _ := doReq(t, http.MethodDelete, base+"/api/v1/profiles/p-reg-default", srv.Token(), base, nil)
	if cDel2 != http.StatusOK {
		t.Fatalf("expected 200 OK deleting profile after process exited, got %d (%s)", cDel2, string(bDel2))
	}
}

func TestWebUI_ConcurrentSameNameImportAndRollbackOnFailure(t *testing.T) {
	hostHome := t.TempDir()
	srv, cfgDir, _ := setupTestServer(t, func(o *Options, _ string) {
		o.HostHome = hostHome
		o.OAuthClient = &accountauth.OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"}
	})
	base := "http://" + srv.Addr()

	// 准备伪造但结构合法的离线 JWT + Token JSON（无网络依赖）
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	pl := base64.RawURLEncoding.EncodeToString([]byte(`{"email":"dup-user@example.com"}`))
	idTok := hdr + "." + pl + ".sig"
	tokJSON, _ := json.Marshal(map[string]any{
		"token": map[string]any{
			"access_token":  "dup-at-secret-value",
			"token_type":    "Bearer",
			"refresh_token": "1//dup-rt-secret-value",
			"expiry":        time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		},
		"auth_method": "consumer",
		"id_token":    idTok,
	})

	// 1. 8 路并发同名 POST /api/v1/accounts/import/token 必须 8/8 成功且分配唯一 ID
	const workers = 8
	var wg sync.WaitGroup
	tokenIDs := make(chan string, workers)
	tokenErrs := make(chan error, workers)
	reqBody, _ := json.Marshal(map[string]any{
		"account_name":  "work-dup",
		"raw_input":     string(tokJSON),
		"upstream_mode": "global",
		"verify_online": false,
	})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, body, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/import/token", srv.Token(), base, bytes.NewReader(reqBody))
			if code != http.StatusOK {
				tokenErrs <- fmt.Errorf("status=%d body=%s", code, string(body))
				return
			}
			if strings.Contains(string(body), "dup-at-secret-value") || strings.Contains(string(body), "dup-rt-secret-value") {
				tokenErrs <- fmt.Errorf("token leaked in response: %s", string(body))
				return
			}
			var resp struct {
				ImportedCount int                `json:"imported_count"`
				Profiles      []launcher.Profile `json:"profiles"`
			}
			if err := json.Unmarshal(body, &resp); err != nil || resp.ImportedCount != 1 || len(resp.Profiles) != 1 {
				tokenErrs <- fmt.Errorf("unexpected response: %s (err=%v)", string(body), err)
				return
			}
			tokenIDs <- resp.Profiles[0].ID
		}()
	}
	wg.Wait()
	close(tokenErrs)
	close(tokenIDs)
	for e := range tokenErrs {
		t.Fatalf("concurrent import/token failed: %v", e)
	}
	seenTokenIDs := make(map[string]bool)
	for id := range tokenIDs {
		if seenTokenIDs[id] {
			t.Fatalf("duplicate profile id allocated during concurrent import/token: %q", id)
		}
		seenTokenIDs[id] = true
	}
	if len(seenTokenIDs) != workers {
		t.Fatalf("expected %d unique profiles from import/token, got %d (%v)", workers, len(seenTokenIDs), seenTokenIDs)
	}

	// 2. 8 路并发同名 POST /api/v1/accounts/import/local 必须 8/8 成功且分配唯一 ID
	var localTok accountauth.SandboxTokenFile
	_ = json.Unmarshal(tokJSON, &localTok)
	if err := accountauth.WriteSandboxTokens(hostHome, &localTok); err != nil {
		t.Fatal(err)
	}
	localBody, _ := json.Marshal(map[string]any{
		"source_id":     accountauth.LocalSourceJetski,
		"account_name":  "local-dup",
		"upstream_mode": "global",
	})
	localIDs := make(chan string, workers)
	localErrs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, body, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/import/local", srv.Token(), base, bytes.NewReader(localBody))
			if code != http.StatusOK {
				localErrs <- fmt.Errorf("status=%d body=%s", code, string(body))
				return
			}
			var resp struct {
				Profile launcher.Profile `json:"profile"`
			}
			if err := json.Unmarshal(body, &resp); err != nil || resp.Profile.ID == "" {
				localErrs <- fmt.Errorf("unexpected response: %s (err=%v)", string(body), err)
				return
			}
			localIDs <- resp.Profile.ID
		}()
	}
	wg.Wait()
	close(localErrs)
	close(localIDs)
	for e := range localErrs {
		t.Fatalf("concurrent import/local failed: %v", e)
	}
	seenLocalIDs := make(map[string]bool)
	for id := range localIDs {
		if seenLocalIDs[id] {
			t.Fatalf("duplicate profile id allocated during concurrent import/local: %q", id)
		}
		seenLocalIDs[id] = true
	}
	if len(seenLocalIDs) != workers {
		t.Fatalf("expected %d unique profiles from import/local, got %d (%v)", workers, len(seenLocalIDs), seenLocalIDs)
	}

	// 3. 落盘失败时必须自动回滚清理，绝不遗留空壳 Profile
	_, rbErr := srv.persistAccountToSandbox("rollback-empty", "global", nil, nil, accountauth.CredentialMeta{
		Email:      "rb@example.com",
		AuthSource: accountauth.AuthSourceTokenImport,
	})
	if rbErr == nil {
		t.Fatalf("expected persistAccountToSandbox with nil token to return error")
	}
	if _, getErr := launcher.GetProfile(cfgDir, "rollback-empty"); !errors.Is(getErr, launcher.ErrProfileNotFound) {
		t.Fatalf("expected failed persistAccountToSandbox to roll back profile from profiles.json, got err=%v", getErr)
	}
	if dirs, dErr := launcher.ResolveProfileDirs(cfgDir, "rollback-empty"); dErr == nil {
		if _, stErr := os.Stat(dirs.Root); !errors.Is(stErr, os.ErrNotExist) {
			t.Fatalf("expected empty profile dir %s to be rolled back, stat err=%v", dirs.Root, stErr)
		}
	}
}

func TestWebUI_Tier5OAuthExpireCleanupLaunchRollbackReauthAndEnvRepair(t *testing.T) {
	hostHome := t.TempDir()

	// 1. OAuth 超时（via OnExpire）自动回收 TempGateway
	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "at-reauth",
				"token_type":    "Bearer",
				"refresh_token": "1//rt-reauth-updated",
				"expires_in":    3600,
				"scope":         strings.Join(accountauth.StandardScopes, " "),
				"id_token":      base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"email":"reauth@example.com"}`)) + ".sig",
			})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "reauth@example.com"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOAuth.Close()

	// 本地模拟 upstream HTTP proxy
	mockUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			dst, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj := w.(http.Hijacker)
			w.WriteHeader(http.StatusOK)
			c, buf, _ := hj.Hijack()
			if buf.Reader.Buffered() > 0 {
				b, _ := buf.Peek(buf.Reader.Buffered())
				_, _ = dst.Write(b)
			}
			go func() { _, _ = io.Copy(dst, c); _ = dst.Close() }()
			go func() { _, _ = io.Copy(c, dst); _ = c.Close() }()
			return
		}
		req, _ := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, r.Body)
		resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer mockUp.Close()
	upURL, _ := url.Parse(mockUp.URL)
	upHost, upPortStr, _ := net.SplitHostPort(upURL.Host)
	upPort := 0
	fmt.Sscanf(upPortStr, "%d", &upPort)

	srv, cfgDir, _ := setupTestServer(t, func(o *Options, _ string) {
		o.HostHome = hostHome
		o.OAuthClient = &accountauth.OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"}
		o.OAuthEndpoints = accountauth.OAuthEndpoints{
			AuthURL:     mockOAuth.URL + "/auth",
			TokenURL:    mockOAuth.URL + "/token",
			UserInfoURL: mockOAuth.URL + "/userinfo",
		}
	})
	base := "http://" + srv.Addr()

	// 1a. isAllowedReferer 校验
	codeBadRef, _, _ := doReqHeaders(t, http.MethodGet, base+"/api/v1/health", srv.Token(), "", "http://evil.example:9999/attack", nil)
	if codeBadRef != http.StatusForbidden {
		t.Fatalf("cross-origin Referer expected 403, got %d", codeBadRef)
	}
	codeGoodRef, _, _ := doReqHeaders(t, http.MethodGet, base+"/api/v1/health", srv.Token(), base, base+"/index.html", nil)
	if codeGoodRef != http.StatusOK {
		t.Fatalf("same-origin Referer expected 200, got %d", codeGoodRef)
	}

	// 1b. 用极短 timeout 直接通过 oauthMgr.Prepare + OnExpire 验证 TempGateway 自动关闭且端口释放
	tgw, err := proxy.NewGateway("127.0.0.1:0", config.UpstreamConfig{Type: "http", Host: upHost, Port: upPort})
	if err != nil || tgw.Start() != nil {
		t.Fatal(err)
	}
	tgwAddr := tgw.ListenAddr()
	prepShort, err := srv.oauthMgr.Prepare(context.Background(), accountauth.PrepareOAuthOptions{
		Client:    accountauth.OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"},
		ProxyAddr: tgwAddr,
		Timeout:   40 * time.Millisecond,
		OnExpire: func(fid string) {
			srv.cleanupOAuthBinding(context.Background(), fid)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.oauthMetaMu.Lock()
	srv.oauthFlowMeta[prepShort.FlowID] = oauthFlowBinding{TempGateway: tgw}
	srv.oauthMetaMu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && tgw.Stats().Running {
		time.Sleep(20 * time.Millisecond)
	}
	if tgw.Stats().Running {
		t.Fatalf("OAuth timeout did not stop bound TempGateway %s", tgwAddr)
	}

	// 2. handleOAuthCancel 释放端口与 meta
	prepCancelBody, _ := json.Marshal(map[string]any{
		"account_name":  "to-cancel",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type": "http", "host": upHost, "port": upPort,
		},
	})
	cPrep, bPrep, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/oauth/prepare", srv.Token(), base, bytes.NewReader(prepCancelBody))
	if cPrep != http.StatusOK {
		t.Fatalf("oauth/prepare failed: %d %s", cPrep, string(bPrep))
	}
	var prepResp struct {
		FlowID string `json:"flow_id"`
	}
	_ = json.Unmarshal(bPrep, &prepResp)
	srv.oauthMetaMu.Lock()
	cancelTempGW := srv.oauthFlowMeta[prepResp.FlowID].TempGateway
	srv.oauthMetaMu.Unlock()
	if cancelTempGW == nil || !cancelTempGW.Stats().Running {
		t.Fatalf("expected running TempGateway for custom oauth/prepare")
	}
	cCan, _, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/oauth/cancel", srv.Token(), base, strings.NewReader(`{"flow_id":"`+prepResp.FlowID+`"}`))
	if cCan != http.StatusOK {
		t.Fatalf("oauth/cancel failed: %d", cCan)
	}
	if cancelTempGW.Stats().Running {
		t.Fatalf("oauth/cancel did not stop TempGateway")
	}

	// 3. handleLaunch 失败时回滚刚创建的专属网关（大小写 CUSTOM 容错）
	fakeCLI := filepath.Join(t.TempDir(), "not-an-exe.txt")
	_ = os.WriteFile(fakeCLI, []byte("plain text not executable"), 0o644)
	cCfg, _, _ := doReq(t, http.MethodPost, base+"/api/v1/config", srv.Token(), base, strings.NewReader(fmt.Sprintf(`{"target_overrides":{"agy":%q}}`, fakeCLI)))
	if cCfg != http.StatusOK {
		t.Fatalf("set target_overrides failed: %d", cCfg)
	}
	_, err = launcher.CreateProfile(cfgDir, launcher.Profile{
		ID:           "launch-rollback",
		Name:         "回滚测试",
		UpstreamMode: launcher.UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type: "http", Host: upHost, Port: upPort,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// 修改 profiles.json 内 upstream_mode 为大写 "CUSTOM" 测试大小写容错
	profFilePath, err := launcher.ProfilesPath(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	rawProfs, err := os.ReadFile(profFilePath)
	if err != nil {
		t.Fatal(err)
	}
	var pfDoc struct {
		Profiles []map[string]any `json:"profiles"`
	}
	if err := json.Unmarshal(rawProfs, &pfDoc); err != nil {
		t.Fatal(err)
	}
	replacedUpper := false
	for _, p := range pfDoc.Profiles {
		if p["id"] == "launch-rollback" {
			p["upstream_mode"] = "CUSTOM"
			replacedUpper = true
		}
	}
	if !replacedUpper {
		t.Fatalf("launch-rollback not found in %s", profFilePath)
	}
	updatedProfs, err := json.MarshalIndent(pfDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profFilePath, append(updatedProfs, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	gotProf, err := launcher.GetProfile(cfgDir, "launch-rollback")
	if err != nil || gotProf.UpstreamMode != "CUSTOM" {
		t.Fatalf("expected persisted uppercase CUSTOM mode, got prof=%+v err=%v", gotProf, err)
	}

	cLaunchFail, bLaunchFail, _ := doReq(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base, strings.NewReader(`{"target_id":"agy","profile_id":"launch-rollback"}`))
	if cLaunchFail != http.StatusBadRequest {
		t.Fatalf("expected 400 when launching non-executable stub, got %d %s", cLaunchFail, string(bLaunchFail))
	}
	if snaps := srv.ProfileListenersSnapshot(); len(snaps) != 0 {
		t.Fatalf("failed handleLaunch leaked profileGateways: %+v", snaps)
	}

	// 进一步移除 custom_upstream 保留大写 "CUSTOM"，实证 handleLaunch 确实命中了 EqualFold custom 分支
	for _, p := range pfDoc.Profiles {
		if p["id"] == "launch-rollback" {
			delete(p, "custom_upstream")
		}
	}
	updatedNoUp, _ := json.MarshalIndent(pfDoc, "", "  ")
	if err := os.WriteFile(profFilePath, append(updatedNoUp, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	cLaunchMissingUp, bLaunchMissingUp, _ := doReq(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base, strings.NewReader(`{"target_id":"agy","profile_id":"launch-rollback"}`))
	if cLaunchMissingUp != http.StatusBadRequest || !strings.Contains(string(bLaunchMissingUp), "custom_upstream") {
		t.Fatalf("expected 400 custom_upstream error for uppercase CUSTOM mode, got %d %s", cLaunchMissingUp, string(bLaunchMissingUp))
	}

	// 4. 重授权覆盖原 Profile (target_profile_id)：更新同一 ID 凭据而不新建 -2
	cOrig, _, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base, strings.NewReader(fmt.Sprintf(`{"id":"reauth-target","name":"原账号名","upstream_mode":"custom","custom_upstream":{"type":"http","host":%q,"port":%d}}`, upHost, upPort)))
	if cOrig != http.StatusCreated {
		t.Fatalf("create original profile failed: %d", cOrig)
	}
	prepReauth, _ := json.Marshal(map[string]any{
		"target_profile_id": "reauth-target",
		"account_name":      "原账号名",
		"upstream_mode":     "custom",
		"custom_upstream":   map[string]any{"type": "http", "host": upHost, "port": upPort},
	})
	cPR, bPR, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/oauth/prepare", srv.Token(), base, bytes.NewReader(prepReauth))
	if cPR != http.StatusOK {
		t.Fatalf("reauth oauth/prepare failed: %d %s", cPR, string(bPR))
	}
	var pr struct {
		FlowID  string `json:"flow_id"`
		AuthURL string `json:"auth_url"`
	}
	_ = json.Unmarshal(bPR, &pr)
	au, _ := url.Parse(pr.AuthURL)
	cbBody, _ := json.Marshal(map[string]string{
		"flow_id":      pr.FlowID,
		"callback_url": "/oauth-callback?code=ok-code&state=" + url.QueryEscape(au.Query().Get("state")),
	})
	cCB, bCB, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/oauth/callback", srv.Token(), base, bytes.NewReader(cbBody))
	if cCB != http.StatusOK {
		t.Fatalf("reauth callback failed: %d %s", cCB, string(bCB))
	}
	if strings.Contains(string(bCB), "at-reauth") || strings.Contains(string(bCB), "1//rt-reauth-updated") {
		t.Fatalf("plaintext token leaked in reauth callback response: %s", string(bCB))
	}
	profsAfter, _ := launcher.ListProfiles(cfgDir)
	reauthCount := 0
	for _, p := range profsAfter {
		if strings.HasPrefix(p.ID, "reauth-target") {
			reauthCount++
			if p.AccountEmail != "reauth@example.com" || !p.HasCredentials {
				t.Fatalf("reauth target metadata not updated: %+v", p)
			}
		}
	}
	if reauthCount != 1 {
		t.Fatalf("reauth created duplicate profile instead of overwriting reauth-target: %+v", profsAfter)
	}

	// 5. POST /api/v1/env/repair 真实调用及 EnsureCLIShim 失败报错不吞错
	cRepOK, bRepOK, _ := doReq(t, http.MethodPost, base+"/api/v1/env/repair", srv.Token(), base, strings.NewReader(`{}`))
	if cRepOK != http.StatusOK {
		t.Fatalf("POST /api/v1/env/repair failed: %d %s", cRepOK, string(bRepOK))
	}
	// 当 HOME 指向一个普通文件（导致 DefaultShimDir 下的 .agy-proxy/bin 创建失败）时，EnsureCLIShim 报错必须返回 500
	badHomeFile := filepath.Join(t.TempDir(), "not-a-dir-home")
	_ = os.WriteFile(badHomeFile, []byte("x"), 0o644)
	t.Setenv("USERPROFILE", badHomeFile)
	t.Setenv("HOME", badHomeFile)
	cRepErr, bRepErr, _ := doReq(t, http.MethodPost, base+"/api/v1/env/repair", srv.Token(), base, strings.NewReader(`{}`))
	if cRepErr != http.StatusInternalServerError || !strings.Contains(string(bRepErr), "CLI shim") {
		t.Fatalf("expected env/repair 500 error when EnsureCLIShim fails, got %d (%s)", cRepErr, string(bRepErr))
	}
}

func doReqHeaders(t *testing.T, method, targetURL, token, origin, referer string, body io.Reader) (int, []byte, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, targetURL, body)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("X-AGY-Token", token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if referer != "" {
		req.Header.Set("Referer", referer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header
}

func copySelfAsStubCLI(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	name := "agy"
	if runtime.GOOS == "windows" {
		name = "agy.exe"
	}
	cliDir := filepath.Join(t.TempDir(), "mock-cli")
	if err := os.MkdirAll(cliDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	dst := filepath.Join(cliDir, name)
	srcData, err := os.ReadFile(exe)
	if err != nil {
		t.Fatalf("read test executable: %v", err)
	}
	if err := os.WriteFile(dst, srcData, 0o755); err != nil {
		t.Fatalf("write stub executable: %v", err)
	}
	return dst
}

func waitFileExists(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if st, err := os.Stat(path); err == nil && !st.IsDir() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for file %s", path)
}

func newTestMockProxyAndTarget(t *testing.T) (upHost string, upPort int, targetURL string, targetHits *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(ts.Close)

	mockUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			dst, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj := w.(http.Hijacker)
			w.WriteHeader(http.StatusOK)
			c, buf, _ := hj.Hijack()
			if buf.Reader.Buffered() > 0 {
				b, _ := buf.Peek(buf.Reader.Buffered())
				_, _ = dst.Write(b)
			}
			go func() { _, _ = io.Copy(dst, c); _ = dst.Close() }()
			go func() { _, _ = io.Copy(c, dst); _ = c.Close() }()
			return
		}
		req, _ := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, r.Body)
		resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(mockUp.Close)

	u, _ := url.Parse(mockUp.URL)
	h, pStr, _ := net.SplitHostPort(u.Host)
	p, _ := strconv.Atoi(pStr)
	return h, p, ts.URL + "/ping", &hits
}

func TestWebUI_R2_WaitLaunchNonZeroExitDoesNotKillSharedProfileGateway(t *testing.T) {
	t.Setenv("AGY_WEBUI_TEST_STUB", "1")
	stubCLI := copySelfAsStubCLI(t)
	upHost, upPort, targetURL, targetHits := newTestMockProxyAndTarget(t)

	srv, cfgDir, _ := setupTestServer(t, func(o *Options, _ string) {
		o.Config.TargetOverrides["agy"] = stubCLI
	})
	base := "http://" + srv.Addr()

	// 1. 创建 custom Profile shared-p1
	cProf, bProf, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base, strings.NewReader(fmt.Sprintf(
		`{"id":"shared-p1","name":"共享网关测试","upstream_mode":"custom","custom_upstream":{"type":"http","host":%q,"port":%d}}`, upHost, upPort,
	)))
	if cProf != http.StatusCreated {
		t.Fatalf("create shared-p1 failed: %d %s", cProf, string(bProf))
	}

	readyA := filepath.Join(t.TempDir(), "a.ready")
	stopA := filepath.Join(t.TempDir(), "a.stop")
	readyB := filepath.Join(t.TempDir(), "b.ready")
	t.Cleanup(func() {
		_ = os.WriteFile(stopA, []byte("stop"), 0o644)
	})

	type launchResp struct {
		code int
		body []byte
	}
	resACh := make(chan launchResp, 1)
	go func() {
		payloadA, _ := json.Marshal(map[string]any{
			"target_id":  "agy",
			"profile_id": "shared-p1",
			"wait":       true,
			"args":       []string{"--ready-file", readyA, "--stop-file", stopA, "--sleep", "30s", "--exit-code", "1"},
		})
		c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base, bytes.NewReader(payloadA))
		resACh <- launchResp{code: c, body: b}
	}()

	waitFileExists(t, readyA, 15*time.Second)

	// 请求 B 在请求 A 处于 cmd.Wait() 期间并发复用同一共享专属网关
	payloadB, _ := json.Marshal(map[string]any{
		"target_id":  "agy",
		"profile_id": "shared-p1",
		"wait":       false,
		"args":       []string{"--ready-file", readyB, "--sleep", "30s", "--exit-code", "0"},
	})
	cB, bB, _ := doReq(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base, bytes.NewReader(payloadB))
	if cB != http.StatusOK {
		t.Fatalf("request B launch failed: %d %s", cB, string(bB))
	}
	var dtoB launcher.LaunchResult
	if err := json.Unmarshal(bB, &dtoB); err != nil || dtoB.PID <= 0 || dtoB.ListenAddr == "" {
		t.Fatalf("unexpected launch B result: err=%v body=%s", err, string(bB))
	}
	t.Cleanup(func() {
		if p, err := os.FindProcess(dtoB.PID); err == nil {
			defer p.Release()
			_ = p.Kill()
		}
	})
	waitFileExists(t, readyB, 15*time.Second)

	// 确认进程 B 已就绪后再允许进程 A 以非零退出码结束
	if err := os.WriteFile(stopA, []byte("go"), 0o644); err != nil {
		t.Fatalf("write stopA: %v", err)
	}

	// 等待请求 A 以非零退出码结束
	resA := <-resACh
	if resA.code != http.StatusBadRequest {
		t.Fatalf("expected request A non-zero exit to return 400, got %d %s", resA.code, string(resA.body))
	}

	// 关键断言：请求 A 非零退出后，进程 B 正在复用的共享专属网关绝不能被杀掉！
	snaps := srv.ProfileListenersSnapshot()
	if snaps["shared-p1"] != dtoB.ListenAddr {
		t.Fatalf("shared profile gateway killed by concurrent wait=true exit 1: want %q, got %+v", dtoB.ListenAddr, snaps)
	}
	gwURL, _ := url.Parse("http://" + dtoB.ListenAddr)
	proxiedHC := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(gwURL)}, Timeout: 3 * time.Second}
	resp, err := proxiedHC.Get(targetURL)
	if err != nil {
		t.Fatalf("shared profile gateway stopped forwarding for surviving process B: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || targetHits.Load() < 1 {
		t.Fatalf("unexpected proxied response via shared gateway: status=%d hits=%d", resp.StatusCode, targetHits.Load())
	}

	// 2. 对照验证：无并发复用时，单进程 wait=true 非零退出应正常回收专属网关并同步 runtime.json
	cSolo, bSolo, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base, strings.NewReader(fmt.Sprintf(
		`{"id":"solo-p2","name":"单进程失败回收","upstream_mode":"custom","custom_upstream":{"type":"http","host":%q,"port":%d}}`, upHost, upPort,
	)))
	if cSolo != http.StatusCreated {
		t.Fatalf("create solo-p2 failed: %d %s", cSolo, string(bSolo))
	}
	payloadSolo, _ := json.Marshal(map[string]any{
		"target_id":  "agy",
		"profile_id": "solo-p2",
		"wait":       true,
		"args":       []string{"--sleep", "40ms", "--exit-code", "1"},
	})
	cSoloLaunch, bSoloLaunch, _ := doReq(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base, bytes.NewReader(payloadSolo))
	if cSoloLaunch != http.StatusBadRequest {
		t.Fatalf("solo launch non-zero exit expected 400, got %d %s", cSoloLaunch, string(bSoloLaunch))
	}
	if soloSnaps := srv.ProfileListenersSnapshot(); soloSnaps["solo-p2"] != "" {
		t.Fatalf("solo non-zero exit leaked idle profile gateway: %+v", soloSnaps)
	}
	if rt, rErr := launcher.LoadRuntimeState(cfgDir); rErr == nil {
		if addr, ok := rt.ProfileListeners["solo-p2"]; ok && addr != "" {
			t.Fatalf("runtime.json still retains stopped solo-p2 listener %q", addr)
		}
	}
}

func TestWebUI_R2_02BSelfLoopBlockedAndReauthUpdatePreservesRunningGateway(t *testing.T) {
	t.Setenv("AGY_WEBUI_TEST_STUB", "1")
	stubCLI := copySelfAsStubCLI(t)
	upHost, upPort, targetURL, targetHits := newTestMockProxyAndTarget(t)
	hostHome := t.TempDir()

	// 在宿主机目录准备只读凭据，用于验证 /import/local 拦截自环
	_ = accountauth.WriteSandboxTokens(hostHome, &accountauth.SandboxTokenFile{
		Token: accountauth.SandboxOAuthToken{
			AccessToken:  "host-ro-at",
			TokenType:    "Bearer",
			RefreshToken: "1//host-ro-rt",
		},
		AuthMethod: "consumer",
		IDToken:    base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"email":"host-ro@example.com"}`)) + ".sig",
	})

	srv, cfgDir, gw := setupTestServer(t, func(o *Options, _ string) {
		o.HostHome = hostHome
		o.Config.TargetOverrides["agy"] = stubCLI
		o.OAuthClient = &accountauth.OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"}
		o.OAuthEndpoints = accountauth.OAuthEndpoints{
			AuthURL:     "http://127.0.0.1:1/auth",
			TokenURL:    "http://127.0.0.1:1/token",
			UserInfoURL: "http://127.0.0.1:1/userinfo",
		}
	})
	base := "http://" + srv.Addr()
	_, gwPortStr, _ := net.SplitHostPort(gw.ListenAddr())
	gwPort, _ := strconv.Atoi(gwPortStr)

	// 1. 创建 custom Profile live-p1 并写入初始凭据
	seedJSON, _ := json.Marshal(map[string]any{
		"token": map[string]any{
			"access_token":  "seed-at",
			"token_type":    "Bearer",
			"refresh_token": "1//seed-rt",
		},
		"id_token": base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"email":"seed@example.com"}`)) + ".sig",
	})
	cProf, _, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base, strings.NewReader(fmt.Sprintf(
		`{"id":"live-p1","name":"运行中档案","upstream_mode":"custom","custom_upstream":{"type":"http","host":%q,"port":%d}}`, upHost, upPort,
	)))
	if cProf != http.StatusCreated {
		t.Fatalf("create live-p1 failed: %d", cProf)
	}
	seedBody, _ := json.Marshal(map[string]any{
		"target_profile_id": "live-p1",
		"raw_input":         string(seedJSON),
		"upstream_mode":     "custom",
		"custom_upstream":   map[string]any{"type": "http", "host": upHost, "port": upPort},
		"verify_online":     false,
	})
	if cSeed, bSeed, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/import/token", srv.Token(), base, bytes.NewReader(seedBody)); cSeed != http.StatusOK {
		t.Fatalf("seed live-p1 token failed: %d %s", cSeed, string(bSeed))
	}

	// 启动 live-p1 保持运行，取得其运行中专属网关端口 p1Port
	readyLive := filepath.Join(t.TempDir(), "live.ready")
	launchPayload, _ := json.Marshal(map[string]any{
		"target_id":  "agy",
		"profile_id": "live-p1",
		"wait":       false,
		"args":       []string{"--ready-file", readyLive, "--sleep", "30s"},
	})
	cL, bL, _ := doReq(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base, bytes.NewReader(launchPayload))
	if cL != http.StatusOK {
		t.Fatalf("launch live-p1 failed: %d %s", cL, string(bL))
	}
	var lRes launcher.LaunchResult
	_ = json.Unmarshal(bL, &lRes)
	t.Cleanup(func() {
		if p, err := os.FindProcess(lRes.PID); err == nil {
			defer p.Release()
			_ = p.Kill()
		}
	})
	waitFileExists(t, readyLive, 15*time.Second)

	_, p1PortStr, _ := net.SplitHostPort(lRes.ListenAddr)
	p1Port, _ := strconv.Atoi(p1PortStr)

	// 2. 02B 三个接口在新建和重授权场景下，指向全局网关端口或自身专属网关端口（含 localhost.）必须全部返回 400
	loopCases := []struct {
		targetID string
		host     string
		port     int
	}{
		{"", "127.0.0.1", gwPort},
		{"", "localhost.", gwPort},
		{"live-p1", "127.0.0.1", gwPort},
		{"live-p1", "127.0.0.1", p1Port},
		{"live-p1", "localhost.", p1Port},
		{"live-p1", "LOCALHOST.", p1Port},
	}
	for _, lc := range loopCases {
		prepPayload, _ := json.Marshal(map[string]any{
			"target_profile_id": lc.targetID,
			"account_name":      "Loop-Test",
			"upstream_mode":     "custom",
			"custom_upstream":   map[string]any{"type": "http", "host": lc.host, "port": lc.port},
		})
		if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/oauth/prepare", srv.Token(), base, bytes.NewReader(prepPayload)); c != http.StatusBadRequest {
			t.Fatalf("oauth/prepare(%+v) expected 400, got %d %s", lc, c, string(b))
		}

		localPayload, _ := json.Marshal(map[string]any{
			"target_profile_id": lc.targetID,
			"source_id":         "file_jetski",
			"account_name":      "Loop-Test",
			"upstream_mode":     "custom",
			"custom_upstream":   map[string]any{"type": "http", "host": lc.host, "port": lc.port},
		})
		if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/import/local", srv.Token(), base, bytes.NewReader(localPayload)); c != http.StatusBadRequest {
			t.Fatalf("import/local(%+v) expected 400, got %d %s", lc, c, string(b))
		}

		tokPayload, _ := json.Marshal(map[string]any{
			"target_profile_id": lc.targetID,
			"account_name":      "Loop-Test",
			"raw_input":         string(seedJSON),
			"upstream_mode":     "custom",
			"custom_upstream":   map[string]any{"type": "http", "host": lc.host, "port": lc.port},
			"verify_online":     false,
		})
		if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/import/token", srv.Token(), base, bytes.NewReader(tokPayload)); c != http.StatusBadRequest {
			t.Fatalf("import/token(%+v) expected 400, got %d %s", lc, c, string(b))
		}
	}

	// 3. 验证 PUT /api/v1/profiles/live-p1 自环拒绝 & 直接 reconcileProfileGateway SetUpstream 失败时不摧毁运行中网关
	putLoopBody, _ := json.Marshal(map[string]any{
		"id":            "live-p1",
		"name":          "被拒绝改名",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type": "http",
			"host": "localhost.",
			"port": p1Port,
		},
	})
	if cPut, bPut, _ := doReq(t, http.MethodPut, base+"/api/v1/profiles/live-p1", srv.Token(), base, bytes.NewReader(putLoopBody)); cPut != http.StatusBadRequest {
		t.Fatalf("PUT profile self-loop expected 400, got %d %s", cPut, string(bPut))
	}

	// 即使锁内检查后触发 reconcileProfileGateway 的 SetUpstream 失败，已有健康网关也绝不可被删停
	if err := srv.reconcileProfileGateway(context.Background(), &launcher.Profile{
		ID:           "live-p1",
		UpstreamMode: launcher.UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type: "http",
			Host: "127.0.0.1",
			Port: p1Port,
		},
	}); err == nil {
		t.Fatalf("expected reconcileProfileGateway to reject self-loop SetUpstream")
	}

	// 验证 live-p1 原配置、既有凭据与运行中专属网关 100% 完好无损且正常转发
	gotProf, err := launcher.GetProfile(cfgDir, "live-p1")
	if err != nil || gotProf.Name != "运行中档案" || gotProf.AccountEmail != "seed@example.com" || !gotProf.HasCredentials {
		t.Fatalf("live-p1 profile state mutated after rejected self-loop operations: prof=%+v err=%v", gotProf, err)
	}
	if snaps := srv.ProfileListenersSnapshot(); snaps["live-p1"] != lRes.ListenAddr {
		t.Fatalf("running profile gateway destroyed after rejected reauth/update: want %q, got %+v", lRes.ListenAddr, snaps)
	}
	gwURL, _ := url.Parse("http://" + lRes.ListenAddr)
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(gwURL)}, Timeout: 3 * time.Second}
	resp, err := hc.Get(targetURL)
	if err != nil {
		t.Fatalf("live-p1 running gateway stopped forwarding: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || targetHits.Load() < 1 {
		t.Fatalf("unexpected live-p1 forwarding result: status=%d hits=%d", resp.StatusCode, targetHits.Load())
	}
}

func TestWebUI_R3_IPv6UnspecifiedSelfLoopBlocked(t *testing.T) {
	hostHome := t.TempDir()
	_ = accountauth.WriteSandboxTokens(hostHome, &accountauth.SandboxTokenFile{
		Token: accountauth.SandboxOAuthToken{
			AccessToken:  "r3-ro-at",
			TokenType:    "Bearer",
			RefreshToken: "1//r3-ro-rt",
		},
		AuthMethod: "consumer",
		IDToken:    base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"email":"r3-ro@example.com"}`)) + ".sig",
	})

	srv, _, gw := setupTestServer(t, func(o *Options, _ string) {
		o.HostHome = hostHome
		o.OAuthClient = &accountauth.OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"}
		o.OAuthEndpoints = accountauth.OAuthEndpoints{
			AuthURL:     "http://127.0.0.1:1/auth",
			TokenURL:    "http://127.0.0.1:1/token",
			UserInfoURL: "http://127.0.0.1:1/userinfo",
		}
	})
	base := "http://" + srv.Addr()
	_, gwPortStr, _ := net.SplitHostPort(gw.ListenAddr())
	gwPort, _ := strconv.Atoi(gwPortStr)

	seedJSON, _ := json.Marshal(map[string]any{
		"token": map[string]any{
			"access_token":  "r3-seed-at",
			"token_type":    "Bearer",
			"refresh_token": "1//r3-seed-rt",
		},
		"id_token": base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"email":"r3-seed@example.com"}`)) + ".sig",
	})

	for _, host := range []string{
		"::0", "[::0]", "0:0:0:0:0:0:0:0", "::ffff:0.0.0.0",
		"::%1", "[::%1]", "::0%1", "0:0:0:0:0:0:0:0%1",
		"::1%lo0", "::1%1", "[::1%lo0]",
		"::ffff:0.0.0.0%1", "::ffff:127.0.0.1%1",
	} {
		cfgBody, _ := json.Marshal(map[string]any{
			"listen_addr": gw.ListenAddr(),
			"upstream": map[string]any{
				"type": "http",
				"host": host,
				"port": gwPort,
			},
		})
		if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/config", srv.Token(), base, bytes.NewReader(cfgBody)); c != http.StatusBadRequest {
			t.Fatalf("/api/v1/config(%q:%d) expected 400, got %d %s", host, gwPort, c, string(b))
		}

		profBody, _ := json.Marshal(map[string]any{
			"id":            "r3-loop-prof",
			"name":          "R3Loop",
			"upstream_mode": "custom",
			"custom_upstream": map[string]any{
				"type": "http",
				"host": host,
				"port": gwPort,
			},
		})
		if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base, bytes.NewReader(profBody)); c != http.StatusBadRequest {
			t.Fatalf("/api/v1/profiles(%q:%d) expected 400, got %d %s", host, gwPort, c, string(b))
		}

		prepBody, _ := json.Marshal(map[string]any{
			"account_name":    "R3Loop",
			"upstream_mode":   "custom",
			"custom_upstream": map[string]any{"type": "http", "host": host, "port": gwPort},
		})
		if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/oauth/prepare", srv.Token(), base, bytes.NewReader(prepBody)); c != http.StatusBadRequest {
			t.Fatalf("oauth/prepare(%q:%d) expected 400, got %d %s", host, gwPort, c, string(b))
		}

		localBody, _ := json.Marshal(map[string]any{
			"source_id":       "file_jetski",
			"account_name":    "R3Loop",
			"upstream_mode":   "custom",
			"custom_upstream": map[string]any{"type": "http", "host": host, "port": gwPort},
		})
		if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/import/local", srv.Token(), base, bytes.NewReader(localBody)); c != http.StatusBadRequest {
			t.Fatalf("import/local(%q:%d) expected 400, got %d %s", host, gwPort, c, string(b))
		}

		tokBody, _ := json.Marshal(map[string]any{
			"account_name":    "R3Loop",
			"raw_input":       string(seedJSON),
			"upstream_mode":   "custom",
			"custom_upstream": map[string]any{"type": "http", "host": host, "port": gwPort},
			"verify_online":   false,
		})
		if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/import/token", srv.Token(), base, bytes.NewReader(tokBody)); c != http.StatusBadRequest {
			t.Fatalf("import/token(%q:%d) expected 400, got %d %s", host, gwPort, c, string(b))
		}

		// 验证当 listen_addr 为 [::]:17890 时，/api/v1/config 同样拦截 Zone ID 自环
		cfgAny6Body, _ := json.Marshal(map[string]any{
			"listen_addr": "[::]:17890",
			"upstream": map[string]any{
				"type": "http",
				"host": host,
				"port": 17890,
			},
		})
		if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/config", srv.Token(), base, bytes.NewReader(cfgAny6Body)); c != http.StatusBadRequest {
			t.Fatalf("/api/v1/config([::]:17890 -> %q:17890) expected 400, got %d %s", host, c, string(b))
		}
	}
}

func TestWebUI_R3_DualWaitNonZeroExitCleansOrphanProfileGateway(t *testing.T) {
	t.Setenv("AGY_WEBUI_TEST_STUB", "1")
	stubCLI := copySelfAsStubCLI(t)
	upHost, upPort, targetURL, targetHits := newTestMockProxyAndTarget(t)

	srv, cfgDir, _ := setupTestServer(t, func(o *Options, _ string) {
		o.Config.TargetOverrides["agy"] = stubCLI
	})
	base := "http://" + srv.Addr()

	// 1. 创建空闲 custom Profile r3-orphan
	cProf, bProf, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base, strings.NewReader(fmt.Sprintf(
		`{"id":"r3-orphan","name":"双并发非零回收","upstream_mode":"custom","custom_upstream":{"type":"http","host":%q,"port":%d}}`, upHost, upPort,
	)))
	if cProf != http.StatusCreated {
		t.Fatalf("create r3-orphan failed: %d %s", cProf, string(bProf))
	}

	readyA := filepath.Join(t.TempDir(), "r3_a.ready")
	stopA := filepath.Join(t.TempDir(), "r3_a.stop")
	readyB := filepath.Join(t.TempDir(), "r3_b.ready")
	stopB := filepath.Join(t.TempDir(), "r3_b.stop")
	t.Cleanup(func() {
		_ = os.WriteFile(stopA, []byte("stop"), 0o644)
		_ = os.WriteFile(stopB, []byte("stop"), 0o644)
	})

	type launchResp struct {
		code int
		body []byte
	}
	resACh := make(chan launchResp, 1)
	resBCh := make(chan launchResp, 1)

	// 请求 A（创建新空闲网关，wait=true，先退出 exit 1）
	go func() {
		payloadA, _ := json.Marshal(map[string]any{
			"target_id":  "agy",
			"profile_id": "r3-orphan",
			"wait":       true,
			"args":       []string{"--ready-file", readyA, "--stop-file", stopA, "--sleep", "30s", "--exit-code", "1"},
		})
		c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base, bytes.NewReader(payloadA))
		resACh <- launchResp{code: c, body: b}
	}()

	waitFileExists(t, readyA, 15*time.Second)

	// 请求 B（并发复用 A 创建的网关，wait=true，后退出 exit 1）
	go func() {
		payloadB, _ := json.Marshal(map[string]any{
			"target_id":  "agy",
			"profile_id": "r3-orphan",
			"wait":       true,
			"args":       []string{"--ready-file", readyB, "--stop-file", stopB, "--sleep", "30s", "--exit-code", "1"},
		})
		c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base, bytes.NewReader(payloadB))
		resBCh <- launchResp{code: c, body: b}
	}()

	waitFileExists(t, readyB, 15*time.Second)

	// 确认 A 与 B 均已启动就绪并复用同一网关后，先放行 A 退出
	if err := os.WriteFile(stopA, []byte("go"), 0o644); err != nil {
		t.Fatalf("write stopA: %v", err)
	}

	// 等待先退出的 A 返回 400
	resA := <-resACh
	if resA.code != http.StatusBadRequest {
		t.Fatalf("expected wait=true A exit 1 to return 400, got %d %s", resA.code, string(resA.body))
	}

	// A 退出时 B 仍活跃：此时共享专属网关必须仍然保留且可转发
	midSnaps := srv.ProfileListenersSnapshot()
	midAddr := midSnaps["r3-orphan"]
	if midAddr == "" {
		t.Fatalf("gateway prematurely stopped while concurrent wait=true B still running: %+v", midSnaps)
	}
	gwURL, _ := url.Parse("http://" + midAddr)
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(gwURL)}, Timeout: 3 * time.Second}
	resp, err := hc.Get(targetURL)
	if err != nil {
		t.Fatalf("shared gateway stopped forwarding for B after A exited: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || targetHits.Load() < 1 {
		t.Fatalf("unexpected proxied response while B running: status=%d hits=%d", resp.StatusCode, targetHits.Load())
	}

	// 校验完成后放行 B 以 exit 1 退出
	if err := os.WriteFile(stopB, []byte("go"), 0o644); err != nil {
		t.Fatalf("write stopB: %v", err)
	}

	// 等待后退出的 B 也以 exit 1 退出
	resB := <-resBCh
	if resB.code != http.StatusBadRequest {
		t.Fatalf("expected wait=true B exit 1 to return 400, got %d %s", resB.code, string(resB.body))
	}

	// 关键断言：双并发 wait=true 均非零退出后，从未成功过的孤儿专属网关必须被彻底清理并同步 runtime.json
	if endSnaps := srv.ProfileListenersSnapshot(); endSnaps["r3-orphan"] != "" {
		t.Fatalf("orphan profile gateway leaked after dual wait=true non-zero exit: %+v", endSnaps)
	}
	if rt, rErr := launcher.LoadRuntimeState(cfgDir); rErr == nil {
		if addr, ok := rt.ProfileListeners["r3-orphan"]; ok && addr != "" {
			t.Fatalf("runtime.json still retains orphan r3-orphan listener %q", addr)
		}
	}

	// 2. 边界对照：若先有任意一次 LaunchTarget 成功返回 err==nil，则清除 pending 标记，后续复用失败不会误清已服务过成功实例的网关
	readyOK := filepath.Join(t.TempDir(), "r3_ok.ready")
	okPayload, _ := json.Marshal(map[string]any{
		"target_id":  "agy",
		"profile_id": "r3-orphan",
		"wait":       false,
		"args":       []string{"--ready-file", readyOK, "--sleep", "120ms", "--exit-code", "0"},
	})
	cOK, bOK, _ := doReq(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base, bytes.NewReader(okPayload))
	if cOK != http.StatusOK {
		t.Fatalf("expected successful wait=false launch, got %d %s", cOK, string(bOK))
	}
	var okDTO launcher.LaunchResult
	_ = json.Unmarshal(bOK, &okDTO)
	t.Cleanup(func() {
		if okDTO.PID > 0 {
			if p, pErr := os.FindProcess(okDTO.PID); pErr == nil {
				defer p.Release()
				_ = p.Kill()
			}
		}
	})
	waitFileExists(t, readyOK, 15*time.Second)
	time.Sleep(250 * time.Millisecond)

	// 再发起一个 wait=true 非零退出，由于此前网关已成功服务过，不应清理该既有网关
	failAfterOKPayload, _ := json.Marshal(map[string]any{
		"target_id":  "agy",
		"profile_id": "r3-orphan",
		"wait":       true,
		"args":       []string{"--sleep", "30ms", "--exit-code", "1"},
	})
	cFailAfter, _, _ := doReq(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base, bytes.NewReader(failAfterOKPayload))
	if cFailAfter != http.StatusBadRequest {
		t.Fatalf("expected 400 on exit 1 after success, got %d", cFailAfter)
	}
	if afterSnaps := srv.ProfileListenersSnapshot(); afterSnaps["r3-orphan"] != okDTO.ListenAddr {
		t.Fatalf("previously succeeded profile gateway should remain reusable (%q), got %+v", okDTO.ListenAddr, afterSnaps)
	}
}

type captureAuthProxy struct {
	ln          net.Listener
	mu          sync.Mutex
	authHeaders []string
	srv         *http.Server
}

func startCaptureAuthHTTPProxy(t *testing.T, addr string) *captureAuthProxy {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen capture proxy %s: %v", addr, err)
	}
	cp := &captureAuthProxy{ln: ln}
	cp.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cp.mu.Lock()
			if auth := r.Header.Get("Proxy-Authorization"); auth != "" {
				cp.authHeaders = append(cp.authHeaders, auth)
			}
			cp.mu.Unlock()
			if r.Method == http.MethodConnect {
				dst, dErr := net.DialTimeout("tcp", r.Host, 2*time.Second)
				if dErr != nil {
					http.Error(w, dErr.Error(), http.StatusBadGateway)
					return
				}
				hj := w.(http.Hijacker)
				w.WriteHeader(http.StatusOK)
				c, buf, _ := hj.Hijack()
				if buf.Reader.Buffered() > 0 {
					b, _ := buf.Peek(buf.Reader.Buffered())
					_, _ = dst.Write(b)
				}
				go func() { _, _ = io.Copy(dst, c); _ = dst.Close() }()
				go func() { _, _ = io.Copy(c, dst); _ = c.Close() }()
				return
			}
			req, _ := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, r.Body)
			resp, dErr := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}).Do(req)
			if dErr != nil {
				http.Error(w, dErr.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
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

func (c *captureAuthProxy) HostPort() (string, int) {
	h, pStr, _ := net.SplitHostPort(c.ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return h, p
}

func (c *captureAuthProxy) Reset() {
	c.mu.Lock()
	c.authHeaders = nil
	c.mu.Unlock()
}

func (c *captureAuthProxy) AssertNoSecret(t *testing.T, secret string) {
	t.Helper()
	c.mu.Lock()
	headers := append([]string(nil), c.authHeaders...)
	c.mu.Unlock()
	for _, h := range headers {
		if strings.Contains(h, secret) {
			t.Fatalf("raw secret leaked in Proxy-Authorization header %q", h)
		}
		if strings.HasPrefix(strings.ToLower(h), "basic ") {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[6:]))
			if err == nil && strings.Contains(string(raw), secret) {
				t.Fatalf("old proxy password %q leaked in Basic Proxy-Authorization %q", secret, string(raw))
			}
		}
	}
}

func TestWebUI_R6_1_HydrateAndAccountEndpointsNeverLeakOldPasswordAcrossHosts(t *testing.T) {
	// 1. 直接单元测试 hydrateCustomUpstreamForAuth
	existingProf := &launcher.Profile{
		ID:           "r6-unit",
		UpstreamMode: launcher.UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type:     "http",
			Host:     "[::1]",
			Port:     18080,
			Username: "corp-user",
			Password: "corp-secret-password",
		},
	}
	// 同 Type/Host([::1]==::1)/Port 应回填密码和空用户名
	same := hydrateCustomUpstreamForAuth(existingProf, &config.UpstreamConfig{
		Type:        "HTTP",
		Host:        "::1",
		Port:        18080,
		Password:    "",
		PasswordSet: true,
	})
	if same.Password != "corp-secret-password" || same.Username != "corp-user" {
		t.Fatalf("expected same upstream to hydrate password & username, got %+v", same)
	}
	// 不同 Port / Host / Type 均不可回填且必须将 PasswordSet 重置为 false
	for _, diff := range []*config.UpstreamConfig{
		{Type: "http", Host: "::1", Port: 18081, Username: "corp-user", Password: "", PasswordSet: true},
		{Type: "http", Host: "127.0.0.1", Port: 18080, Username: "corp-user", Password: "", PasswordSet: true},
		{Type: "socks5", Host: "::1", Port: 18080, Username: "corp-user", Password: "", PasswordSet: true},
	} {
		out := hydrateCustomUpstreamForAuth(existingProf, diff)
		if out.Password != "" || out.PasswordSet {
			t.Fatalf("expected Password==\"\" and PasswordSet==false for changed upstream %+v, got %+v", diff, out)
		}
	}

	// 2. 端到端 HTTP API + 抓包验证：token / oauth / local 三条重授权切换新主机路径均绝不把旧密码写盘或发给新代理
	t.Setenv("AGY_WEBUI_TEST_STUB", "1")
	stubCLI := copySelfAsStubCLI(t)
	hostHome := t.TempDir()
	_ = accountauth.WriteSandboxTokens(hostHome, &accountauth.SandboxTokenFile{
		Token: accountauth.SandboxOAuthToken{
			AccessToken:  "",
			TokenType:    "Bearer",
			RefreshToken: "1//r6-host-ro-rt",
			Expiry:       time.Now().Add(-1 * time.Hour).UTC().Format(time.RFC3339),
		},
		AuthMethod: "consumer",
	})

	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "r6-new-at",
				"token_type":    "Bearer",
				"refresh_token": "1//r6-new-rt",
				"expires_in":    3600,
				"scope":         strings.Join(accountauth.StandardScopes, " "),
				"id_token":      base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"email":"r6@example.com"}`)) + ".sig",
			})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "r6@example.com"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOAuth.Close()

	capNewProxy := startCaptureAuthHTTPProxy(t, "127.0.0.1:0")
	newHost, newPort := capNewProxy.HostPort()

	srv, cfgDir, _ := setupTestServer(t, func(o *Options, _ string) {
		o.HostHome = hostHome
		o.Config.TargetOverrides["agy"] = stubCLI
		o.OAuthClient = &accountauth.OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"}
		o.OAuthEndpoints = accountauth.OAuthEndpoints{
			AuthURL:     mockOAuth.URL + "/auth",
			TokenURL:    mockOAuth.URL + "/token",
			UserInfoURL: mockOAuth.URL + "/userinfo",
		}
	})
	base := "http://" + srv.Addr()

	const oldSecret = "corp-old-secret-999"
	seedOldProfile := func() {
		_, err := launcher.UpdateProfile(cfgDir, launcher.Profile{
			ID:           "r6-reauth",
			Name:         "R6重授权",
			UpstreamMode: launcher.UpstreamModeCustom,
			CustomUpstream: &config.UpstreamConfig{
				Type:     "http",
				Host:     "old-proxy.internal",
				Port:     18080,
				Username: "corp-user",
				Password: oldSecret,
			},
		})
		if err != nil {
			t.Fatalf("seed old profile failed: %v", err)
		}
	}

	cCreate, bCreate, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base, strings.NewReader(
		`{"id":"r6-reauth","name":"R6重授权","upstream_mode":"custom","custom_upstream":{"type":"http","host":"old-proxy.internal","port":18080,"username":"corp-user","password":"`+oldSecret+`"}}`,
	))
	if cCreate != http.StatusCreated {
		t.Fatalf("create profile failed: %d %s", cCreate, string(bCreate))
	}

	// 2a. /api/v1/accounts/import/token 切换到 capNewProxy
	capNewProxy.Reset()
	tokBody, _ := json.Marshal(map[string]any{
		"target_profile_id": "r6-reauth",
		"raw_input":         "1//r6-import-rt",
		"upstream_mode":     "custom",
		"verify_online":     true,
		"custom_upstream": map[string]any{
			"type":         "http",
			"host":         newHost,
			"port":         newPort,
			"username":     "corp-user",
			"password":     "",
			"password_set": true,
		},
	})
	if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/import/token", srv.Token(), base, bytes.NewReader(tokBody)); c != http.StatusOK {
		t.Fatalf("import/token switch host failed: %d %s", c, string(b))
	}
	capNewProxy.AssertNoSecret(t, oldSecret)
	pAfterTok, err := launcher.GetProfile(cfgDir, "r6-reauth")
	if err != nil || pAfterTok.CustomUpstream == nil || pAfterTok.CustomUpstream.Password != "" || pAfterTok.CustomUpstream.PasswordSet {
		t.Fatalf("import/token leaked or retained old password on disk: prof=%+v err=%v", pAfterTok, err)
	}
	// 启动并经由专属网关发请求，验证落盘后也不会发旧密码
	cL, bL, _ := doReq(t, http.MethodPost, base+"/api/v1/launch", srv.Token(), base, strings.NewReader(`{"target_id":"agy","profile_id":"r6-reauth","wait":false,"args":["--sleep","2s"]}`))
	if cL != http.StatusOK {
		t.Fatalf("launch after token switch failed: %d %s", cL, string(bL))
	}
	var lr launcher.LaunchResult
	_ = json.Unmarshal(bL, &lr)
	t.Cleanup(func() {
		if lr.PID > 0 {
			if p, e := os.FindProcess(lr.PID); e == nil {
				defer p.Release()
				_ = p.Kill()
			}
		}
	})
	gwURL, _ := url.Parse("http://" + lr.ListenAddr)
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(gwURL)}, Timeout: 3 * time.Second}).Get(mockOAuth.URL + "/userinfo")
	if err != nil {
		t.Fatalf("request via switched profile gateway failed: %v", err)
	}
	_ = resp.Body.Close()
	capNewProxy.AssertNoSecret(t, oldSecret)

	// 2b. /oauth/prepare + /oauth/callback 切换到 capNewProxy
	seedOldProfile()
	capNewProxy.Reset()
	prepBody, _ := json.Marshal(map[string]any{
		"target_profile_id": "r6-reauth",
		"upstream_mode":     "custom",
		"custom_upstream": map[string]any{
			"type":         "http",
			"host":         newHost,
			"port":         newPort,
			"username":     "corp-user",
			"password":     "",
			"password_set": true,
		},
	})
	cPrep, bPrep, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/oauth/prepare", srv.Token(), base, bytes.NewReader(prepBody))
	if cPrep != http.StatusOK {
		t.Fatalf("oauth/prepare switch host failed: %d %s", cPrep, string(bPrep))
	}
	var prep struct {
		FlowID  string `json:"flow_id"`
		AuthURL string `json:"auth_url"`
	}
	_ = json.Unmarshal(bPrep, &prep)
	au, _ := url.Parse(prep.AuthURL)
	cbBody, _ := json.Marshal(map[string]string{
		"flow_id":      prep.FlowID,
		"callback_url": "/oauth-callback?code=r6-code&state=" + url.QueryEscape(au.Query().Get("state")),
	})
	if cCB, bCB, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/oauth/callback", srv.Token(), base, bytes.NewReader(cbBody)); cCB != http.StatusOK {
		t.Fatalf("oauth/callback switch host failed: %d %s", cCB, string(bCB))
	}
	capNewProxy.AssertNoSecret(t, oldSecret)
	if pAfterOAuth, err := launcher.GetProfile(cfgDir, "r6-reauth"); err != nil || pAfterOAuth.CustomUpstream.Password != "" {
		t.Fatalf("oauth/callback leaked old password on disk: %+v err=%v", pAfterOAuth, err)
	}

	// 2c. /api/v1/accounts/import/local 切换到 capNewProxy
	seedOldProfile()
	capNewProxy.Reset()
	locBody, _ := json.Marshal(map[string]any{
		"target_profile_id": "r6-reauth",
		"source_id":         "file_jetski",
		"upstream_mode":     "custom",
		"custom_upstream": map[string]any{
			"type":         "http",
			"host":         newHost,
			"port":         newPort,
			"username":     "corp-user",
			"password":     "",
			"password_set": true,
		},
	})
	if cLoc, bLoc, _ := doReq(t, http.MethodPost, base+"/api/v1/accounts/import/local", srv.Token(), base, bytes.NewReader(locBody)); cLoc != http.StatusOK {
		t.Fatalf("import/local switch host failed: %d %s", cLoc, string(bLoc))
	}
	capNewProxy.AssertNoSecret(t, oldSecret)
	if pAfterLoc, err := launcher.GetProfile(cfgDir, "r6-reauth"); err != nil || pAfterLoc.CustomUpstream.Password != "" {
		t.Fatalf("import/local leaked old password on disk: %+v err=%v", pAfterLoc, err)
	}
}

func TestWebUI_R6_2_ConfigAndProfileHostTypeChangeAndUseCandidateReset(t *testing.T) {
	srv, cfgDir, gw := setupTestServer(t, func(o *Options, _ string) {
		o.Config.Upstream = config.UpstreamConfig{
			Type:     "http",
			Host:     "[::1]",
			Port:     19001,
			Username: "global-u",
			Password: "global-secret-password",
		}
		_ = o.Gateway.SetUpstream(o.Config.Upstream)
	})
	base := "http://" + srv.Addr()

	// 1a. 同协议且规范化主机一致（[::1] -> ::1）仅改端口，必须保留密码
	sameHostCfg, _ := json.Marshal(map[string]any{
		"listen_addr": gw.ListenAddr(),
		"upstream": map[string]any{
			"type":         "HTTP",
			"host":         "::1",
			"port":         19002,
			"username":     "global-u",
			"password":     "",
			"password_set": true,
		},
	})
	if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/config", srv.Token(), base, bytes.NewReader(sameHostCfg)); c != http.StatusOK {
		t.Fatalf("POST /api/v1/config same host failed: %d %s", c, string(b))
	}
	if up := gw.Upstream(); up.Password != "global-secret-password" || up.Port != 19002 {
		t.Fatalf("expected password preserved on same normalized host port change, got %+v", up)
	}

	// 1b. 更换 Host（::1 -> other-global.example）必须清空旧密码
	diffHostCfg, _ := json.Marshal(map[string]any{
		"listen_addr": gw.ListenAddr(),
		"upstream": map[string]any{
			"type":         "http",
			"host":         "other-global.example",
			"port":         19003,
			"username":     "global-u",
			"password":     "",
			"password_set": true,
		},
	})
	if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/config", srv.Token(), base, bytes.NewReader(diffHostCfg)); c != http.StatusOK {
		t.Fatalf("POST /api/v1/config diff host failed: %d %s", c, string(b))
	}
	if up := gw.Upstream(); up.Password != "" || up.PasswordSet {
		t.Fatalf("expected old global password NOT backfilled on host change, got %+v", up)
	}
	if saved, err := config.Load(srv.configPath); err != nil || saved.Upstream.Password != "" {
		t.Fatalf("expected disk config password empty after host change, saved=%+v err=%v", saved, err)
	}

	// 1c. 重置密码后更换 Type（http -> socks5），必须清空旧密码
	resetCfg, _ := json.Marshal(map[string]any{
		"listen_addr": gw.ListenAddr(),
		"upstream": map[string]any{
			"type":     "http",
			"host":     "127.0.0.1",
			"port":     19001,
			"username": "global-u",
			"password": "global-secret-password",
		},
	})
	if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/config", srv.Token(), base, bytes.NewReader(resetCfg)); c != http.StatusOK {
		t.Fatalf("reset config failed: %d %s", c, string(b))
	}
	diffTypeCfg, _ := json.Marshal(map[string]any{
		"listen_addr": gw.ListenAddr(),
		"upstream": map[string]any{
			"type":         "socks5",
			"host":         "127.0.0.1",
			"port":         19001,
			"username":     "global-u",
			"password":     "",
			"password_set": true,
		},
	})
	if c, b, _ := doReq(t, http.MethodPost, base+"/api/v1/config", srv.Token(), base, bytes.NewReader(diffTypeCfg)); c != http.StatusOK {
		t.Fatalf("POST /api/v1/config diff type failed: %d %s", c, string(b))
	}
	if up := gw.Upstream(); up.Password != "" || up.PasswordSet {
		t.Fatalf("expected old global password NOT backfilled on type change, got %+v", up)
	}

	// 2. PUT /api/v1/profiles/{id} 跨主机与跨协议绝不回填旧密码
	cProf, bProf, _ := doReq(t, http.MethodPost, base+"/api/v1/profiles", srv.Token(), base, strings.NewReader(
		`{"id":"p-r6-edit","name":"P-Edit","upstream_mode":"custom","custom_upstream":{"type":"http","host":"proxy-a.corp","port":28080,"username":"alice","password":"alice-corp-password"}}`,
	))
	if cProf != http.StatusCreated {
		t.Fatalf("create profile failed: %d %s", cProf, string(bProf))
	}
	putDiffHost, _ := json.Marshal(map[string]any{
		"id":            "p-r6-edit",
		"name":          "P-Edit",
		"upstream_mode": "custom",
		"custom_upstream": map[string]any{
			"type":         "socks5",
			"host":         "proxy-b.untrusted",
			"port":         29080,
			"username":     "alice",
			"password":     "",
			"password_set": true,
		},
	})
	if cPut, bPut, _ := doReq(t, http.MethodPut, base+"/api/v1/profiles/p-r6-edit", srv.Token(), base, bytes.NewReader(putDiffHost)); cPut != http.StatusOK {
		t.Fatalf("PUT profile failed: %d %s", cPut, string(bPut))
	}
	if gotProf, err := launcher.GetProfile(cfgDir, "p-r6-edit"); err != nil || gotProf.CustomUpstream.Password != "" || gotProf.CustomUpstream.PasswordSet {
		t.Fatalf("expected PUT profile across type/host not to backfill old password, got %+v err=%v", gotProf, err)
	}

	// 3. 验证 WebUI 静态页 useCandidate 重置用户名与 passwordSet 状态
	cHTML, htmlBytes, _ := doReq(t, http.MethodGet, base+"/", "", "", nil)
	if cHTML != http.StatusOK {
		t.Fatalf("GET / failed: %d", cHTML)
	}
	html := string(htmlBytes)
	idx := strings.Index(html, "window.useCandidate = function")
	if idx < 0 {
		t.Fatalf("window.useCandidate missing from index.html")
	}
	snippet := html[idx:]
	if end := strings.Index(snippet, "};"); end > 0 {
		snippet = snippet[:end]
	}
	for _, want := range []string{
		"getElementById('cfgUpUser').value = ''",
		"pwEl.value = ''",
		"pwEl.dataset.passwordSet = '0'",
		"pwEl.placeholder = '留空表示无认证'",
	} {
		if !strings.Contains(snippet, want) {
			t.Fatalf("useCandidate missing credential reset statement %q in:\n%s", want, snippet)
		}
	}

	// 4. 验证 WebUI 静态页包含编辑 Profile 入口与表单且保留删除确认
	for _, want := range []string{
		`id="editProfileCard"`,
		"openEditProfile(",
		"saveEditProfile",
		"window.confirm(",
		"/api/v1/profiles/' + encodeURIComponent(id)",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("index.html missing profile edit/delete UI element %q", want)
		}
	}
}
