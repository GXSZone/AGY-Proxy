package webui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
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
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/accountauth"
	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/detector"
	"github.com/agy-proxy/agy-proxy/internal/diag"
	"github.com/agy-proxy/agy-proxy/internal/i18n"
	"github.com/agy-proxy/agy-proxy/internal/integrity"
	"github.com/agy-proxy/agy-proxy/internal/launcher"
	"github.com/agy-proxy/agy-proxy/internal/proxy"
)

//go:embed assets/index.html
var assetsFS embed.FS

const maxRequestBodyBytes = 1 << 20 // 1 MiB

// Options 配置 WebUI 控制面板服务。
type Options struct {
	ListenAddr        string
	ConfigDir         string
	ConfigPath        string
	Token             string
	NoRegistry        bool
	Gateway           *proxy.Gateway
	Config            *config.Config
	DesktopTranslator *i18n.DesktopTranslator
	OAuthManager      *accountauth.OAuthFlowManager
	OAuthEndpoints    accountauth.OAuthEndpoints
	OAuthClient       *accountauth.OAuthClientConfig
	HostHome          string
	OnShutdown        func()
}

// SnapshotSummaryDTO 对齐 SnapshotResponseDTO 单项结构。
type SnapshotSummaryDTO struct {
	TargetID        detector.TargetID `json:"target_id"`
	RootDir         string            `json:"root_dir"`
	FileCount       int               `json:"file_count"`
	CoreBinaryCount int               `json:"core_binary_count"`
}

// SnapshotResponseDTO 对齐外部 SnapshotResponseDTO 契约。
type SnapshotResponseDTO struct {
	CapturedAt time.Time            `json:"captured_at"`
	Snapshots  []SnapshotSummaryDTO `json:"snapshots"`
}

type oauthFlowBinding struct {
	TargetProfileID string
	AccountName     string
	UpstreamMode    string
	CustomUpstream  *config.UpstreamConfig
	TempGateway     *proxy.Gateway
}

type oauthFlowCompletion struct {
	done        chan struct{}
	completedAt time.Time
	profile     *launcher.Profile
	err         error
}

// Server 提供绑定本地回环的控制面板静态页与受 Token/Origin 保护的 REST API。
type Server struct {
	listenAddr string
	configDir  string
	configPath string
	token      string
	noRegistry bool
	onShutdown func()

	mu                sync.RWMutex
	cfgWriteMu        sync.Mutex
	gwToggleMu        sync.Mutex
	cfg               *config.Config
	gateway           *proxy.Gateway
	desktopTranslator *i18n.DesktopTranslator

	oauthMgr       *accountauth.OAuthFlowManager
	oauthEndpoints accountauth.OAuthEndpoints
	oauthClient    *accountauth.OAuthClientConfig
	hostHome       string
	oauthMetaMu    sync.Mutex
	oauthFlowMeta  map[string]oauthFlowBinding
	oauthCompleted map[string]*oauthFlowCompletion

	pgMu                sync.Mutex
	profileGateways     map[string]*proxy.Gateway
	profOpsMu           sync.Mutex
	profCreateMu        sync.Mutex
	profLocks           map[string]*sync.Mutex
	profileLaunchCount  map[string]int
	profilePendingNewGW map[string]bool
	rtMu                sync.Mutex

	detectBaseMu      sync.Mutex
	cachedBaseTargets []detector.TargetStatus
	cachedBaseAt      time.Time
	cachedBaseCfgKey  string

	lifeMu       sync.Mutex
	ln           net.Listener
	httpServer   *http.Server
	boundAddr    string
	boundPort    string
	startedAt    time.Time
	running      atomic.Bool
	shutdownOnce sync.Once
	indexHTML    []byte
}

// GenerateToken 生成高熵随机十六进制控制令牌。
func GenerateToken() (string, error) {
	var buf [24]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

// NewServer 初始化 WebUI 控制服务实例。
func NewServer(opts Options) (*Server, error) {
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		return nil, fmt.Errorf("load embedded index.html: %w", err)
	}

	listenAddr := strings.TrimSpace(opts.ListenAddr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}

	cfgDir := strings.TrimSpace(opts.ConfigDir)
	if cfgDir == "" {
		resolved, rErr := config.ResolveConfigDir()
		if rErr != nil {
			return nil, rErr
		}
		cfgDir = resolved
	}

	cfgPath := strings.TrimSpace(opts.ConfigPath)
	if cfgPath == "" {
		cfgPath = filepath.Join(cfgDir, config.ConfigFileName)
	}

	var cfg *config.Config
	if opts.Config != nil {
		cfg = opts.Config.Clone()
	} else {
		loaded, loadErr := config.Load(cfgPath)
		if loadErr != nil {
			cfg = config.DefaultConfig()
		} else {
			cfg = loaded
		}
	}

	token := strings.TrimSpace(opts.Token)
	if token == "" {
		gen, gErr := GenerateToken()
		if gErr != nil {
			return nil, gErr
		}
		token = gen
	}

	dt := opts.DesktopTranslator
	if dt == nil {
		dt = i18n.NewDesktopTranslator()
	}

	endpoints := opts.OAuthEndpoints
	defEndpoints := accountauth.DefaultOAuthEndpoints()
	if strings.TrimSpace(endpoints.AuthURL) == "" {
		endpoints.AuthURL = defEndpoints.AuthURL
	}
	if strings.TrimSpace(endpoints.TokenURL) == "" {
		endpoints.TokenURL = defEndpoints.TokenURL
	}
	if strings.TrimSpace(endpoints.UserInfoURL) == "" {
		endpoints.UserInfoURL = defEndpoints.UserInfoURL
	}
	oauthMgr := opts.OAuthManager
	if oauthMgr == nil {
		oauthMgr = accountauth.NewOAuthFlowManager(endpoints)
	}
	hostHome := strings.TrimSpace(opts.HostHome)
	if hostHome == "" {
		hostHome = accountauth.ResolveHostHome()
	}

	return &Server{
		listenAddr:        listenAddr,
		configDir:         cfgDir,
		configPath:        cfgPath,
		token:             token,
		noRegistry:        opts.NoRegistry,
		onShutdown:        opts.OnShutdown,
		cfg:               cfg,
		gateway:           opts.Gateway,
		desktopTranslator: dt,
		oauthMgr:          oauthMgr,
		oauthEndpoints:    endpoints,
		oauthClient:       opts.OAuthClient,
		hostHome:          hostHome,
		oauthFlowMeta:     make(map[string]oauthFlowBinding),
		oauthCompleted:    make(map[string]*oauthFlowCompletion),
		profileGateways:   make(map[string]*proxy.Gateway),
		profLocks:         make(map[string]*sync.Mutex),
		indexHTML:         htmlBytes,
	}, nil
}

// Start 同步绑定端口并启动 HTTP 服务；返回时端口已就绪。
func (s *Server) Start() error {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()

	if s.running.Load() {
		return errors.New("webui server is already running")
	}

	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("listen webui %s: %w", s.listenAddr, err)
	}

	bound := ln.Addr().String()
	_, port, _ := net.SplitHostPort(bound)

	srv := &http.Server{
		Handler:           s.buildHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	s.ln = ln
	s.httpServer = srv
	s.boundAddr = bound
	s.boundPort = port
	s.startedAt = time.Now()
	s.running.Store(true)

	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			s.running.Store(false)
		}
	}()
	return nil
}

// Stop 优雅关闭 HTTP 服务并停止所有托管的 Profile 专属网关。
func (s *Server) Stop(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.lifeMu.Lock()
	srv := s.httpServer
	ln := s.ln
	s.httpServer = nil
	s.ln = nil
	s.running.Store(false)
	s.lifeMu.Unlock()

	var errs []error
	if srv != nil {
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
			errs = append(errs, err)
		}
	} else if ln != nil {
		_ = ln.Close()
	}

	if err := s.stopAllProfileGateways(ctx); err != nil {
		errs = append(errs, err)
	}
	s.oauthMetaMu.Lock()
	pendingFlows := make([]oauthFlowBinding, 0, len(s.oauthFlowMeta))
	pendingIDs := make([]string, 0, len(s.oauthFlowMeta))
	for fid, binding := range s.oauthFlowMeta {
		pendingFlows = append(pendingFlows, binding)
		pendingIDs = append(pendingIDs, fid)
		delete(s.oauthFlowMeta, fid)
	}
	clear(s.oauthCompleted)
	s.oauthMetaMu.Unlock()
	for i, binding := range pendingFlows {
		if binding.TempGateway != nil {
			_ = binding.TempGateway.Stop(ctx)
		}
		if s.oauthMgr != nil {
			_ = s.oauthMgr.Cancel(pendingIDs[i])
		}
	}
	return errors.Join(errs...)
}

// Addr 返回实际绑定的监听地址（例如 127.0.0.1:54321）。
func (s *Server) Addr() string {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	return s.boundAddr
}

// Token 返回当前服务使用的控制令牌。
func (s *Server) Token() string {
	return s.token
}

// DashboardURL 返回携带令牌的本地控制台 URL。
func (s *Server) DashboardURL() string {
	addr := s.Addr()
	if addr == "" {
		addr = s.listenAddr
	}
	return fmt.Sprintf("http://%s/#token=%s", addr, url.QueryEscape(s.token))
}

// ProfileListenersSnapshot 返回当前托管的 Profile 专属监听地址映射副本。
func (s *Server) ProfileListenersSnapshot() map[string]string {
	s.pgMu.Lock()
	defer s.pgMu.Unlock()
	if len(s.profileGateways) == 0 {
		return nil
	}
	out := make(map[string]string, len(s.profileGateways))
	for id, gw := range s.profileGateways {
		if gw != nil {
			if addr := gw.ListenAddr(); addr != "" {
				out[id] = addr
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) getConfig() *config.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cfg == nil {
		return config.DefaultConfig()
	}
	return s.cfg.Clone()
}

func (s *Server) getGateway() *proxy.Gateway {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gateway
}

func (s *Server) buildHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				writeJSONError(w, http.StatusInternalServerError, "internal server error")
			}
		}()

		path := r.URL.Path
		if path == "/" || path == "/index.html" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handleIndex(w, r)
			return
		}

		if !strings.HasPrefix(path, "/api/v1/") {
			writeJSONError(w, http.StatusNotFound, "not found")
			return
		}

		// 所有 /api/v1/* 端点强制校验 Token 与同源 Origin/Referer
		if !s.authorizeAPI(w, r) {
			return
		}

		s.routeAPI(w, r)
	})
}

func (s *Server) authorizeAPI(w http.ResponseWriter, r *http.Request) bool {
	gotToken := strings.TrimSpace(r.Header.Get("X-AGY-Token"))
	if subtle.ConstantTimeCompare([]byte(gotToken), []byte(s.token)) != 1 {
		writeJSONError(w, http.StatusUnauthorized, "missing or invalid X-AGY-Token")
		return false
	}

	if origin, hasOrigin := r.Header["Origin"]; hasOrigin {
		val := ""
		if len(origin) > 0 {
			val = strings.TrimSpace(origin[0])
		}
		if !s.isAllowedOrigin(val) {
			writeJSONError(w, http.StatusForbidden, "cross-origin request rejected")
			return false
		}
	}

	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		if !s.isAllowedReferer(ref) {
			writeJSONError(w, http.StatusForbidden, "cross-origin referer rejected")
			return false
		}
	}
	return true
}

func (s *Server) isAllowedOrigin(origin string) bool {
	if origin == "" || strings.EqualFold(origin, "null") {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	return s.isAllowedLoopbackHostPort(u.Hostname(), u.Port())
}

func (s *Server) isAllowedReferer(ref string) bool {
	u, err := url.Parse(ref)
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	return s.isAllowedLoopbackHostPort(u.Hostname(), u.Port())
}

func (s *Server) isAllowedLoopbackHostPort(host, port string) bool {
	s.lifeMu.Lock()
	boundPort := s.boundPort
	s.lifeMu.Unlock()

	h := strings.ToLower(strings.Trim(host, "[]"))
	if h != "127.0.0.1" && h != "localhost" && h != "::1" {
		return false
	}
	if port == "" {
		port = "80"
	}
	return boundPort != "" && port == boundPort
}

func (s *Server) routeAPI(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/api/v1/health":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleHealth(w, r)

	case p == "/api/v1/config":
		switch r.Method {
		case http.MethodGet:
			s.handleGetConfig(w, r)
		case http.MethodPost:
			s.handlePostConfig(w, r)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}

	case p == "/api/v1/targets":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleTargets(w, r)

	case p == "/api/v1/profiles":
		switch r.Method {
		case http.MethodGet:
			s.handleListProfiles(w, r)
		case http.MethodPost:
			s.handleCreateProfile(w, r)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}

	case strings.HasPrefix(p, "/api/v1/profiles/"):
		rawID := strings.TrimPrefix(p, "/api/v1/profiles/")
		if rawID == "" || strings.Contains(rawID, "/") {
			writeJSONError(w, http.StatusNotFound, "not found")
			return
		}
		id, err := url.PathUnescape(rawID)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid profile id")
			return
		}
		switch r.Method {
		case http.MethodPut:
			s.handleUpdateProfile(w, r, id)
		case http.MethodDelete:
			s.handleDeleteProfile(w, r, id)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}

	case p == "/api/v1/integrity/snapshot":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleIntegritySnapshot(w, r)

	case p == "/api/v1/integrity/verify":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleIntegrityVerify(w, r)

	case p == "/api/v1/proxy/stats":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleProxyStats(w, r)

	case p == "/api/v1/proxy/logs":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleProxyLogs(w, r)

	case p == "/api/v1/diag/run":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleDiagRun(w, r)

	case p == "/api/v1/launch":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleLaunch(w, r)

	case p == "/api/v1/i18n/apply":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleI18nApply(w, r, true)

	case p == "/api/v1/i18n/revert":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleI18nApply(w, r, false)

	case p == "/api/v1/i18n/boundaries":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleI18nBoundaries(w, r)

	case p == "/api/v1/i18n/status":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleI18nStatus(w, r)

	case p == "/api/v1/gateway/toggle":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleGatewayToggle(w, r)

	case p == "/api/v1/processes/stop":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleStopProcess(w, r)

	case p == "/api/v1/accounts/oauth/prepare":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleOAuthPrepare(w, r)

	case p == "/api/v1/accounts/oauth/status":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleOAuthStatus(w, r)

	case p == "/api/v1/accounts/oauth/callback":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleOAuthCallback(w, r)

	case p == "/api/v1/accounts/oauth/cancel":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleOAuthCancel(w, r)

	case p == "/api/v1/accounts/local-sources":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleListLocalSources(w, r)

	case p == "/api/v1/accounts/import/local":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleImportLocalSource(w, r)

	case p == "/api/v1/accounts/import/token":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleImportToken(w, r)

	case p == "/api/v1/env/repair":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleEnvRepair(w, r)

	case p == "/api/v1/shutdown":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleShutdown(w, r)

	default:
		writeJSONError(w, http.StatusNotFound, "unknown api endpoint")
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(s.indexHTML)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	gw := s.getGateway()
	gwRunning := false
	listenAddr := ""
	if gw != nil {
		st := gw.Stats()
		gwRunning = st.Running
		listenAddr = st.ListenAddr
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	memMB := float64(ms.Alloc) / (1024 * 1024)

	cfg := s.getConfig()
	upSummary := "未配置上游"
	if cfg.Upstream.Type != "" && cfg.Upstream.Host != "" && cfg.Upstream.Port > 0 {
		upSummary = fmt.Sprintf("%s · %s:%d", strings.ToUpper(cfg.Upstream.Type), cfg.Upstream.Host, cfg.Upstream.Port)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"pid":              os.Getpid(),
		"listen_addr":      listenAddr,
		"webui_addr":       s.Addr(),
		"gateway_running":  gwRunning,
		"uptime_seconds":   int64(time.Since(s.startedAt).Seconds()),
		"memory_mb":        float64(int(memMB*10+0.5)) / 10,
		"upstream_summary": upSummary,
	})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.getConfig().Redacted())
}

func (s *Server) handlePostConfig(w http.ResponseWriter, r *http.Request) {
	rawBytes, statusCode, err := readLimitedBody(w, r)
	if err != nil {
		writeJSONError(w, statusCode, err.Error())
		return
	}
	if len(bytes.TrimSpace(rawBytes)) == 0 {
		writeJSONError(w, http.StatusBadRequest, "empty JSON body")
		return
	}

	var top map[string]json.RawMessage
	if err := decodeStrictJSON(rawBytes, &top); err != nil || top == nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON object")
		return
	}

	s.cfgWriteMu.Lock()
	defer s.cfgWriteMu.Unlock()

	cur := s.getConfig()
	merged := cur.Clone()

	if raw, ok := top["listen_addr"]; ok {
		var val string
		if err := json.Unmarshal(raw, &val); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid listen_addr")
			return
		}
		merged.ListenAddr = val
	}

	if raw, ok := top["upstream"]; ok {
		var upMap map[string]json.RawMessage
		if err := decodeStrictJSON(raw, &upMap); err != nil || upMap == nil {
			writeJSONError(w, http.StatusBadRequest, "invalid upstream object")
			return
		}
		var upReq config.UpstreamConfig
		if err := json.Unmarshal(raw, &upReq); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid upstream payload")
			return
		}
		// 仅当客户端提交同协议且同规范化主机的脱敏表单（password=="" 且 password_set==true）时，回填内存原密码；
		// 切换 Type 或 Host 时严禁回填旧密码。
		if strings.TrimSpace(cur.Upstream.Type) != "" &&
			strings.TrimSpace(upReq.Type) != "" &&
			strings.EqualFold(strings.TrimSpace(cur.Upstream.Type), strings.TrimSpace(upReq.Type)) &&
			strings.EqualFold(proxy.NormalizeHostForDial(cur.Upstream.Host), proxy.NormalizeHostForDial(upReq.Host)) &&
			upReq.Password == "" && upReq.PasswordSet {
			upReq.Password = cur.Upstream.Password
		}
		upReq.PasswordSet = false
		merged.Upstream = upReq
	}

	if raw, ok := top["target_overrides"]; ok {
		var ov map[string]string
		if err := json.Unmarshal(raw, &ov); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid target_overrides")
			return
		}
		if ov == nil {
			ov = map[string]string{}
		}
		merged.TargetOverrides = ov
	}

	if raw, ok := top["localization"]; ok {
		var loc config.LocalizationConfig
		if err := json.Unmarshal(raw, &loc); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid localization")
			return
		}
		merged.Localization = loc
	}

	if raw, ok := top["bypass_hosts"]; ok {
		var bh []string
		if err := json.Unmarshal(raw, &bh); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid bypass_hosts")
			return
		}
		if bh == nil {
			bh = []string{}
		}
		merged.BypassHosts = bh
	}

	if raw, ok := top["ui"]; ok {
		uiCfg := merged.UI
		if err := json.Unmarshal(raw, &uiCfg); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid ui config")
			return
		}
		merged.UI = uiCfg
	}

	if err := merged.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	gw := s.getGateway()
	if gw != nil {
		if err := gw.SetUpstream(merged.Upstream); err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("update gateway upstream: %v", err))
			return
		}
	}

	if err := config.Save(s.configPath, merged); err != nil {
		if gw != nil {
			_ = gw.SetUpstream(cur.Upstream)
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("save config: %v", err))
		return
	}

	if merged.UI.AutoStart != cur.UI.AutoStart {
		_ = config.SyncAutoStart(merged.UI.AutoStart, "", s.noRegistry)
	}

	s.mu.Lock()
	s.cfg = merged.Clone()
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, merged.Redacted())
}

const profileDetectBaseTTL = 15 * time.Second

func (s *Server) detectBaseCacheKey(cfg *config.Config) string {
	var b strings.Builder
	if s.noRegistry {
		b.WriteString("nr=1")
	} else {
		b.WriteString("nr=0")
	}
	if cfg != nil && len(cfg.TargetOverrides) > 0 {
		keys := make([]string, 0, len(cfg.TargetOverrides))
		for k := range cfg.TargetOverrides {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteByte('|')
			b.WriteString(k)
			b.WriteByte('=')
			b.WriteString(cfg.TargetOverrides[k])
		}
	}
	return b.String()
}

func cloneBaseTargetsStripProcs(targets []detector.TargetStatus) []detector.TargetStatus {
	out := make([]detector.TargetStatus, len(targets))
	for i, t := range targets {
		cp := t
		cp.ExtraPaths = append([]string(nil), t.ExtraPaths...)
		cp.Notes = append([]string(nil), t.Notes...)
		cp.ThirdPartyArtifacts = append([]string(nil), t.ThirdPartyArtifacts...)
		cp.Running = false
		cp.MainPIDs = nil
		cp.Processes = nil
		cp.ProxyEnvActive = false
		out[i] = cp
	}
	return out
}

func (s *Server) refreshBaseTargetsCache(cfgKey string, targets []detector.TargetStatus) {
	if len(targets) == 0 {
		return
	}
	stripped := cloneBaseTargetsStripProcs(targets)
	s.detectBaseMu.Lock()
	s.cachedBaseTargets = stripped
	s.cachedBaseAt = time.Now()
	s.cachedBaseCfgKey = cfgKey
	s.detectBaseMu.Unlock()
}

func (s *Server) detectTargetsFastForProfiles(ctx context.Context) ([]detector.TargetStatus, error) {
	cfg := s.getConfig()
	cfgKey := s.detectBaseCacheKey(cfg)

	s.detectBaseMu.Lock()
	var baseCopy []detector.TargetStatus
	if len(s.cachedBaseTargets) > 0 && s.cachedBaseCfgKey == cfgKey && time.Since(s.cachedBaseAt) < profileDetectBaseTTL {
		baseCopy = cloneBaseTargetsStripProcs(s.cachedBaseTargets)
	}
	s.detectBaseMu.Unlock()

	if len(baseCopy) > 0 {
		if attached, err := detector.AttachProcesses(ctx, baseCopy, cfg, detector.DetectOptions{NoRegistry: s.noRegistry}); err == nil {
			return attached, nil
		}
	}

	targets, err := detector.DetectAll(ctx, cfg, detector.DetectOptions{NoRegistry: s.noRegistry})
	if err != nil {
		return nil, err
	}
	s.refreshBaseTargetsCache(cfgKey, targets)
	return targets, nil
}

func (s *Server) handleTargets(w http.ResponseWriter, r *http.Request) {
	cfg := s.getConfig()
	targets, err := detector.DetectAll(r.Context(), cfg, detector.DetectOptions{NoRegistry: s.noRegistry})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.refreshBaseTargetsCache(s.detectBaseCacheKey(cfg), targets)
	if targets == nil {
		targets = []detector.TargetStatus{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": targets})
}

func (s *Server) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	list, err := launcher.ListProfiles(s.configDir)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	listeners := s.ProfileListenersSnapshot()
	targets, _ := s.detectTargetsFastForProfiles(r.Context())
	rtMap := launcher.ClassifyProfilesRuntime(s.configDir, list, targets)

	type profileListItemDTO struct {
		launcher.Profile
		RunningCount   int      `json:"running_count"`
		ActiveTargets  []string `json:"active_targets,omitempty"`
		DesktopRunning bool     `json:"desktop_running,omitempty"`
		DesktopPID     int      `json:"desktop_pid,omitempty"`
		IDERunning     bool     `json:"ide_running,omitempty"`
		IDEPID         int      `json:"ide_pid,omitempty"`
		CLIRunning     bool     `json:"cli_running,omitempty"`
		CLIPID         int      `json:"cli_pid,omitempty"`
	}

	out := make([]profileListItemDTO, 0, len(list))
	for i := range list {
		red := list[i].Redacted()
		if red.ListenAddr == "" && listeners != nil {
			if addr, ok := lookupCaseFold(listeners, red.ID); ok {
				red.ListenAddr = addr
			}
		}
		item := profileListItemDTO{Profile: *red}
		if rt, ok := rtMap[red.ID]; ok {
			item.RunningCount = rt.RunningCount
			item.ActiveTargets = rt.ActiveTargets
			item.DesktopRunning = rt.DesktopRunning
			item.DesktopPID = rt.DesktopPID
			item.IDERunning = rt.IDERunning
			item.IDEPID = rt.IDEPID
			item.CLIRunning = rt.CLIRunning
			item.CLIPID = rt.CLIPID
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": out})
}

func (s *Server) checkCustomUpstreamSelfLoop(profileID, mode string, up *config.UpstreamConfig) error {
	if !strings.EqualFold(strings.TrimSpace(mode), launcher.UpstreamModeCustom) || up == nil {
		return nil
	}
	if cfgAddr := strings.TrimSpace(s.getConfig().ListenAddr); cfgAddr != "" {
		if err := proxy.CheckUpstreamSelfLoop(cfgAddr, *up); err != nil {
			return err
		}
	}
	if gw := s.getGateway(); gw != nil {
		if gwAddr := strings.TrimSpace(gw.ListenAddr()); gwAddr != "" {
			if err := proxy.CheckUpstreamSelfLoop(gwAddr, *up); err != nil {
				return err
			}
		}
	}
	if pid := strings.TrimSpace(profileID); pid != "" {
		if listeners := s.ProfileListenersSnapshot(); listeners != nil {
			if pAddr, ok := lookupCaseFold(listeners, pid); ok && strings.TrimSpace(pAddr) != "" {
				if err := proxy.CheckUpstreamSelfLoop(pAddr, *up); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (s *Server) handleCreateProfile(w http.ResponseWriter, r *http.Request) {
	var input launcher.Profile
	if code, err := decodeJSONBody(w, r, &input, false); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if launcher.ValidateProfileID(input.ID) == nil {
		mu := s.profileLock(input.ID)
		mu.Lock()
		defer mu.Unlock()
	}
	if err := s.checkCustomUpstreamSelfLoop(input.ID, input.UpstreamMode, input.CustomUpstream); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	created, err := launcher.CreateProfile(s.configDir, input)
	if err != nil {
		switch {
		case errors.Is(err, launcher.ErrProfileExists):
			writeJSONError(w, http.StatusConflict, err.Error())
		case errors.Is(err, launcher.ErrInvalidProfileID),
			errors.Is(err, launcher.ErrInvalidUpstreamMode),
			errors.Is(err, launcher.ErrMissingCustomUpstream),
			strings.Contains(err.Error(), "invalid custom_upstream"):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		default:
			writeJSONError(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusCreated, created.Redacted())
}

func (s *Server) handleUpdateProfile(w http.ResponseWriter, r *http.Request, pathID string) {
	var input launcher.Profile
	if code, err := decodeJSONBody(w, r, &input, false); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if strings.TrimSpace(input.ID) == "" {
		input.ID = pathID
	} else if !strings.EqualFold(input.ID, pathID) {
		writeJSONError(w, http.StatusBadRequest, "profile id in body does not match URL")
		return
	}

	mu := s.profileLock(input.ID)
	mu.Lock()
	defer mu.Unlock()

	if err := s.checkCustomUpstreamSelfLoop(input.ID, input.UpstreamMode, input.CustomUpstream); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	prevProf, prevErr := launcher.GetProfile(s.configDir, input.ID)
	if prevErr != nil {
		if errors.Is(prevErr, launcher.ErrProfileNotFound) {
			writeJSONError(w, http.StatusNotFound, prevErr.Error())
			return
		}
		writeJSONError(w, http.StatusBadRequest, prevErr.Error())
		return
	}

	updated, err := launcher.UpdateProfile(s.configDir, input)
	if err != nil {
		switch {
		case errors.Is(err, launcher.ErrProfileNotFound):
			writeJSONError(w, http.StatusNotFound, err.Error())
		default:
			writeJSONError(w, http.StatusBadRequest, err.Error())
		}
		return
	}

	if err := s.reconcileProfileGateway(r.Context(), updated); err != nil {
		// 回滚档案配置，保持原子一致性
		_, _ = launcher.UpdateProfile(s.configDir, *prevProf)
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("reconcile profile gateway: %v", err))
		return
	}
	if listeners := s.ProfileListenersSnapshot(); listeners != nil {
		if addr, ok := lookupCaseFold(listeners, updated.ID); ok {
			updated.ListenAddr = addr
		}
	}
	writeJSON(w, http.StatusOK, updated.Redacted())
}

func (s *Server) handleDeleteProfile(w http.ResponseWriter, r *http.Request, id string) {
	if err := launcher.ValidateProfileID(id); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	mu := s.profileLock(id)
	mu.Lock()
	defer mu.Unlock()

	// 先在文件锁保护下确认无活跃进程并原子删除 Profile，成功后再停止并回收专属托管网关，
	// 防止并发启动竞态导致返回 409 Conflict 时误停活跃进程正在使用的网关。
	if err := launcher.DeleteProfile(r.Context(), s.configDir, id, launcher.ProfileActiveOptions{NoRegistry: s.noRegistry}); err != nil {
		switch {
		case errors.Is(err, launcher.ErrProfileNotFound):
			writeJSONError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, launcher.ErrProfileActive):
			writeJSONError(w, http.StatusConflict, err.Error())
		case errors.Is(err, launcher.ErrInvalidProfileID):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		default:
			writeJSONError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	s.stopAndRemoveProfileGateway(r.Context(), id)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleIntegritySnapshot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Out      string `json:"out"`
		TargetID string `json:"target_id"`
	}
	if code, err := decodeJSONBody(w, r, &req, true); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}

	targets, err := detector.DetectAll(r.Context(), s.getConfig(), detector.DetectOptions{NoRegistry: s.noRegistry})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	filtered, err := filterTargetsByID(targets, req.TargetID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	bundle, err := integrity.CaptureAll(r.Context(), filtered)
	if err != nil {
		if errors.Is(err, integrity.ErrTargetNotInstalled) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	outPath := strings.TrimSpace(req.Out)
	if outPath == "" {
		outPath = filepath.Join(s.configDir, "baseline.json")
	}
	if err := writeJSONFile(outPath, bundle); err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("write baseline %s: %v", outPath, err))
		return
	}

	resp := SnapshotResponseDTO{
		CapturedAt: bundle.CapturedAt,
		Snapshots:  make([]SnapshotSummaryDTO, 0, len(bundle.Snapshots)),
	}
	for _, snap := range bundle.Snapshots {
		coreCount := 0
		for _, e := range snap.Entries {
			if e.IsCoreBinary {
				coreCount++
			}
		}
		resp.Snapshots = append(resp.Snapshots, SnapshotSummaryDTO{
			TargetID:        snap.TargetID,
			RootDir:         snap.RootDir,
			FileCount:       snap.TotalFiles,
			CoreBinaryCount: coreCount,
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleIntegrityVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Baseline string `json:"baseline"`
		TargetID string `json:"target_id"`
	}
	if code, err := decodeJSONBody(w, r, &req, true); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}

	basePath := strings.TrimSpace(req.Baseline)
	if basePath == "" {
		basePath = filepath.Join(s.configDir, "baseline.json")
	}
	bundle, err := loadBaselineBundle(basePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("baseline file not found: %s", basePath))
			return
		}
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("load baseline %s: %v", basePath, err))
		return
	}

	if tid := strings.TrimSpace(req.TargetID); tid != "" {
		if !isValidTargetID(tid) {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("unknown target_id %q", tid))
			return
		}
		var sub []*integrity.Snapshot
		for _, snap := range bundle.Snapshots {
			if snap != nil && string(snap.TargetID) == tid {
				sub = append(sub, snap)
			}
		}
		bundle.Snapshots = sub
	}

	targets, err := detector.DetectAll(r.Context(), s.getConfig(), detector.DetectOptions{NoRegistry: s.noRegistry})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	report, err := integrity.VerifyAll(r.Context(), bundle, targets)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleProxyStats(w http.ResponseWriter, _ *http.Request) {
	gw := s.getGateway()
	if gw == nil {
		writeJSON(w, http.StatusOK, proxy.ProxyStats{})
		return
	}
	writeJSON(w, http.StatusOK, gw.Stats())
}

func (s *Server) handleProxyLogs(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if rawLim := strings.TrimSpace(r.URL.Query().Get("limit")); rawLim != "" {
		n, err := strconv.Atoi(rawLim)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid limit parameter")
			return
		}
		limit = n
	}
	gw := s.getGateway()
	var events []proxy.ConnEvent
	if gw != nil {
		events = gw.RecentLogs(limit)
	}
	if events == nil {
		events = []proxy.ConnEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": events})
}

func (s *Server) handleDiagRun(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProbeURL      string `json:"probe_url"`
		ScanUpstreams *bool  `json:"scan_upstreams"`
		Timeout       string `json:"timeout"`
	}
	if code, err := decodeJSONBody(w, r, &req, true); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}

	scan := true
	if req.ScanUpstreams != nil {
		scan = *req.ScanUpstreams
	}
	var timeout time.Duration
	if strings.TrimSpace(req.Timeout) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(req.Timeout))
		if err != nil || d <= 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid timeout duration")
			return
		}
		timeout = d
	}

	opts := diag.DiagOptions{
		ProbeURL:      strings.TrimSpace(req.ProbeURL),
		ScanUpstreams: scan,
		NoRegistry:    s.noRegistry,
		Timeout:       timeout,
	}
	// 使用完整未脱敏配置与运行中网关，即便 overall_status=error/degraded 仍返回 HTTP 200 OK
	rep := diag.RunDiagnosticsWithOptions(r.Context(), s.getGateway(), s.getConfig(), opts)
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleLaunch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetID  string   `json:"target_id"`
		ProfileID string   `json:"profile_id"`
		ProxyAddr string   `json:"proxy_addr"`
		CDPPort   *int     `json:"cdp_port"`
		DryRun    bool     `json:"dry_run"`
		Wait      bool     `json:"wait"`
		Args      []string `json:"args"`
	}
	if code, err := decodeJSONBody(w, r, &req, false); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}

	tid := strings.TrimSpace(req.TargetID)
	if !isValidTargetID(tid) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid target_id %q", req.TargetID))
		return
	}

	cfg := s.getConfig()
	targets, err := detector.DetectAll(r.Context(), cfg, detector.DetectOptions{NoRegistry: s.noRegistry})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var target detector.TargetStatus
	found := false
	for _, t := range targets {
		if string(t.ID) == tid {
			target = t
			found = true
			break
		}
	}
	if !found || !target.Installed {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("target %s is not installed", tid))
		return
	}

	opts := launcher.DefaultLaunchOptions()
	opts.ConfigDir = s.configDir
	opts.NoRegistry = s.noRegistry
	opts.ProfileID = strings.TrimSpace(req.ProfileID)
	opts.ProxyAddr = strings.TrimSpace(req.ProxyAddr)
	opts.DryRun = req.DryRun
	opts.Wait = req.Wait
	opts.ExtraArgs = req.Args
	if req.CDPPort != nil {
		opts.CDPPort = *req.CDPPort
	}

	var profMu *sync.Mutex
	var profLocked bool
	unlockProfile := func() {
		if profLocked && profMu != nil {
			profLocked = false
			profMu.Unlock()
		}
	}
	lockProfile := func() {
		if !profLocked && profMu != nil {
			profMu.Lock()
			profLocked = true
		}
	}
	var trackedLaunch bool
	releaseTrackedLaunch := func() {
		if trackedLaunch && opts.ProfileID != "" {
			trackedLaunch = false
			s.decProfileLaunchCount(opts.ProfileID)
		}
	}
	if opts.ProfileID != "" && !opts.DryRun {
		profMu = s.profileLock(opts.ProfileID)
		lockProfile()
		defer unlockProfile()
		s.incProfileLaunchCount(opts.ProfileID)
		trackedLaunch = true
		defer releaseTrackedLaunch()
		if opts.Wait {
			// Wait 模式下仅在 GetProfile -> ensureProfileGateway -> cmd.Start()（含 PID 创建）阶段持锁，
			// 进程启动完成后立即释放 profileLock 再进入 cmd.Wait()，消除启动期 TOCTOU 竞争且不阻塞并发操作。
			opts.OnStarted = func(int) {
				unlockProfile()
			}
		}
	}

	// 若未指定显式 proxy_addr 且选择了 custom 上游 Profile，则由服务端托管并复用 127.0.0.1:0 专属网关
	var managedListenAddr string
	if opts.ProfileID != "" && opts.ProxyAddr == "" && !opts.DryRun {
		prof, pErr := launcher.GetProfile(s.configDir, opts.ProfileID)
		if pErr != nil {
			if errors.Is(pErr, launcher.ErrProfileNotFound) {
				writeJSONError(w, http.StatusNotFound, pErr.Error())
				return
			}
			writeJSONError(w, http.StatusBadRequest, pErr.Error())
			return
		}
		if strings.EqualFold(prof.UpstreamMode, launcher.UpstreamModeCustom) {
			wasProfileActive, _ := launcher.IsProfileActive(r.Context(), s.configDir, prof.ID, launcher.ProfileActiveOptions{NoRegistry: s.noRegistry})
			addr, isNew, gErr := s.ensureProfileGatewayWithStatus(prof)
			if gErr != nil {
				writeJSONError(w, http.StatusBadRequest, gErr.Error())
				return
			}
			if isNew && !wasProfileActive {
				s.setProfilePendingNewGW(opts.ProfileID, true)
			}
			managedListenAddr = addr
			opts.ProxyAddr = addr
		}
	}

	res, err := launcher.LaunchTarget(r.Context(), target, cfg, opts)
	if err != nil {
		releaseTrackedLaunch()
		if res != nil && res.OwnedGateway != nil {
			_ = res.Close(context.Background())
		}
		if opts.ProfileID != "" && !opts.DryRun && s.isProfilePendingNewGW(opts.ProfileID) {
			// 无论是未成功启动（res == nil || res.PID == 0）还是 Wait 进程非零退出（含双并发 wait=true 均非零退出），
			// 均须在重新持有 profileLock 后核查是否仍有其他并发 Launch 或运行中进程复用共享专属网关，
			// 若仍处于从未成功过的挂起态且确认无任何活跃使用者，则清理该孤儿专属网关并同步 runtime.json。
			lockProfile()
			if s.isProfilePendingNewGW(opts.ProfileID) && !s.isProfileStillActiveLocked(context.Background(), opts.ProfileID) {
				s.stopAndRemoveProfileGateway(context.Background(), opts.ProfileID)
				s.setProfilePendingNewGW(opts.ProfileID, false)
			}
		}
		if errors.Is(err, launcher.ErrProfileNotFound) {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if opts.ProfileID != "" && !opts.DryRun {
		s.setProfilePendingNewGW(opts.ProfileID, false)
	}
	releaseTrackedLaunch()
	// 确保 handler 返回时不关闭托管网关；若 LaunchTarget 自行创建了 OwnedGateway 则纳管之
	if res.OwnedGateway != nil {
		s.adoptProfileGateway(opts.ProfileID, res.OwnedGateway)
		res.OwnedGateway = nil
	}
	if managedListenAddr != "" {
		res.ListenAddr = managedListenAddr
	}
	if res.Args == nil {
		res.Args = []string{}
	}
	if res.InjectedEnvKeys == nil {
		res.InjectedEnvKeys = []string{}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleI18nApply(w http.ResponseWriter, r *http.Request, enable bool) {
	var req struct {
		TargetID  string `json:"target_id"`
		CDPPort   int    `json:"cdp_port"`
		ProfileID string `json:"profile_id"`
	}
	if code, err := decodeJSONBody(w, r, &req, false); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}

	tid := strings.TrimSpace(req.TargetID)
	if !isValidTargetID(tid) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid target_id %q", req.TargetID))
		return
	}

	var profileDirs launcher.ProfileDirs
	pid := strings.TrimSpace(req.ProfileID)
	if pid != "" {
		if _, pErr := launcher.GetProfile(s.configDir, pid); pErr != nil {
			if errors.Is(pErr, launcher.ErrProfileNotFound) {
				writeJSONError(w, http.StatusNotFound, pErr.Error())
				return
			}
			writeJSONError(w, http.StatusBadRequest, pErr.Error())
			return
		}
		dirs, dErr := launcher.ResolveProfileDirs(s.configDir, pid)
		if dErr != nil {
			writeJSONError(w, http.StatusBadRequest, dErr.Error())
			return
		}
		profileDirs = dirs
	}

	cfg := s.getConfig()
	switch detector.TargetID(tid) {
	case detector.TargetDesktop:
		port := req.CDPPort
		if port == 0 && pid == "" && cfg.Localization.DesktopCDPPort > 0 {
			port = cfg.Localization.DesktopCDPPort
		}
		var res *i18n.I18nActionResult
		var err error
		if enable {
			res, err = s.desktopTranslator.Apply(r.Context(), profileDirs.DesktopData, port, cfg.Localization.CustomDictPath)
		} else {
			res, err = s.desktopTranslator.Revert(r.Context(), profileDirs.DesktopData, port)
		}
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)

	case detector.TargetIDE:
		res, err := i18n.ApplyIDELocalization(profileDirs.Home, enable)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)

	case detector.TargetCLI:
		writeJSON(w, http.StatusOK, &i18n.I18nActionResult{
			TargetID:            "agy",
			Applied:             false,
			Mode:                i18n.ModeWrapperOnly,
			InstallDirUntouched: true,
			Detail:              fmt.Sprintf("Antigravity CLI (agy) 为静态编译 Go 二进制，严禁修改原程序；请通过 agy-proxy run 或用户级 %s 使用中文引导包装器", launcher.DefaultCLIShimFileName),
		})
	}
}

func (s *Server) handleI18nBoundaries(w http.ResponseWriter, _ *http.Request) {
	targets := i18n.BoundaryMatrix()
	if targets == nil {
		targets = []i18n.TargetBoundaryReport{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": targets})
}

func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if _, statusCode, err := readLimitedBody(w, r); err != nil {
		writeJSONError(w, statusCode, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"shutting_down": true})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	s.shutdownOnce.Do(func() {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
			defer cancel()
			if s.onShutdown != nil {
				s.onShutdown()
			} else {
				_ = s.Stop(ctx)
				if gw := s.getGateway(); gw != nil {
					_ = gw.Stop(ctx)
				}
				_ = launcher.ClearRuntimeState(s.configDir)
			}
		}()
	})
}

// --- Profile 专属托管网关生命周期管理 ---

func (s *Server) profileLock(id string) *sync.Mutex {
	key := strings.ToLower(strings.TrimSpace(id))
	s.profOpsMu.Lock()
	defer s.profOpsMu.Unlock()
	if s.profLocks == nil {
		s.profLocks = make(map[string]*sync.Mutex)
	}
	mu, ok := s.profLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		s.profLocks[key] = mu
	}
	return mu
}

func (s *Server) incProfileLaunchCount(id string) {
	key := strings.ToLower(strings.TrimSpace(id))
	if key == "" {
		return
	}
	s.profOpsMu.Lock()
	if s.profileLaunchCount == nil {
		s.profileLaunchCount = make(map[string]int)
	}
	s.profileLaunchCount[key]++
	s.profOpsMu.Unlock()
}

func (s *Server) decProfileLaunchCount(id string) {
	key := strings.ToLower(strings.TrimSpace(id))
	if key == "" {
		return
	}
	s.profOpsMu.Lock()
	if s.profileLaunchCount != nil {
		if n := s.profileLaunchCount[key]; n <= 1 {
			delete(s.profileLaunchCount, key)
		} else {
			s.profileLaunchCount[key] = n - 1
		}
	}
	s.profOpsMu.Unlock()
}

func (s *Server) getProfileLaunchCount(id string) int {
	key := strings.ToLower(strings.TrimSpace(id))
	if key == "" {
		return 0
	}
	s.profOpsMu.Lock()
	n := s.profileLaunchCount[key]
	s.profOpsMu.Unlock()
	return n
}

func (s *Server) setProfilePendingNewGW(id string, pending bool) {
	key := strings.ToLower(strings.TrimSpace(id))
	if key == "" {
		return
	}
	s.profOpsMu.Lock()
	if pending {
		if s.profilePendingNewGW == nil {
			s.profilePendingNewGW = make(map[string]bool)
		}
		s.profilePendingNewGW[key] = true
	} else if s.profilePendingNewGW != nil {
		delete(s.profilePendingNewGW, key)
	}
	s.profOpsMu.Unlock()
}

func (s *Server) isProfilePendingNewGW(id string) bool {
	key := strings.ToLower(strings.TrimSpace(id))
	if key == "" {
		return false
	}
	s.profOpsMu.Lock()
	pending := s.profilePendingNewGW[key]
	s.profOpsMu.Unlock()
	return pending
}

func (s *Server) isProfileStillActiveLocked(ctx context.Context, id string) bool {
	if s.getProfileLaunchCount(id) > 0 {
		return true
	}
	active, err := launcher.IsProfileActive(ctx, s.configDir, id, launcher.ProfileActiveOptions{NoRegistry: s.noRegistry})
	if err != nil {
		// 探测失败时采用保守策略，避免误杀运行中实例的共享网关
		return true
	}
	return active
}

func (s *Server) ensureProfileGateway(prof *launcher.Profile) (string, error) {
	addr, _, err := s.ensureProfileGatewayWithStatus(prof)
	return addr, err
}

func (s *Server) ensureProfileGatewayWithStatus(prof *launcher.Profile) (string, bool, error) {
	if prof.CustomUpstream == nil || strings.TrimSpace(prof.CustomUpstream.Type) == "" {
		return "", false, launcher.ErrMissingCustomUpstream
	}
	if err := proxy.ValidateUpstream(prof.CustomUpstream); err != nil {
		return "", false, fmt.Errorf("invalid custom_upstream for profile %s: %w", prof.ID, err)
	}

	key := strings.ToLower(prof.ID)
	s.pgMu.Lock()
	if existing, ok := s.profileGateways[key]; ok && existing != nil {
		if addr := existing.ListenAddr(); addr != "" {
			if err := existing.SetUpstream(*prof.CustomUpstream); err == nil {
				s.pgMu.Unlock()
				return addr, false, nil
			}
		}
		_ = existing.Stop(context.Background())
		delete(s.profileGateways, key)
	}

	gw, err := proxy.NewGateway("127.0.0.1:0", *prof.CustomUpstream)
	if err != nil {
		s.pgMu.Unlock()
		return "", false, err
	}
	if err := gw.Start(); err != nil {
		s.pgMu.Unlock()
		return "", false, err
	}
	s.profileGateways[key] = gw
	addr := gw.ListenAddr()
	s.pgMu.Unlock()

	s.syncRuntimeState()
	return addr, true, nil
}

func (s *Server) adoptProfileGateway(profileID string, gw *proxy.Gateway) {
	if gw == nil || strings.TrimSpace(profileID) == "" {
		return
	}
	key := strings.ToLower(profileID)
	s.pgMu.Lock()
	if prev, ok := s.profileGateways[key]; ok && prev != nil && prev != gw {
		_ = prev.Stop(context.Background())
	}
	s.profileGateways[key] = gw
	s.pgMu.Unlock()
	s.syncRuntimeState()
}

func (s *Server) reconcileProfileGateway(ctx context.Context, prof *launcher.Profile) error {
	if prof == nil {
		return nil
	}
	key := strings.ToLower(prof.ID)
	s.pgMu.Lock()
	existing := s.profileGateways[key]
	if !strings.EqualFold(prof.UpstreamMode, launcher.UpstreamModeCustom) {
		if existing != nil {
			delete(s.profileGateways, key)
		}
		s.pgMu.Unlock()
		if existing != nil {
			_ = existing.Stop(ctx)
			s.syncRuntimeState()
		}
		s.setProfilePendingNewGW(prof.ID, false)
		return nil
	}
	if existing == nil {
		s.pgMu.Unlock()
		s.setProfilePendingNewGW(prof.ID, false)
		return nil
	}
	if prof.CustomUpstream == nil {
		delete(s.profileGateways, key)
		s.pgMu.Unlock()
		_ = existing.Stop(ctx)
		s.syncRuntimeState()
		s.setProfilePendingNewGW(prof.ID, false)
		return nil
	}
	if err := existing.SetUpstream(*prof.CustomUpstream); err != nil {
		// 保留原健康运行中网关不变并直接返回 error，配合调用方配置回滚保障运行中实例零断网
		s.pgMu.Unlock()
		return err
	}
	s.pgMu.Unlock()
	return nil
}

func (s *Server) stopAndRemoveProfileGateway(ctx context.Context, profileID string) {
	key := strings.ToLower(strings.TrimSpace(profileID))
	if key == "" {
		return
	}
	s.pgMu.Lock()
	gw := s.profileGateways[key]
	delete(s.profileGateways, key)
	s.pgMu.Unlock()

	if gw != nil {
		_ = gw.Stop(ctx)
		s.syncRuntimeState()
	}
	s.setProfilePendingNewGW(profileID, false)
}

func (s *Server) stopAllProfileGateways(ctx context.Context) error {
	s.pgMu.Lock()
	list := make([]*proxy.Gateway, 0, len(s.profileGateways))
	for k, gw := range s.profileGateways {
		if gw != nil {
			list = append(list, gw)
		}
		delete(s.profileGateways, k)
	}
	s.pgMu.Unlock()

	var errs []error
	for _, gw := range list {
		if err := gw.Stop(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// SyncRuntimeState 线程安全地将当前全局网关与托管 Profile 监听状态同步到 runtime.json。
func (s *Server) SyncRuntimeState() {
	s.syncRuntimeState()
}

func (s *Server) syncRuntimeState() {
	if s.configDir == "" {
		return
	}
	s.rtMu.Lock()
	defer s.rtMu.Unlock()

	st, err := launcher.LoadRuntimeState(s.configDir)
	if err != nil || st == nil {
		st = &launcher.RuntimeState{
			PID: os.Getpid(),
		}
	}
	if gw := s.getGateway(); gw != nil {
		gwStats := gw.Stats()
		if gwStats.Running {
			if addr := gw.ListenAddr(); addr != "" {
				st.ListenAddr = addr
			}
		} else {
			st.ListenAddr = ""
		}
	}
	if addr := s.Addr(); addr != "" {
		st.WebUIAddr = addr
	}
	st.PID = os.Getpid()
	st.ProfileListeners = s.ProfileListenersSnapshot()
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	_ = launcher.SaveRuntimeState(s.configDir, st)
}

// --- 辅助函数 ---

func readLimitedBody(w http.ResponseWriter, r *http.Request) ([]byte, int, error) {
	if r.Body == nil {
		return nil, http.StatusOK, nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, http.StatusRequestEntityTooLarge, errors.New("request body too large")
		}
		return nil, http.StatusBadRequest, fmt.Errorf("read request body: %w", err)
	}
	return raw, http.StatusOK, nil
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) (int, error) {
	raw, status, err := readLimitedBody(w, r)
	if err != nil {
		return status, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if allowEmpty {
			return http.StatusOK, nil
		}
		return http.StatusBadRequest, errors.New("empty request body")
	}
	if err := decodeStrictJSON(trimmed, dst); err != nil {
		return http.StatusBadRequest, err
	}
	return http.StatusOK, nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "encode response error")
		return
	}
	data = append(data, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	data, _ := json.Marshal(map[string]string{"error": msg})
	data = append(data, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

func isValidTargetID(id string) bool {
	switch detector.TargetID(id) {
	case detector.TargetDesktop, detector.TargetIDE, detector.TargetCLI:
		return true
	default:
		return false
	}
}

func filterTargetsByID(targets []detector.TargetStatus, targetID string) ([]detector.TargetStatus, error) {
	tid := strings.TrimSpace(targetID)
	if tid == "" {
		return targets, nil
	}
	if !isValidTargetID(tid) {
		return nil, fmt.Errorf("unknown target_id %q", tid)
	}
	var out []detector.TargetStatus
	for _, t := range targets {
		if string(t.ID) == tid {
			out = append(out, t)
		}
	}
	return out, nil
}

func writeJSONFile(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".tmp-json-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(path)
		if err2 := os.Rename(tmpName, path); err2 != nil {
			return err2
		}
	}
	cleanup = false
	return nil
}

func loadBaselineBundle(path string) (*integrity.BaselineBundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var bundle integrity.BaselineBundle
	if err := json.Unmarshal(raw, &bundle); err == nil && len(bundle.Snapshots) > 0 {
		return &bundle, nil
	}
	var single integrity.Snapshot
	if err := json.Unmarshal(raw, &single); err == nil && single.TargetID != "" {
		return &integrity.BaselineBundle{
			CapturedAt: single.CapturedAt,
			Snapshots:  []*integrity.Snapshot{&single},
		}, nil
	}
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, err
	}
	if bundle.Snapshots == nil {
		return nil, errors.New("baseline has no snapshots")
	}
	return &bundle, nil
}

func lookupCaseFold(m map[string]string, key string) (string, bool) {
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}
