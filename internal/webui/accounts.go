package webui

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/accountauth"
	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/detector"
	"github.com/agy-proxy/agy-proxy/internal/i18n"
	"github.com/agy-proxy/agy-proxy/internal/launcher"
	"github.com/agy-proxy/agy-proxy/internal/proxy"
)

// IsGatewayRunning 线程安全地返回本地网关当前运行状态。
func (s *Server) IsGatewayRunning() bool {
	gw := s.getGateway()
	if gw == nil {
		return false
	}
	s.gwToggleMu.Lock()
	defer s.gwToggleMu.Unlock()
	return gw.Stats().Running
}

// ToggleGateway 与 /api/v1/gateway/toggle 共用同一互斥锁控制网关启停并同步 runtime.json。
func (s *Server) ToggleGateway(ctx context.Context, action string) (bool, string, error) {
	gw := s.getGateway()
	if gw == nil {
		return false, "", errors.New("proxy gateway is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.gwToggleMu.Lock()
	defer s.gwToggleMu.Unlock()

	curRunning := gw.Stats().Running
	act := strings.ToLower(strings.TrimSpace(action))
	if act == "" {
		act = "toggle"
	}

	var wantStart bool
	switch act {
	case "start":
		wantStart = true
	case "stop":
		wantStart = false
	case "toggle":
		wantStart = !curRunning
	default:
		return curRunning, gw.ListenAddr(), fmt.Errorf("invalid action %q", action)
	}

	if wantStart && !curRunning {
		if err := gw.Start(); err != nil {
			return false, "", err
		}
	} else if !wantStart && curRunning {
		stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := gw.Stop(stopCtx); err != nil {
			return true, gw.ListenAddr(), err
		}
	}

	s.syncRuntimeState()
	st := gw.Stats()
	return st.Running, st.ListenAddr, nil
}

func (s *Server) handleGatewayToggle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"` // "start" | "stop" | "toggle"
	}
	if code, err := decodeJSONBody(w, r, &req, true); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if s.getGateway() == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "proxy gateway is not configured")
		return
	}
	running, listenAddr, err := s.ToggleGateway(r.Context(), req.Action)
	if err != nil {
		if strings.HasPrefix(err.Error(), "invalid action ") {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"running":     running,
		"listen_addr": listenAddr,
	})
}

func (s *Server) handleEnvRepair(w http.ResponseWriter, r *http.Request) {
	s.syncRuntimeState()
	cfg := s.getConfig()
	targets, err := detector.DetectAll(r.Context(), cfg, detector.DetectOptions{NoRegistry: s.noRegistry})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	addr := cfg.ListenAddr
	if gw := s.getGateway(); gw != nil && gw.Stats().Running && gw.ListenAddr() != "" {
		addr = gw.ListenAddr()
	}

	var errs []error
	var repaired []string
	for _, t := range targets {
		if !t.Installed {
			continue
		}
		if t.ID == detector.TargetCLI && t.ExecutablePath != "" {
			if _, sErr := launcher.EnsureCLIShim("", t.ExecutablePath, addr, cfg.BypassHosts); sErr != nil {
				errs = append(errs, fmt.Errorf("CLI shim: %w", sErr))
			} else {
				repaired = append(repaired, "cli_shim")
			}
		}
		if t.ID == detector.TargetIDE && addr != "" && t.ProxyEnvActive {
			if _, ideErr := launcher.SyncIDEProxyWithConfigDir(s.configDir, "", addr, true); ideErr != nil {
				errs = append(errs, fmt.Errorf("IDE proxy: %w", ideErr))
			} else {
				repaired = append(repaired, "ide_proxy")
			}
		}
	}
	if len(errs) > 0 {
		writeJSONError(w, http.StatusInternalServerError, errors.Join(errs...).Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"message":  "已完成运行态同步与用户级环境修复",
		"repaired": repaired,
	})
}

func (s *Server) handleI18nStatus(w http.ResponseWriter, r *http.Request) {
	var profileDirs launcher.ProfileDirs
	pid := strings.TrimSpace(r.URL.Query().Get("profile_id"))
	if pid != "" {
		if _, err := launcher.GetProfile(s.configDir, pid); err != nil {
			if errors.Is(err, launcher.ErrProfileNotFound) {
				writeJSONError(w, http.StatusNotFound, err.Error())
				return
			}
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		dirs, err := launcher.ResolveProfileDirs(s.configDir, pid)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		profileDirs = dirs
	}

	cfg := s.getConfig()
	port := 0
	if pid == "" {
		port = cfg.Localization.DesktopCDPPort
	}
	deskRes, deskErr := s.desktopTranslator.Status(r.Context(), profileDirs.DesktopData, port)
	if deskErr != nil || deskRes == nil {
		deskRes = &i18n.I18nActionResult{
			TargetID:            string(detector.TargetDesktop),
			Applied:             false,
			Mode:                i18n.ModeCDPRuntime,
			InstallDirUntouched: true,
			Detail:              "未检测到运行中的桌面端 CDP 端口",
		}
	}

	ideRes, ideErr := i18n.IDELocalizationStatus(profileDirs.Home)
	if ideErr != nil || ideRes == nil {
		ideRes = &i18n.I18nActionResult{
			TargetID:            string(detector.TargetIDE),
			Applied:             false,
			Mode:                i18n.ModeUserLang,
			InstallDirUntouched: true,
		}
	}

	cliRes := &i18n.I18nActionResult{
		TargetID:            string(detector.TargetCLI),
		Applied:             true,
		Mode:                i18n.ModeWrapperOnly,
		InstallDirUntouched: true,
		Detail:              "agy-proxy run 与用户级中文交互封装已就绪（原始二进制零改动）",
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"desktop": deskRes,
		"ide":     ideRes,
		"cli":     cliRes,
	})
}

func (s *Server) handleStopProcess(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PID int `json:"pid"`
	}
	if code, err := decodeJSONBody(w, r, &req, false); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if req.PID <= 0 || req.PID == os.Getpid() {
		writeJSONError(w, http.StatusBadRequest, "invalid target pid")
		return
	}

	targets, err := detector.DetectAll(r.Context(), s.getConfig(), detector.DetectOptions{NoRegistry: s.noRegistry})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	allowed := false
	for _, t := range targets {
		for _, p := range t.Processes {
			if p.PID == req.PID {
				allowed = true
				break
			}
		}
		if allowed {
			break
		}
	}
	if !allowed {
		writeJSONError(w, http.StatusForbidden, "pid does not belong to any detected Antigravity target process")
		return
	}

	if err := terminateTargetProcessOS(req.PID); err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("stop pid %d: %v", req.PID, err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stopped": req.PID})
}

func (s *Server) resolveAuthProxyAndClient(ctx context.Context, upstreamMode string, customUp *config.UpstreamConfig) (proxyAddr string, tempGW *proxy.Gateway, clientCfg *accountauth.OAuthClientConfig, err error) {
	mode := strings.ToLower(strings.TrimSpace(upstreamMode))
	if mode == "" {
		mode = launcher.UpstreamModeGlobal
	}
	if mode == launcher.UpstreamModeCustom {
		if customUp == nil || strings.TrimSpace(customUp.Type) == "" {
			return "", nil, nil, launcher.ErrMissingCustomUpstream
		}
		if err := proxy.ValidateUpstream(customUp); err != nil {
			return "", nil, nil, fmt.Errorf("invalid custom_upstream: %w", err)
		}
		gw, gErr := proxy.NewGateway("127.0.0.1:0", *customUp)
		if gErr != nil {
			return "", nil, nil, gErr
		}
		if sErr := gw.Start(); sErr != nil {
			return "", nil, nil, sErr
		}
		proxyAddr = gw.ListenAddr()
		tempGW = gw
	} else {
		gw := s.getGateway()
		if gw == nil || !gw.Stats().Running || gw.ListenAddr() == "" {
			return "", nil, nil, errors.New("本地代理网关未启动，无法安全执行 OAuth/Token 代理请求")
		}
		proxyAddr = gw.ListenAddr()
	}

	if s.oauthClient != nil {
		cp := *s.oauthClient
		return proxyAddr, tempGW, &cp, nil
	}
	cliCfg, cErr := accountauth.ResolveOAuthClient(ctx, s.getConfig(), accountauth.ClientResolveOptions{
		NoRegistry: s.noRegistry,
	})
	if cErr != nil {
		if tempGW != nil {
			_ = tempGW.Stop(context.Background())
		}
		return "", nil, nil, cErr
	}
	return proxyAddr, tempGW, cliCfg, nil
}

func pickTargetProfileID(a, b string) string {
	if t := strings.TrimSpace(a); t != "" {
		return t
	}
	return strings.TrimSpace(b)
}

func (s *Server) validateTargetProfileExists(id string) (*launcher.Profile, int, error) {
	prof, err := launcher.GetProfile(s.configDir, id)
	if err != nil {
		if errors.Is(err, launcher.ErrProfileNotFound) {
			return nil, http.StatusNotFound, err
		}
		return nil, http.StatusBadRequest, err
	}
	return prof, http.StatusOK, nil
}

func hydrateCustomUpstreamForAuth(existing *launcher.Profile, customUp *config.UpstreamConfig) *config.UpstreamConfig {
	if customUp == nil {
		return nil
	}
	cp := *customUp
	if existing != nil && existing.CustomUpstream != nil &&
		cp.Password == "" && cp.PasswordSet &&
		strings.TrimSpace(cp.Type) != "" &&
		strings.EqualFold(strings.TrimSpace(existing.CustomUpstream.Type), strings.TrimSpace(cp.Type)) &&
		strings.EqualFold(proxy.NormalizeHostForDial(existing.CustomUpstream.Host), proxy.NormalizeHostForDial(cp.Host)) &&
		existing.CustomUpstream.Port == cp.Port {
		cp.Password = existing.CustomUpstream.Password
		if cp.Username == "" {
			cp.Username = existing.CustomUpstream.Username
		}
		return &cp
	}
	cp.PasswordSet = false
	return &cp
}

func (s *Server) handleOAuthPrepare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetProfileID string                 `json:"target_profile_id"`
		ProfileID       string                 `json:"profile_id"`
		AccountName     string                 `json:"account_name"`
		UpstreamMode    string                 `json:"upstream_mode"`
		CustomUpstream  *config.UpstreamConfig `json:"custom_upstream"`
	}
	if code, err := decodeJSONBody(w, r, &req, true); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}

	targetPID := pickTargetProfileID(req.TargetProfileID, req.ProfileID)
	var existingProf *launcher.Profile
	if targetPID != "" {
		var code int
		var err error
		existingProf, code, err = s.validateTargetProfileExists(targetPID)
		if err != nil {
			writeJSONError(w, code, err.Error())
			return
		}
	}
	effectiveUp := hydrateCustomUpstreamForAuth(existingProf, req.CustomUpstream)
	if err := s.checkCustomUpstreamSelfLoop(targetPID, req.UpstreamMode, effectiveUp); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	proxyAddr, tempGW, clientCfg, err := s.resolveAuthProxyAndClient(r.Context(), req.UpstreamMode, effectiveUp)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	var customType, customHost string
	var customPort int
	if effectiveUp != nil {
		customType = effectiveUp.Type
		customHost = effectiveUp.Host
		customPort = effectiveUp.Port
	}

	prep, err := s.oauthMgr.Prepare(r.Context(), accountauth.PrepareOAuthOptions{
		Client:       *clientCfg,
		ProxyAddr:    proxyAddr,
		AccountName:  req.AccountName,
		UpstreamMode: req.UpstreamMode,
		CustomType:   customType,
		CustomHost:   customHost,
		CustomPort:   customPort,
		OnExpire: func(fid string) {
			s.cleanupOAuthBinding(context.Background(), fid)
		},
	})
	if err != nil {
		if tempGW != nil {
			_ = tempGW.Stop(context.Background())
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.oauthMetaMu.Lock()
	s.oauthFlowMeta[prep.FlowID] = oauthFlowBinding{
		TargetProfileID: targetPID,
		AccountName:     strings.TrimSpace(req.AccountName),
		UpstreamMode:    strings.TrimSpace(req.UpstreamMode),
		CustomUpstream:  effectiveUp,
		TempGateway:     tempGW,
	}
	s.oauthMetaMu.Unlock()

	if st, sErr := s.oauthMgr.Status(prep.FlowID); sErr == nil && st.Status != accountauth.OAuthStatusPending {
		s.cleanupOAuthBinding(r.Context(), prep.FlowID)
	}

	writeJSON(w, http.StatusOK, prep)
}

func (s *Server) completeAndPersistOAuthFlow(ctx context.Context, flowID string, fallbackRes *accountauth.OAuthFlowResult) (*launcher.Profile, bool, error) {
	s.oauthMetaMu.Lock()
	if s.oauthCompleted == nil {
		s.oauthCompleted = make(map[string]*oauthFlowCompletion)
	}
	if comp, exists := s.oauthCompleted[flowID]; exists {
		s.oauthMetaMu.Unlock()
		select {
		case <-comp.done:
			if comp.err != nil {
				return nil, true, comp.err
			}
			if comp.profile == nil {
				return nil, true, errors.New("oauth profile missing")
			}
			return comp.profile.Redacted(), true, nil
		case <-ctx.Done():
			return nil, true, ctx.Err()
		}
	}

	tok, meta, ok := s.oauthMgr.ConsumeCompletedToken(flowID)
	if !ok {
		if fallbackRes == nil || fallbackRes.Token == nil {
			s.oauthMetaMu.Unlock()
			return nil, false, nil
		}
		tok = fallbackRes.Token
		metaCopy := fallbackRes.Meta
		meta = &metaCopy
	}

	binding, hasBinding := s.oauthFlowMeta[flowID]
	delete(s.oauthFlowMeta, flowID)
	if !hasBinding {
		if acctName, upMode, cType, cHost, cPort, fpOK := s.oauthMgr.FlowParams(flowID); fpOK {
			binding.AccountName = acctName
			binding.UpstreamMode = upMode
			if strings.EqualFold(upMode, launcher.UpstreamModeCustom) && cType != "" {
				binding.CustomUpstream = &config.UpstreamConfig{
					Type: cType,
					Host: cHost,
					Port: cPort,
				}
			}
		}
	}

	s.pruneCompletedOAuthLocked(time.Now())
	comp := &oauthFlowCompletion{done: make(chan struct{}), completedAt: time.Now()}
	s.oauthCompleted[flowID] = comp
	s.oauthMetaMu.Unlock()

	if binding.TempGateway != nil {
		_ = binding.TempGateway.Stop(ctx)
	}

	prof, pErr := s.persistAccountToSandboxForTarget(binding.TargetProfileID, binding.AccountName, binding.UpstreamMode, binding.CustomUpstream, tok, *meta)
	comp.profile = prof
	comp.err = pErr
	close(comp.done)

	if pErr != nil {
		return nil, true, pErr
	}
	return prof.Redacted(), true, nil
}

func (s *Server) pruneCompletedOAuthLocked(now time.Time) {
	const maxCompleted = 128
	for id, comp := range s.oauthCompleted {
		select {
		case <-comp.done:
			if !comp.completedAt.IsZero() && now.Sub(comp.completedAt) > 15*time.Minute {
				delete(s.oauthCompleted, id)
			}
		default:
		}
	}
	for len(s.oauthCompleted) >= maxCompleted {
		var oldestID string
		var oldestAt time.Time
		for id, comp := range s.oauthCompleted {
			select {
			case <-comp.done:
				if oldestID == "" || comp.completedAt.Before(oldestAt) {
					oldestID = id
					oldestAt = comp.completedAt
				}
			default:
			}
		}
		if oldestID == "" {
			break
		}
		delete(s.oauthCompleted, oldestID)
	}
}

func (s *Server) handleOAuthStatus(w http.ResponseWriter, r *http.Request) {
	flowID := strings.TrimSpace(r.URL.Query().Get("flow_id"))
	if flowID == "" {
		writeJSONError(w, http.StatusBadRequest, "missing flow_id")
		return
	}
	st, err := s.oauthMgr.Status(flowID)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}

	var savedProf *launcher.Profile
	if st.Status == accountauth.OAuthStatusCompleted {
		prof, _, pErr := s.completeAndPersistOAuthFlow(r.Context(), flowID, nil)
		if pErr != nil {
			code := http.StatusInternalServerError
			if isAccountPersistBadRequest(pErr) {
				code = http.StatusBadRequest
			}
			writeJSONError(w, code, pErr.Error())
			return
		}
		savedProf = prof
	} else if st.Status == accountauth.OAuthStatusFailed || st.Status == accountauth.OAuthStatusCanceled {
		s.cleanupOAuthBinding(r.Context(), flowID)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"flow_id": st.FlowID,
		"status":  st.Status,
		"error":   st.Error,
		"profile": savedProf,
	})
}

func (s *Server) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FlowID      string `json:"flow_id"`
		CallbackURL string `json:"callback_url"`
	}
	if code, err := decodeJSONBody(w, r, &req, false); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	flowID := strings.TrimSpace(req.FlowID)
	res, err := s.oauthMgr.SubmitManualCallback(r.Context(), flowID, req.CallbackURL)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	prof, ok, err := s.completeAndPersistOAuthFlow(r.Context(), flowID, res)
	if err != nil {
		code := http.StatusInternalServerError
		if isAccountPersistBadRequest(err) {
			code = http.StatusBadRequest
		}
		writeJSONError(w, code, err.Error())
		return
	}
	if !ok || prof == nil {
		writeJSONError(w, http.StatusConflict, "oauth flow already consumed without saved profile")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "completed",
		"profile": prof,
	})
}

func (s *Server) handleOAuthCancel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FlowID string `json:"flow_id"`
	}
	if code, err := decodeJSONBody(w, r, &req, true); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	fid := strings.TrimSpace(req.FlowID)
	if fid != "" {
		_ = s.oauthMgr.Cancel(fid)
		s.cleanupOAuthBinding(r.Context(), fid)
	}
	writeJSON(w, http.StatusOK, map[string]any{"canceled": true})
}

func (s *Server) cleanupOAuthBinding(ctx context.Context, flowID string) {
	s.oauthMetaMu.Lock()
	binding, ok := s.oauthFlowMeta[flowID]
	delete(s.oauthFlowMeta, flowID)
	s.oauthMetaMu.Unlock()
	if ok && binding.TempGateway != nil {
		_ = binding.TempGateway.Stop(ctx)
	}
}

func (s *Server) handleListLocalSources(w http.ResponseWriter, r *http.Request) {
	sources, err := accountauth.ProbeLocalSources(r.Context(), s.hostHome)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": sources})
}

func (s *Server) handleImportLocalSource(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetProfileID string                 `json:"target_profile_id"`
		ProfileID       string                 `json:"profile_id"`
		SourceID        string                 `json:"source_id"`
		AccountName     string                 `json:"account_name"`
		UpstreamMode    string                 `json:"upstream_mode"`
		CustomUpstream  *config.UpstreamConfig `json:"custom_upstream"`
	}
	if code, err := decodeJSONBody(w, r, &req, false); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}

	targetPID := pickTargetProfileID(req.TargetProfileID, req.ProfileID)
	var existingProf *launcher.Profile
	if targetPID != "" {
		var code int
		var err error
		existingProf, code, err = s.validateTargetProfileExists(targetPID)
		if err != nil {
			writeJSONError(w, code, err.Error())
			return
		}
	}
	effectiveUp := hydrateCustomUpstreamForAuth(existingProf, req.CustomUpstream)
	if err := s.checkCustomUpstreamSelfLoop(targetPID, req.UpstreamMode, effectiveUp); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	var proxyAddr string
	var tempGW *proxy.Gateway
	var clientCfg *accountauth.OAuthClientConfig

	if strings.EqualFold(strings.TrimSpace(req.UpstreamMode), launcher.UpstreamModeCustom) {
		pa, tgw, cc, err := s.resolveAuthProxyAndClient(r.Context(), req.UpstreamMode, effectiveUp)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		proxyAddr, tempGW, clientCfg = pa, tgw, cc
	} else if gw := s.getGateway(); gw != nil && gw.Stats().Running {
		proxyAddr = gw.ListenAddr()
		if s.oauthClient != nil {
			cp := *s.oauthClient
			clientCfg = &cp
		} else {
			clientCfg, _ = accountauth.ResolveOAuthClient(r.Context(), s.getConfig(), accountauth.ClientResolveOptions{NoRegistry: s.noRegistry})
		}
	}
	if tempGW != nil {
		defer func() { _ = tempGW.Stop(r.Context()) }()
	}

	tok, meta, err := accountauth.ExtractLocalSource(r.Context(), req.SourceID, s.hostHome, proxyAddr, clientCfg, s.oauthEndpoints)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	prof, err := s.persistAccountToSandboxForTarget(targetPID, req.AccountName, req.UpstreamMode, effectiveUp, tok, *meta)
	if err != nil {
		if isAccountPersistBadRequest(err) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profile": prof.Redacted()})
}

func isAccountPersistBadRequest(err error) bool {
	if err == nil {
		return false
	}
	var uerr *proxy.UpstreamError
	if errors.As(err, &uerr) && uerr.Kind == proxy.ErrKindBadRequest {
		return true
	}
	return errors.Is(err, launcher.ErrInvalidProfileID) ||
		errors.Is(err, launcher.ErrInvalidUpstreamMode) ||
		errors.Is(err, launcher.ErrMissingCustomUpstream) ||
		strings.Contains(err.Error(), "self-loop") ||
		strings.Contains(err.Error(), "invalid custom_upstream")
}

func (s *Server) handleImportToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetProfileID string                 `json:"target_profile_id"`
		ProfileID       string                 `json:"profile_id"`
		AccountName     string                 `json:"account_name"`
		RawInput        string                 `json:"raw_input"`
		UpstreamMode    string                 `json:"upstream_mode"`
		CustomUpstream  *config.UpstreamConfig `json:"custom_upstream"`
		VerifyOnline    bool                   `json:"verify_online"`
	}
	if code, err := decodeJSONBody(w, r, &req, false); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}

	targetPID := pickTargetProfileID(req.TargetProfileID, req.ProfileID)
	var existingProf *launcher.Profile
	if targetPID != "" {
		var code int
		var err error
		existingProf, code, err = s.validateTargetProfileExists(targetPID)
		if err != nil {
			writeJSONError(w, code, err.Error())
			return
		}
	}
	effectiveUp := hydrateCustomUpstreamForAuth(existingProf, req.CustomUpstream)
	if err := s.checkCustomUpstreamSelfLoop(targetPID, req.UpstreamMode, effectiveUp); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	parsed, err := accountauth.ParseTokenInputs(req.RawInput)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if targetPID != "" && len(parsed) > 1 {
		writeJSONError(w, http.StatusBadRequest, "重授权覆盖原档案仅支持导入单条凭据")
		return
	}

	needsNet := req.VerifyOnline
	for _, item := range parsed {
		if item.NeedsOnline {
			needsNet = true
			break
		}
	}

	var proxyAddr string
	var tempGW *proxy.Gateway
	var clientCfg *accountauth.OAuthClientConfig
	if needsNet {
		pa, tgw, cc, rErr := s.resolveAuthProxyAndClient(r.Context(), req.UpstreamMode, effectiveUp)
		if rErr != nil {
			writeJSONError(w, http.StatusBadRequest, rErr.Error())
			return
		}
		proxyAddr, tempGW, clientCfg = pa, tgw, cc
		if tempGW != nil {
			defer func() { _ = tempGW.Stop(r.Context()) }()
		}
	}

	results, err := accountauth.ImportParsedTokens(r.Context(), parsed, accountauth.TokenImportOptions{
		ProxyAddr:    proxyAddr,
		Client:       clientCfg,
		Endpoints:    s.oauthEndpoints,
		VerifyOnline: req.VerifyOnline,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	var created []launcher.Profile
	var warnings []string
	for idx, res := range results {
		if res.Error != "" {
			warnings = append(warnings, fmt.Sprintf("第 %d 条失败: %s", idx+1, res.Error))
			continue
		}
		if res.Meta.ScopeWarning != "" {
			warnings = append(warnings, res.Meta.ScopeWarning)
		}
		label := strings.TrimSpace(req.AccountName)
		if len(results) > 1 && label != "" {
			label = fmt.Sprintf("%s-%d", label, idx+1)
		}
		prof, pErr := s.persistAccountToSandboxForTarget(targetPID, label, req.UpstreamMode, effectiveUp, res.TokenFile, res.Meta)
		if pErr != nil {
			warnings = append(warnings, pErr.Error())
			continue
		}
		created = append(created, *prof.Redacted())
	}
	if len(created) == 0 {
		msg := "全部导入项均失败"
		if len(warnings) > 0 {
			msg = strings.Join(warnings, "; ")
		}
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"imported_count": len(created),
		"warnings":       warnings,
		"profiles":       created,
	})
}

func (s *Server) persistAccountToSandbox(
	accountName string,
	upstreamMode string,
	customUp *config.UpstreamConfig,
	tok *accountauth.SandboxTokenFile,
	meta accountauth.CredentialMeta,
) (*launcher.Profile, error) {
	return s.persistAccountToSandboxForTarget("", accountName, upstreamMode, customUp, tok, meta)
}

func (s *Server) persistAccountToSandboxForTarget(
	targetProfileID string,
	accountName string,
	upstreamMode string,
	customUp *config.UpstreamConfig,
	tok *accountauth.SandboxTokenFile,
	meta accountauth.CredentialMeta,
) (*launcher.Profile, error) {
	mode := strings.ToLower(strings.TrimSpace(upstreamMode))
	if targetPID := strings.TrimSpace(targetProfileID); targetPID != "" {
		mu := s.profileLock(targetPID)
		mu.Lock()
		defer mu.Unlock()

		existing, err := launcher.GetProfile(s.configDir, targetPID)
		if err != nil {
			return nil, err
		}
		if mode == "" {
			mode = existing.UpstreamMode
		}
		displayName := strings.TrimSpace(accountName)
		if displayName == "" {
			displayName = existing.Name
		}
		finalUp := customUp
		if mode == launcher.UpstreamModeCustom && finalUp == nil {
			finalUp = existing.CustomUpstream
		}
		if err := s.checkCustomUpstreamSelfLoop(existing.ID, mode, finalUp); err != nil {
			return nil, err
		}

		dirs, err := launcher.EnsureProfileDirs(s.configDir, existing.ID)
		if err != nil {
			return nil, err
		}
		updated, err := launcher.UpdateProfile(s.configDir, launcher.Profile{
			ID:                  existing.ID,
			Name:                displayName,
			Note:                existing.Note,
			UpstreamMode:        mode,
			CustomUpstream:      finalUp,
			InheritGitSSH:       existing.InheritGitSSH,
			LocalizationEnabled: existing.LocalizationEnabled,
		})
		if err != nil {
			return nil, err
		}
		if err := s.reconcileProfileGateway(context.Background(), updated); err != nil {
			_, _ = launcher.UpdateProfile(s.configDir, *existing)
			return nil, err
		}
		if err := accountauth.WriteSandboxTokens(dirs.Home, tok); err != nil {
			return nil, err
		}
		updated, err = launcher.UpdateProfileAuthMeta(s.configDir, existing.ID, meta.Email, meta.AuthSource, meta.ScopeWarning, true)
		if err != nil {
			return nil, err
		}
		if listeners := s.ProfileListenersSnapshot(); listeners != nil {
			if addr, ok := lookupCaseFold(listeners, updated.ID); ok {
				updated.ListenAddr = addr
			}
		}
		return updated, nil
	}

	if mode == "" {
		mode = launcher.UpstreamModeGlobal
	}
	if err := s.checkCustomUpstreamSelfLoop("", mode, customUp); err != nil {
		return nil, err
	}
	displayName := strings.TrimSpace(accountName)
	if displayName == "" {
		if meta.Email != "" {
			displayName = meta.Email
		} else {
			displayName = "新账号"
		}
	}

	var created *launcher.Profile
	s.profCreateMu.Lock()
	var createErr error
	for attempt := 0; attempt < 32; attempt++ {
		var id string
		if attempt < 24 {
			id = s.allocateUniqueProfileID(accountName, meta.Email)
		} else {
			id = allocateRandomProfileID()
		}
		profInput := launcher.Profile{
			ID:                  id,
			Name:                displayName,
			UpstreamMode:        mode,
			CustomUpstream:      customUp,
			LocalizationEnabled: true,
			AccountEmail:        meta.Email,
			AuthSource:          meta.AuthSource,
			ScopeWarning:        meta.ScopeWarning,
		}
		created, createErr = launcher.CreateProfile(s.configDir, profInput)
		if createErr == nil {
			break
		}
		if errors.Is(createErr, launcher.ErrProfileExists) {
			continue
		}
		s.profCreateMu.Unlock()
		return nil, createErr
	}
	s.profCreateMu.Unlock()
	if createErr != nil {
		return nil, createErr
	}
	if created == nil {
		return nil, errors.New("failed to allocate unique profile")
	}

	rollbackEmptyProfile := func() {
		_ = launcher.DeleteProfile(context.Background(), s.configDir, created.ID, launcher.ProfileActiveOptions{NoRegistry: s.noRegistry})
	}

	dirs, err := launcher.EnsureProfileDirs(s.configDir, created.ID)
	if err != nil {
		rollbackEmptyProfile()
		return nil, err
	}
	if err := accountauth.WriteSandboxTokens(dirs.Home, tok); err != nil {
		rollbackEmptyProfile()
		return nil, err
	}
	updated, err := launcher.UpdateProfileAuthMeta(s.configDir, created.ID, meta.Email, meta.AuthSource, meta.ScopeWarning, true)
	if err != nil {
		rollbackEmptyProfile()
		return nil, err
	}
	return updated, nil
}

func allocateRandomProfileID() string {
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return "acct-" + hex.EncodeToString(rnd[:])
}

func (s *Server) allocateUniqueProfileID(accountName, email string) string {
	seed := strings.TrimSpace(accountName)
	if seed == "" && email != "" {
		if at := strings.IndexByte(email, '@'); at > 0 {
			seed = email[:at]
		} else {
			seed = email
		}
	}
	var b strings.Builder
	for _, r := range strings.ToLower(seed) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == '.' || r == ' ' {
			b.WriteByte('-')
		}
	}
	base := strings.Trim(b.String(), "-_")
	if base == "" {
		base = "acct"
	}
	if len(base) > 40 {
		base = base[:40]
	}

	existing, _ := launcher.ListProfiles(s.configDir)
	used := make(map[string]bool, len(existing))
	for _, p := range existing {
		used[strings.ToLower(p.ID)] = true
	}

	if !used[base] && launcher.ValidateProfileID(base) == nil {
		return base
	}
	for i := 2; i <= 999; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !used[cand] && launcher.ValidateProfileID(cand) == nil {
			return cand
		}
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return "acct-" + hex.EncodeToString(rnd[:])
}
