package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/desktop"
	"github.com/agy-proxy/agy-proxy/internal/detector"
	"github.com/agy-proxy/agy-proxy/internal/diag"
	"github.com/agy-proxy/agy-proxy/internal/i18n"
	"github.com/agy-proxy/agy-proxy/internal/integrity"
	"github.com/agy-proxy/agy-proxy/internal/launcher"
	"github.com/agy-proxy/agy-proxy/internal/proxy"
	"github.com/agy-proxy/agy-proxy/internal/webui"
)

// webuiDesktopAdapter 通过本地回环 WebUI Server 与核心服务协调 desktop.Controller 全部操作，
// 确保原生 GPU 桌面与 Web 控制面板共享单一状态机真源。
type webuiDesktopAdapter struct {
	srv        *webui.Server
	cfgDir     string
	cfgPath    string
	noRegistry bool
	hc         *http.Client

	cacheMu          sync.Mutex
	lastLatencyMs    int64
	lastHealthStatus string
	lastDiscovered   []desktop.UpstreamCandidateDTO
	lastIntegrityMsg string
	lastIntegrityOK  bool
	lastIntegrityRan bool
}

func newDesktopAdapter(srv *webui.Server, cfgDir, cfgPath string, noRegistry bool) *webuiDesktopAdapter {
	return &webuiDesktopAdapter{
		srv:        srv,
		cfgDir:     cfgDir,
		cfgPath:    cfgPath,
		noRegistry: noRegistry,
		hc: &http.Client{
			Transport: &http.Transport{Proxy: nil},
			Timeout:   25 * time.Second,
		},
		lastLatencyMs:    -1,
		lastHealthStatus: "idle",
	}
}

func (a *webuiDesktopAdapter) doAPI(ctx context.Context, method, path string, reqBody any, dst any) error {
	base := "http://" + a.srv.Addr()
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("X-AGY-Token", a.srv.Token())
	req.Header.Set("Origin", base)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := a.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errObj) == nil && errObj.Error != "" {
			return errors.New(errObj.Error)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if dst != nil && len(raw) > 0 {
		return json.Unmarshal(raw, dst)
	}
	return nil
}

func (a *webuiDesktopAdapter) LoadSnapshot(ctx context.Context) (desktop.Snapshot, error) {
	var snap desktop.Snapshot
	snap.ConfigDir = a.cfgDir
	snap.LatencyMs = -1
	snap.HealthStatus = "idle"

	// 1. Health
	var health struct {
		ListenAddr      string  `json:"listen_addr"`
		GatewayRunning  bool    `json:"gateway_running"`
		MemoryMB        float64 `json:"memory_mb"`
		UpstreamSummary string  `json:"upstream_summary"`
	}
	if err := a.doAPI(ctx, http.MethodGet, "/api/v1/health", nil, &health); err != nil {
		return snap, err
	}
	snap.GatewayRunning = health.GatewayRunning
	snap.ListenAddr = health.ListenAddr
	snap.MemoryMB = health.MemoryMB
	snap.UpstreamSummary = health.UpstreamSummary

	// 2. Config
	var cfg config.Config
	if err := a.doAPI(ctx, http.MethodGet, "/api/v1/config", nil, &cfg); err == nil {
		snap.UpstreamType = cfg.Upstream.Type
		snap.UpstreamHost = cfg.Upstream.Host
		snap.UpstreamPort = cfg.Upstream.Port
		snap.UpstreamHasAuth = cfg.Upstream.PasswordSet
		snap.AutoStart = cfg.UI.AutoStart
		snap.CloseToTray = cfg.UI.CloseToTray
		snap.TargetOverrides = cfg.TargetOverrides
	}

	// 3. Stats & Logs
	var stats proxy.ProxyStats
	if err := a.doAPI(ctx, http.MethodGet, "/api/v1/proxy/stats", nil, &stats); err == nil {
		snap.TrafficBytes = stats.BytesSent + stats.BytesRecv
	}
	var logsResp struct {
		Logs []proxy.ConnEvent `json:"logs"`
	}
	if err := a.doAPI(ctx, http.MethodGet, "/api/v1/proxy/logs?limit=20", nil, &logsResp); err == nil {
		for _, l := range logsResp.Logs {
			snap.RecentLogs = append(snap.RecentLogs, desktop.ConnLogDTO{
				Time:       l.Timestamp,
				TargetHost: l.TargetHost,
				Protocol:   l.Protocol,
				Status:     l.Status,
				Bytes:      l.BytesTx + l.BytesRx,
			})
		}
	}

	// 4. I18n status + boundaries
	var i18nSt struct {
		Desktop i18n.I18nActionResult `json:"desktop"`
		IDE     i18n.I18nActionResult `json:"ide"`
		CLI     i18n.I18nActionResult `json:"cli"`
	}
	_ = a.doAPI(ctx, http.MethodGet, "/api/v1/i18n/status", nil, &i18nSt)

	var bResp struct {
		Targets []i18n.TargetBoundaryReport `json:"targets"`
	}
	_ = a.doAPI(ctx, http.MethodGet, "/api/v1/i18n/boundaries", nil, &bResp)
	var boundaries []desktop.BoundaryDTO
	for _, b := range bResp.Targets {
		boundaries = append(boundaries, desktop.BoundaryDTO{
			TargetName: b.TargetID,
			Level:      b.ModificationLevel,
			Mechanism:  b.Mechanism,
			IntactNote: b.TechnicalBasis,
		})
	}
	snap.I18n = desktop.I18nStatusDTO{
		AllEnabled: i18nSt.Desktop.Applied && i18nSt.IDE.Applied,
		DesktopOn:  i18nSt.Desktop.Applied,
		IDEOn:      i18nSt.IDE.Applied,
		CLIOn:      i18nSt.CLI.Applied,
		Boundaries: boundaries,
	}

	// 5. Targets
	var tResp struct {
		Targets []detector.TargetStatus `json:"targets"`
	}
	if err := a.doAPI(ctx, http.MethodGet, "/api/v1/targets", nil, &tResp); err == nil {
		for _, t := range tResp.Targets {
			mainPID := 0
			if len(t.MainPIDs) > 0 {
				mainPID = t.MainPIDs[0]
			}
			i18nOn := false
			switch t.ID {
			case detector.TargetDesktop:
				i18nOn = snap.I18n.DesktopOn
			case detector.TargetIDE:
				i18nOn = snap.I18n.IDEOn
			case detector.TargetCLI:
				i18nOn = snap.I18n.CLIOn
			}
			snap.Targets = append(snap.Targets, desktop.TargetDTO{
				ID:           string(t.ID),
				DisplayName:  t.DisplayName,
				Installed:    t.Installed,
				InstallDir:   t.InstallDir,
				ExePath:      t.ExecutablePath,
				Running:      t.Running,
				MainPID:      mainPID,
				RunningCount: len(t.Processes),
				I18nEnabled:  i18nOn,
				ProxyReady:   t.ProxyEnvActive,
			})
		}
	}

	// 6. Profiles（直接复用后端精确归属与三端 PID 聚合，避免前缀碰撞且支持 CLI）
	var pResp struct {
		Profiles []struct {
			launcher.Profile
			RunningCount   int  `json:"running_count"`
			DesktopRunning bool `json:"desktop_running"`
			DesktopPID     int  `json:"desktop_pid"`
			IDERunning     bool `json:"ide_running"`
			IDEPID         int  `json:"ide_pid"`
			CLIRunning     bool `json:"cli_running"`
			CLIPID         int  `json:"cli_pid"`
		} `json:"profiles"`
	}
	if err := a.doAPI(ctx, http.MethodGet, "/api/v1/profiles", nil, &pResp); err == nil {
		for _, p := range pResp.Profiles {
			dto := desktop.ProfileDTO{
				ID:                  p.ID,
				Name:                p.Name,
				Note:                p.Note,
				AccountEmail:        p.AccountEmail,
				AuthSource:          p.AuthSource,
				HasCredentials:      p.HasCredentials,
				ScopeWarning:        p.ScopeWarning,
				UpstreamMode:        p.UpstreamMode,
				InheritGitSSH:       p.InheritGitSSH,
				LocalizationEnabled: p.LocalizationEnabled,
				ListenAddr:          p.ListenAddr,
				RunningCount:        p.RunningCount,
				DesktopRunning:      p.DesktopRunning,
				DesktopPID:          p.DesktopPID,
				IDERunning:          p.IDERunning,
				IDEPID:              p.IDEPID,
				CLIRunning:          p.CLIRunning,
				CLIPID:              p.CLIPID,
			}
			if p.CustomUpstream != nil {
				dto.CustomUpstreamType = p.CustomUpstream.Type
				dto.CustomUpstreamHost = p.CustomUpstream.Host
				dto.CustomUpstreamPort = p.CustomUpstream.Port
				dto.CustomUpstreamUser = p.CustomUpstream.Username
				dto.CustomUpstreamPassSet = p.CustomUpstream.PasswordSet || p.CustomUpstream.Password != ""
			}
			snap.Profiles = append(snap.Profiles, dto)
		}
	}

	// 7. 合并本地缓存的最近诊断与完整性摘要
	a.cacheMu.Lock()
	snap.LatencyMs = a.lastLatencyMs
	snap.HealthStatus = a.lastHealthStatus
	snap.DiscoveredProxies = append([]desktop.UpstreamCandidateDTO(nil), a.lastDiscovered...)
	snap.IntegritySummary = a.lastIntegrityMsg
	snap.IntegrityIntact = a.lastIntegrityOK
	snap.IntegrityChecked = a.lastIntegrityRan
	a.cacheMu.Unlock()

	return snap, nil
}

func (a *webuiDesktopAdapter) ToggleGateway(ctx context.Context) (bool, error) {
	var resp struct {
		Running bool `json:"running"`
	}
	if err := a.doAPI(ctx, http.MethodPost, "/api/v1/gateway/toggle", map[string]string{"action": "toggle"}, &resp); err != nil {
		return false, err
	}
	return resp.Running, nil
}

func (a *webuiDesktopAdapter) RunDiagnostics(ctx context.Context, scanUpstreams bool) (desktop.Snapshot, error) {
	var rep diag.DiagReport
	if err := a.doAPI(ctx, http.MethodPost, "/api/v1/diag/run", map[string]any{
		"scan_upstreams": scanUpstreams,
	}, &rep); err != nil {
		return desktop.Snapshot{}, err
	}

	var bestLatency int64 = -1
	for _, c := range rep.Checks {
		if c.LatencyMs >= 0 && (bestLatency < 0 || c.Name == "upstream_handshake") {
			bestLatency = c.LatencyMs
		}
	}

	var cfg config.Config
	_ = a.doAPI(ctx, http.MethodGet, "/api/v1/config", nil, &cfg)
	var cands []desktop.UpstreamCandidateDTO
	for _, u := range rep.DiscoveredUpstreams {
		active := strings.EqualFold(cfg.Upstream.Type, u.Type) &&
			strings.EqualFold(cfg.Upstream.Host, u.Host) && cfg.Upstream.Port == u.Port
		cands = append(cands, desktop.UpstreamCandidateDTO{
			Name:      u.Source,
			Type:      u.Type,
			Host:      u.Host,
			Port:      u.Port,
			LatencyMs: -1,
			Reachable: u.Reachable,
			Active:    active,
		})
	}

	a.cacheMu.Lock()
	a.lastLatencyMs = bestLatency
	a.lastHealthStatus = rep.OverallStatus
	a.lastDiscovered = cands
	a.cacheMu.Unlock()

	return a.LoadSnapshot(ctx)
}

func (a *webuiDesktopAdapter) LaunchTarget(ctx context.Context, profileID string, targetID string) error {
	payload := map[string]any{
		"target_id":  targetID,
		"profile_id": profileID,
	}
	if targetID == string(detector.TargetDesktop) {
		var cfg config.Config
		if err := a.doAPI(ctx, http.MethodGet, "/api/v1/config", nil, &cfg); err == nil {
			if cfg.Localization.AutoAttachDesktopCDP {
				payload["cdp_port"] = cfg.Localization.DesktopCDPPort
			}
		}
	}
	return a.doAPI(ctx, http.MethodPost, "/api/v1/launch", payload, nil)
}

func (a *webuiDesktopAdapter) LaunchAllForProfile(ctx context.Context, profileID string) error {
	var tResp struct {
		Targets []detector.TargetStatus `json:"targets"`
	}
	if err := a.doAPI(ctx, http.MethodGet, "/api/v1/targets", nil, &tResp); err != nil {
		return err
	}
	launched := 0
	var errs []string
	for _, tid := range []detector.TargetID{detector.TargetIDE, detector.TargetDesktop} {
		for _, t := range tResp.Targets {
			if t.ID == tid && t.Installed {
				if err := a.LaunchTarget(ctx, profileID, string(tid)); err != nil {
					errs = append(errs, err.Error())
				} else {
					launched++
				}
			}
		}
	}
	if launched == 0 {
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return errors.New("未检测到已安装的 Antigravity 桌面版或 IDE")
	}
	return nil
}

func (a *webuiDesktopAdapter) StopTargetPID(ctx context.Context, pid int) error {
	return a.doAPI(ctx, http.MethodPost, "/api/v1/processes/stop", map[string]int{"pid": pid}, nil)
}

func (a *webuiDesktopAdapter) fetchProfileViaAPI(ctx context.Context, profileID string) (*launcher.Profile, error) {
	var pResp struct {
		Profiles []launcher.Profile `json:"profiles"`
	}
	if err := a.doAPI(ctx, http.MethodGet, "/api/v1/profiles", nil, &pResp); err != nil {
		return nil, err
	}
	for i := range pResp.Profiles {
		if strings.EqualFold(pResp.Profiles[i].ID, strings.TrimSpace(profileID)) {
			cp := pResp.Profiles[i]
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", launcher.ErrProfileNotFound, profileID)
}

func (a *webuiDesktopAdapter) UpdateProfile(ctx context.Context, profileID, newName, mode, uType, host string, port int) error {
	prof, err := a.fetchProfileViaAPI(ctx, profileID)
	if err != nil {
		return err
	}
	finalName := strings.TrimSpace(newName)
	if finalName == "" {
		finalName = prof.Name
	}
	normMode := strings.ToLower(strings.TrimSpace(mode))
	if normMode == "" {
		normMode = prof.UpstreamMode
	}
	payload := map[string]any{
		"id":                   prof.ID,
		"name":                 finalName,
		"note":                 prof.Note,
		"upstream_mode":        normMode,
		"inherit_git_ssh":      prof.InheritGitSSH,
		"localization_enabled": prof.LocalizationEnabled,
	}
	if strings.EqualFold(normMode, launcher.UpstreamModeCustom) {
		payload["custom_upstream"] = buildCustomUpstreamPayload(prof, uType, host, port)
	}
	return a.doAPI(ctx, http.MethodPut, "/api/v1/profiles/"+url.PathEscape(prof.ID), payload, nil)
}

func (a *webuiDesktopAdapter) SaveProfileEdit(ctx context.Context, req desktop.ProfileUpdateRequest) error {
	prof, err := a.fetchProfileViaAPI(ctx, req.ProfileID)
	if err != nil {
		return err
	}
	finalName := strings.TrimSpace(req.Name)
	if finalName == "" {
		finalName = prof.Name
	}
	normMode := strings.ToLower(strings.TrimSpace(req.UpstreamMode))
	if normMode == "" {
		normMode = prof.UpstreamMode
	}
	payload := map[string]any{
		"id":                   prof.ID,
		"name":                 finalName,
		"note":                 strings.TrimSpace(req.Note),
		"upstream_mode":        normMode,
		"inherit_git_ssh":      req.InheritGitSSH,
		"localization_enabled": req.LocalizationEnabled,
	}
	if strings.EqualFold(normMode, launcher.UpstreamModeCustom) {
		up := buildCustomUpstreamPayload(prof, req.CustomType, req.CustomHost, req.CustomPort)
		if u := strings.TrimSpace(req.CustomUser); u != "" {
			up["username"] = u
		} else {
			delete(up, "username")
		}
		if req.CustomPass != "" {
			up["password"] = req.CustomPass
			delete(up, "password_set")
		} else if req.ClearPassword {
			up["password_set"] = false
		}
		payload["custom_upstream"] = up
	}
	return a.doAPI(ctx, http.MethodPut, "/api/v1/profiles/"+url.PathEscape(prof.ID), payload, nil)
}

func buildCustomUpstreamPayload(prof *launcher.Profile, uType, host string, port int) map[string]any {
	normType := strings.ToLower(strings.TrimSpace(uType))
	normHost := strings.TrimSpace(host)
	up := map[string]any{
		"type": normType,
		"host": normHost,
		"port": port,
	}
	if prof != nil && prof.CustomUpstream != nil &&
		strings.EqualFold(strings.TrimSpace(prof.CustomUpstream.Type), normType) &&
		strings.EqualFold(strings.TrimSpace(prof.CustomUpstream.Host), normHost) &&
		prof.CustomUpstream.Port == port {
		if prof.CustomUpstream.Username != "" {
			up["username"] = prof.CustomUpstream.Username
		}
		if prof.CustomUpstream.PasswordSet || prof.CustomUpstream.Password != "" {
			up["password_set"] = true
		}
	}
	return up
}

func (a *webuiDesktopAdapter) resolveCustomUpstreamPayload(ctx context.Context, targetProfileID, uType, host string, port int) map[string]any {
	var prof *launcher.Profile
	if tid := strings.TrimSpace(targetProfileID); tid != "" {
		if p, err := a.fetchProfileViaAPI(ctx, tid); err == nil {
			prof = p
		}
	}
	return buildCustomUpstreamPayload(prof, uType, host, port)
}

func (a *webuiDesktopAdapter) UpdateProfileUpstream(ctx context.Context, profileID, mode, uType, host string, port int) error {
	return a.UpdateProfile(ctx, profileID, "", mode, uType, host, port)
}

func (a *webuiDesktopAdapter) RenameProfile(ctx context.Context, profileID, newName string) error {
	prof, err := a.fetchProfileViaAPI(ctx, profileID)
	if err != nil {
		return err
	}
	payload := map[string]any{
		"id":                   prof.ID,
		"name":                 newName,
		"note":                 prof.Note,
		"upstream_mode":        prof.UpstreamMode,
		"inherit_git_ssh":      prof.InheritGitSSH,
		"localization_enabled": prof.LocalizationEnabled,
	}
	if strings.EqualFold(strings.TrimSpace(prof.UpstreamMode), launcher.UpstreamModeCustom) && prof.CustomUpstream != nil {
		up := *prof.CustomUpstream
		up.PasswordSet = up.Password != "" || up.PasswordSet
		up.Password = ""
		payload["custom_upstream"] = up
	}
	return a.doAPI(ctx, http.MethodPut, "/api/v1/profiles/"+url.PathEscape(prof.ID), payload, nil)
}

func (a *webuiDesktopAdapter) DeleteProfile(ctx context.Context, profileID string) error {
	return a.doAPI(ctx, http.MethodDelete, "/api/v1/profiles/"+url.PathEscape(profileID), nil, nil)
}

func (a *webuiDesktopAdapter) PrepareOAuth(ctx context.Context, accountName, upstreamMode, uType, host string, port int) (desktop.OAuthPrepareResult, error) {
	return a.PrepareOAuthForTarget(ctx, "", accountName, upstreamMode, uType, host, port)
}

func (a *webuiDesktopAdapter) PrepareOAuthForTarget(ctx context.Context, targetProfileID, accountName, upstreamMode, uType, host string, port int) (desktop.OAuthPrepareResult, error) {
	normMode := strings.ToLower(strings.TrimSpace(upstreamMode))
	req := map[string]any{
		"account_name":  accountName,
		"upstream_mode": normMode,
	}
	if strings.TrimSpace(targetProfileID) != "" {
		req["target_profile_id"] = strings.TrimSpace(targetProfileID)
	}
	if strings.EqualFold(normMode, launcher.UpstreamModeCustom) {
		req["custom_upstream"] = a.resolveCustomUpstreamPayload(ctx, targetProfileID, uType, host, port)
	}
	var resp struct {
		FlowID      string `json:"flow_id"`
		AuthURL     string `json:"auth_url"`
		RedirectURI string `json:"redirect_uri"`
	}
	err := a.doAPI(ctx, http.MethodPost, "/api/v1/accounts/oauth/prepare", req, &resp)
	return desktop.OAuthPrepareResult{
		FlowID:      resp.FlowID,
		AuthURL:     resp.AuthURL,
		RedirectURI: resp.RedirectURI,
	}, err
}

func (a *webuiDesktopAdapter) PollOAuthStatus(ctx context.Context, flowID string) (desktop.OAuthStatusResult, error) {
	var resp struct {
		Status  string            `json:"status"`
		Error   string            `json:"error"`
		Profile *launcher.Profile `json:"profile"`
	}
	if err := a.doAPI(ctx, http.MethodGet, "/api/v1/accounts/oauth/status?flow_id="+url.QueryEscape(flowID), nil, &resp); err != nil {
		return desktop.OAuthStatusResult{}, err
	}
	out := desktop.OAuthStatusResult{
		Status: resp.Status,
		Error:  resp.Error,
	}
	if resp.Profile != nil {
		out.Profile = &desktop.ProfileDTO{
			ID:             resp.Profile.ID,
			Name:           resp.Profile.Name,
			AccountEmail:   resp.Profile.AccountEmail,
			AuthSource:     resp.Profile.AuthSource,
			HasCredentials: resp.Profile.HasCredentials,
			ScopeWarning:   resp.Profile.ScopeWarning,
			UpstreamMode:   resp.Profile.UpstreamMode,
		}
	}
	return out, nil
}

func (a *webuiDesktopAdapter) SubmitOAuthCallback(ctx context.Context, flowID, callbackURL string) (desktop.ProfileDTO, error) {
	var resp struct {
		Profile launcher.Profile `json:"profile"`
	}
	if err := a.doAPI(ctx, http.MethodPost, "/api/v1/accounts/oauth/callback", map[string]string{
		"flow_id":      flowID,
		"callback_url": callbackURL,
	}, &resp); err != nil {
		return desktop.ProfileDTO{}, err
	}
	return desktop.ProfileDTO{
		ID:             resp.Profile.ID,
		Name:           resp.Profile.Name,
		AccountEmail:   resp.Profile.AccountEmail,
		AuthSource:     resp.Profile.AuthSource,
		HasCredentials: resp.Profile.HasCredentials,
		ScopeWarning:   resp.Profile.ScopeWarning,
		UpstreamMode:   resp.Profile.UpstreamMode,
	}, nil
}

func (a *webuiDesktopAdapter) CancelOAuth(ctx context.Context, flowID string) error {
	return a.doAPI(ctx, http.MethodPost, "/api/v1/accounts/oauth/cancel", map[string]string{"flow_id": flowID}, nil)
}

func (a *webuiDesktopAdapter) ListLocalSources(ctx context.Context) ([]desktop.LocalSourceDTO, error) {
	var resp struct {
		Sources []struct {
			SourceID     string `json:"source_id"`
			Label        string `json:"label"`
			Available    bool   `json:"available"`
			AccountEmail string `json:"account_email"`
			Warning      string `json:"warning"`
		} `json:"sources"`
	}
	if err := a.doAPI(ctx, http.MethodGet, "/api/v1/accounts/local-sources", nil, &resp); err != nil {
		return nil, err
	}
	out := make([]desktop.LocalSourceDTO, 0, len(resp.Sources))
	for _, s := range resp.Sources {
		out = append(out, desktop.LocalSourceDTO{
			SourceID:     s.SourceID,
			Label:        s.Label,
			Available:    s.Available,
			AccountEmail: s.AccountEmail,
			Warning:      s.Warning,
		})
	}
	return out, nil
}

func (a *webuiDesktopAdapter) ImportLocalSource(ctx context.Context, sourceID, accountName, upstreamMode, uType, host string, port int) (desktop.ProfileDTO, error) {
	return a.ImportLocalSourceForTarget(ctx, "", sourceID, accountName, upstreamMode, uType, host, port)
}

func (a *webuiDesktopAdapter) ImportLocalSourceForTarget(ctx context.Context, targetProfileID, sourceID, accountName, upstreamMode, uType, host string, port int) (desktop.ProfileDTO, error) {
	normMode := strings.ToLower(strings.TrimSpace(upstreamMode))
	req := map[string]any{
		"source_id":     sourceID,
		"account_name":  accountName,
		"upstream_mode": normMode,
	}
	if strings.TrimSpace(targetProfileID) != "" {
		req["target_profile_id"] = strings.TrimSpace(targetProfileID)
	}
	if strings.EqualFold(normMode, launcher.UpstreamModeCustom) {
		req["custom_upstream"] = a.resolveCustomUpstreamPayload(ctx, targetProfileID, uType, host, port)
	}
	var resp struct {
		Profile launcher.Profile `json:"profile"`
	}
	if err := a.doAPI(ctx, http.MethodPost, "/api/v1/accounts/import/local", req, &resp); err != nil {
		return desktop.ProfileDTO{}, err
	}
	return desktop.ProfileDTO{
		ID:             resp.Profile.ID,
		Name:           resp.Profile.Name,
		AccountEmail:   resp.Profile.AccountEmail,
		AuthSource:     resp.Profile.AuthSource,
		HasCredentials: resp.Profile.HasCredentials,
		ScopeWarning:   resp.Profile.ScopeWarning,
		UpstreamMode:   resp.Profile.UpstreamMode,
	}, nil
}

func (a *webuiDesktopAdapter) ImportTokensOrJSON(ctx context.Context, req desktop.TokenImportRequest) (desktop.TokenImportResult, error) {
	normMode := strings.ToLower(strings.TrimSpace(req.UpstreamMode))
	payload := map[string]any{
		"account_name":  req.AccountName,
		"raw_input":     req.RawInput,
		"upstream_mode": normMode,
		"verify_online": req.VerifyOnline,
	}
	if strings.TrimSpace(req.TargetProfileID) != "" {
		payload["target_profile_id"] = strings.TrimSpace(req.TargetProfileID)
	}
	if strings.EqualFold(normMode, launcher.UpstreamModeCustom) {
		payload["custom_upstream"] = a.resolveCustomUpstreamPayload(ctx, req.TargetProfileID, req.CustomType, req.CustomHost, req.CustomPort)
	}
	var resp struct {
		ImportedCount int                `json:"imported_count"`
		Warnings      []string           `json:"warnings"`
		Profiles      []launcher.Profile `json:"profiles"`
	}
	if err := a.doAPI(ctx, http.MethodPost, "/api/v1/accounts/import/token", payload, &resp); err != nil {
		return desktop.TokenImportResult{}, err
	}
	out := desktop.TokenImportResult{
		ImportedCount: resp.ImportedCount,
		Warnings:      resp.Warnings,
	}
	for _, p := range resp.Profiles {
		out.Profiles = append(out.Profiles, desktop.ProfileDTO{
			ID:             p.ID,
			Name:           p.Name,
			AccountEmail:   p.AccountEmail,
			AuthSource:     p.AuthSource,
			HasCredentials: p.HasCredentials,
			ScopeWarning:   p.ScopeWarning,
			UpstreamMode:   p.UpstreamMode,
		})
	}
	return out, nil
}

func (a *webuiDesktopAdapter) SetAllLocalization(ctx context.Context, enable bool) error {
	ep := "/api/v1/i18n/revert"
	if enable {
		ep = "/api/v1/i18n/apply"
	}
	errIDE := a.doAPI(ctx, http.MethodPost, ep, map[string]any{"target_id": string(detector.TargetIDE)}, nil)
	errDesk := a.doAPI(ctx, http.MethodPost, ep, map[string]any{"target_id": string(detector.TargetDesktop)}, nil)
	var errs []error
	if errIDE != nil {
		errs = append(errs, fmt.Errorf("Antigravity IDE: %w", errIDE))
	}
	if errDesk != nil {
		errs = append(errs, fmt.Errorf("Antigravity 桌面端: %w", errDesk))
	}
	return errors.Join(errs...)
}

func (a *webuiDesktopAdapter) SetTargetLocalization(ctx context.Context, targetID string, enable bool) error {
	ep := "/api/v1/i18n/revert"
	if enable {
		ep = "/api/v1/i18n/apply"
	}
	return a.doAPI(ctx, http.MethodPost, ep, map[string]any{"target_id": targetID}, nil)
}

func (a *webuiDesktopAdapter) SetAutoStart(ctx context.Context, enable bool) error {
	return a.doAPI(ctx, http.MethodPost, "/api/v1/config", map[string]any{
		"ui": map[string]any{"auto_start": enable},
	}, nil)
}

func (a *webuiDesktopAdapter) SetCloseToTray(ctx context.Context, closeToTray bool) error {
	return a.doAPI(ctx, http.MethodPost, "/api/v1/config", map[string]any{
		"ui": map[string]any{"close_to_tray": closeToTray},
	}, nil)
}

func (a *webuiDesktopAdapter) SaveUpstreamManual(ctx context.Context, uType, host string, port int) error {
	return a.doAPI(ctx, http.MethodPost, "/api/v1/config", map[string]any{
		"upstream": map[string]any{
			"type": uType,
			"host": host,
			"port": port,
		},
	}, nil)
}

func (a *webuiDesktopAdapter) SaveTargetOverride(ctx context.Context, targetID, exePath string) error {
	var cur config.Config
	if err := a.doAPI(ctx, http.MethodGet, "/api/v1/config", nil, &cur); err != nil {
		return err
	}
	if cur.TargetOverrides == nil {
		cur.TargetOverrides = map[string]string{}
	}
	if strings.TrimSpace(exePath) == "" {
		delete(cur.TargetOverrides, targetID)
	} else {
		cur.TargetOverrides[targetID] = strings.TrimSpace(exePath)
	}
	return a.doAPI(ctx, http.MethodPost, "/api/v1/config", map[string]any{
		"target_overrides": cur.TargetOverrides,
	}, nil)
}

func (a *webuiDesktopAdapter) ResetConfig(ctx context.Context) error {
	def := config.DefaultConfig()
	return a.doAPI(ctx, http.MethodPost, "/api/v1/config", def, nil)
}

func (a *webuiDesktopAdapter) RepairEnvironment(ctx context.Context) (string, error) {
	var resp struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}
	if err := a.doAPI(ctx, http.MethodPost, "/api/v1/env/repair", map[string]any{}, &resp); err != nil {
		return "", err
	}
	if strings.TrimSpace(resp.Message) == "" {
		return "已完成运行态同步与用户级环境修复", nil
	}
	return resp.Message, nil
}

func (a *webuiDesktopAdapter) CaptureIntegrityBaseline(ctx context.Context) (string, error) {
	var resp webui.SnapshotResponseDTO
	if err := a.doAPI(ctx, http.MethodPost, "/api/v1/integrity/snapshot", map[string]any{}, &resp); err != nil {
		return "", err
	}
	msg := fmt.Sprintf("基线已采集：覆盖 %d 个已识别目标", len(resp.Snapshots))
	a.cacheMu.Lock()
	a.lastIntegrityMsg = msg
	a.lastIntegrityOK = true
	a.lastIntegrityRan = true
	a.cacheMu.Unlock()
	return msg, nil
}

func (a *webuiDesktopAdapter) VerifyIntegrity(ctx context.Context) (string, error) {
	var report integrity.VerifyAllReport
	if err := a.doAPI(ctx, http.MethodPost, "/api/v1/integrity/verify", map[string]any{}, &report); err != nil {
		return "", err
	}
	msg := "校验通过：100% 本体零修改"
	if !report.AllIntact {
		if report.AllCoreIntact {
			msg = "核心二进制完整，但安装目录存在非二进制变动"
		} else {
			msg = "警告：检测到安装目录或核心二进制发生变更"
		}
	}
	a.cacheMu.Lock()
	a.lastIntegrityMsg = msg
	a.lastIntegrityOK = report.AllIntact
	a.lastIntegrityRan = true
	a.cacheMu.Unlock()
	return msg, nil
}
