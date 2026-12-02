package desktop

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo/ui"
)

// desktopUIState 仅允许 UI 渲染线程（MainView 及其同步子函数）无锁读写，
// 作为传给 mygo/ui 控件指针（&a.ui.xxx）的唯一宿主，彻底杜绝后台 Data Race。
type desktopUIState struct {
	tab          int
	syncedTabSeq uint64

	// 02B 添加账号表单（仅 UI 线程读写）
	authMode       int
	addName        string
	addExitMode    int // 0=global, 1=custom
	addCustomType  int // 0=http, 1=socks5
	addCustomHost  string
	addCustomPort  string
	lastAddProxyFP string
	manualCallback string
	tokenRawInput  string

	// 02 编辑与删除确认弹窗（仅 UI 线程读写）
	profileModalOpen         bool
	profileModalID           string
	profileModalName         string
	profileModalNote         string
	profileModalMode         int // 0=global, 1=custom
	profileModalType         int // 0=http, 1=socks5
	profileModalHost         string
	profileModalPort         string
	profileModalUser         string
	profileModalPass         string
	profileModalHasPass      bool
	profileModalClearPass    bool
	profileModalInheritGit   bool
	profileModalLocalization bool
	profileModalErr          string

	deleteModalOpen bool
	deleteModalID   string
	deleteModalName string
	deleteModalErr  string

	// 03 / 04 弹窗（仅 UI 线程读写）
	boundariesModalOpen bool
	advancedOpen        bool

	// 04 设置输入（仅 UI 线程读写）
	manualUpType    int // 0=http, 1=socks5
	manualUpAddr    string
	overrideDesktop string
	overrideIDE     string
	overrideCLI     string
	syncedSetSeq    uint64
}

type addFormPatch struct {
	authMode       int
	name           string
	exitMode       int
	customType     int
	customHost     string
	customPort     string
	manualCallback string
	tokenRawInput  string
}

// DesktopApp 持有跨画板共享的 UI 视图状态与 Controller 引用，绝不缓存敏感 Token。
type DesktopApp struct {
	ctrl Controller

	mu            sync.Mutex
	hooks         HostHooks
	snap          Snapshot
	loaded        bool
	busy          bool
	asyncInFlight int
	statusMsg     string
	statusErr     bool

	// 导航与页面共享状态（受 a.mu 保护）
	tab               int
	tabSeq            uint64
	selectedProfileID string
	addingAccount     bool
	reauthTargetID    string

	// 02B OAuth 与来源共享状态（受 a.mu 保护，由 oauthEpoch 防止飞行取消与覆写竞态）
	oauthEpoch           uint64
	oauthFlowID          string
	oauthAuthURL         string
	oauthRedirectURI     string
	oauthPreparedFP      string
	oauthStatus          string
	oauthErr             string
	pendingAutoOpenURL   bool
	pendingAutoOpenEpoch uint64
	localSources         []LocalSourceDTO
	localSourcesLoaded   bool
	pollStop             chan struct{}

	// 跨线程 UI 表单与设置增量同步（受 a.mu 保护，仅在 MainView 帧开头消费到 a.ui）
	pendingAddForm      *addFormPatch
	pendingTokenSet     bool
	pendingTokenVal     string
	pendingModalClose   bool
	pendingModalErrSet  bool
	pendingModalErrVal  string
	pendingDeleteClose  bool
	pendingDeleteErrSet bool
	pendingDeleteErrVal string
	snapUpType          int
	snapUpAddr          string
	snapOvrDesktop      string
	snapOvrIDE          string
	snapOvrCLI          string
	settingsSyncSeq     uint64

	// 04 状态摘要与只读镜像（供测试与内部查询在锁内安全读取）
	integrityDisplay string
	repairDisplay    string
	addName          string
	advancedOpen     bool

	// UI 渲染线程独占状态（严禁后台 goroutine 读写）
	ui desktopUIState

	// 服务句柄（供后台 goroutine 安全通知视图刷新）
	servicesMu sync.Mutex
	mainSvc    ui.Services
	flySvc     ui.Services
}

// NewDesktopApp 初始化桌面视图控制器并加载初始脱敏状态。
func NewDesktopApp(ctrl Controller, initialTab TabIndex) *DesktopApp {
	app := &DesktopApp{
		ctrl: ctrl,
		tab:  int(initialTab),
		ui: desktopUIState{
			tab:           int(initialTab),
			addCustomHost: "127.0.0.1",
		},
	}
	if ctrl != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if snap, err := ctrl.LoadSnapshot(ctx); err == nil {
			app.applySnapshotLocked(snap)
		}
	}
	return app
}

// SetHostHooks 注入宿主页原生窗口与刷新钩子。
func (a *DesktopApp) SetHostHooks(h HostHooks) {
	a.mu.Lock()
	a.hooks = h
	a.mu.Unlock()
}

// SetTab 切换顶部主 Tab（线程安全）。
func (a *DesktopApp) SetTab(tab TabIndex) {
	a.mu.Lock()
	a.tab = int(tab)
	a.tabSeq++
	var flowID string
	var stopCh chan struct{}
	if tab != TabProfiles && (a.addingAccount || a.oauthFlowID != "" || a.pollStop != nil || a.oauthAuthURL != "") {
		a.addingAccount = false
		a.reauthTargetID = ""
		a.pendingAddForm = defaultAddFormPatch("")
		a.pendingTokenSet = false
		a.pendingTokenVal = ""
		flowID, stopCh = a.cancelOAuthLocked()
	}
	a.mu.Unlock()

	a.finishOAuthCleanup(flowID, stopCh)
	a.invalidate()
}

func (a *DesktopApp) setTabFromUI(tab TabIndex) {
	a.mu.Lock()
	a.tab = int(tab)
	var flowID string
	var stopCh chan struct{}
	if tab != TabProfiles && (a.addingAccount || a.oauthFlowID != "" || a.pollStop != nil || a.oauthAuthURL != "") {
		a.addingAccount = false
		a.reauthTargetID = ""
		a.pendingAddForm = defaultAddFormPatch("")
		a.pendingTokenSet = false
		a.pendingTokenVal = ""
		flowID, stopCh = a.cancelOAuthLocked()
	}
	a.mu.Unlock()

	a.finishOAuthCleanup(flowID, stopCh)
	a.invalidate()
}

// SetTokenInput 线程安全地预填充 02B Token/JSON 输入框内容（在下一帧同步到 UI）。
func (a *DesktopApp) SetTokenInput(raw string) {
	a.mu.Lock()
	a.pendingTokenSet = true
	a.pendingTokenVal = raw
	a.mu.Unlock()
	a.invalidate()
}

// RefreshSync 同步拉取最新快照（适合测试或手动刷新）。
func (a *DesktopApp) RefreshSync() {
	if a.ctrl == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	snap, err := a.ctrl.LoadSnapshot(ctx)
	if err != nil {
		a.setMessage(err.Error(), true)
		return
	}
	a.mu.Lock()
	a.applySnapshotLocked(snap)
	a.mu.Unlock()
	a.invalidate()
}

// RefreshAsync 在后台刷新快照并通知重绘。
func (a *DesktopApp) RefreshAsync() {
	go a.RefreshSync()
}

// Clone 返回 Snapshot 的深拷贝，彻底隔离所有切片与 map 的底层共享引用。
func (s Snapshot) Clone() Snapshot {
	out := s
	if s.Targets != nil {
		out.Targets = make([]TargetDTO, len(s.Targets))
		copy(out.Targets, s.Targets)
	}
	if s.Profiles != nil {
		out.Profiles = make([]ProfileDTO, len(s.Profiles))
		copy(out.Profiles, s.Profiles)
	}
	if s.I18n.Boundaries != nil {
		out.I18n.Boundaries = make([]BoundaryDTO, len(s.I18n.Boundaries))
		copy(out.I18n.Boundaries, s.I18n.Boundaries)
	}
	if s.DiscoveredProxies != nil {
		out.DiscoveredProxies = make([]UpstreamCandidateDTO, len(s.DiscoveredProxies))
		copy(out.DiscoveredProxies, s.DiscoveredProxies)
	}
	if s.RecentLogs != nil {
		out.RecentLogs = make([]ConnLogDTO, len(s.RecentLogs))
		copy(out.RecentLogs, s.RecentLogs)
	}
	if s.TargetOverrides != nil {
		out.TargetOverrides = make(map[string]string, len(s.TargetOverrides))
		for k, v := range s.TargetOverrides {
			out.TargetOverrides[k] = v
		}
	}
	return out
}

func (a *DesktopApp) applySnapshotLocked(snap Snapshot) {
	snap = snap.Clone()
	a.snap = snap

	upType := 0
	if snap.UpstreamType == "socks5" {
		upType = 1
	}
	upAddr := ""
	if snap.UpstreamHost != "" && snap.UpstreamPort > 0 {
		upAddr = net.JoinHostPort(strings.Trim(strings.TrimSpace(snap.UpstreamHost), "[]"), strconv.Itoa(snap.UpstreamPort))
	}
	var ovrDesktop, ovrIDE, ovrCLI string
	if snap.TargetOverrides != nil {
		ovrDesktop = snap.TargetOverrides["antigravity"]
		ovrIDE = snap.TargetOverrides["antigravity_ide"]
		ovrCLI = snap.TargetOverrides["agy"]
	}

	changed := !a.loaded ||
		upType != a.snapUpType || upAddr != a.snapUpAddr ||
		ovrDesktop != a.snapOvrDesktop || ovrIDE != a.snapOvrIDE || ovrCLI != a.snapOvrCLI
	a.loaded = true
	if changed {
		a.snapUpType = upType
		a.snapUpAddr = upAddr
		a.snapOvrDesktop = ovrDesktop
		a.snapOvrIDE = ovrIDE
		a.snapOvrCLI = ovrCLI
		a.settingsSyncSeq++
	}

	if snap.IntegritySummary != "" {
		a.integrityDisplay = snap.IntegritySummary
	}
	// 保证 selectedProfileID 指向有效条目
	if len(snap.Profiles) > 0 {
		found := false
		for _, p := range snap.Profiles {
			if p.ID == a.selectedProfileID {
				found = true
				break
			}
		}
		if !found {
			a.selectedProfileID = snap.Profiles[0].ID
		}
	} else {
		a.selectedProfileID = ""
	}
}

func (a *DesktopApp) setMessage(msg string, isErr bool) {
	a.mu.Lock()
	a.statusMsg = strings.TrimSpace(msg)
	a.statusErr = isErr
	a.mu.Unlock()
	a.invalidate()
}

func (a *DesktopApp) invalidate() {
	a.mu.Lock()
	hooks := a.hooks
	a.mu.Unlock()
	if hooks.InvalidateAll != nil {
		hooks.InvalidateAll()
	}

	a.servicesMu.Lock()
	ms, fs := a.mainSvc, a.flySvc
	a.servicesMu.Unlock()
	if ms != (ui.Services{}) {
		ms.Invalidate()
	}
	if fs != (ui.Services{}) {
		fs.Invalidate()
	}
}

func (a *DesktopApp) bindMainServices(c *ui.Context) {
	svc := c.Services()
	a.servicesMu.Lock()
	a.mainSvc = svc
	a.servicesMu.Unlock()
}

func (a *DesktopApp) bindFlyoutServices(c *ui.Context) {
	svc := c.Services()
	a.servicesMu.Lock()
	a.flySvc = svc
	a.servicesMu.Unlock()
}

func (a *DesktopApp) isAsyncIdle() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.busy && a.asyncInFlight == 0
}

func (a *DesktopApp) runAsync(fn func(ctx context.Context) error) {
	if a.ctrl == nil {
		return
	}
	a.mu.Lock()
	a.asyncInFlight++
	a.busy = true
	a.mu.Unlock()

	go func() {
		defer func() {
			a.mu.Lock()
			if a.asyncInFlight > 0 {
				a.asyncInFlight--
			}
			a.busy = a.asyncInFlight > 0
			a.mu.Unlock()
			a.invalidate()
		}()

		a.invalidate()

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		err := fn(ctx)

		if err != nil {
			a.mu.Lock()
			a.statusMsg = err.Error()
			a.statusErr = true
			a.mu.Unlock()
		}
		a.RefreshSync()
	}()
}

func defaultAddFormPatch(initialName string) *addFormPatch {
	return &addFormPatch{
		authMode:   int(AuthModeOAuth),
		name:       initialName,
		customHost: "127.0.0.1",
	}
}

// cancelOAuthLocked 在持有 a.mu 的前提下递增代次、置空活跃流并取出旧 flowID 与 stopCh。
func (a *DesktopApp) cancelOAuthLocked() (flowID string, stopCh chan struct{}) {
	a.oauthEpoch++
	flowID = a.oauthFlowID
	stopCh = a.pollStop
	a.oauthFlowID = ""
	a.oauthAuthURL = ""
	a.oauthRedirectURI = ""
	a.oauthPreparedFP = ""
	a.oauthStatus = ""
	a.oauthErr = ""
	a.pendingAutoOpenURL = false
	a.pendingAutoOpenEpoch = 0
	a.pollStop = nil
	return flowID, stopCh
}

func (a *DesktopApp) invalidateOAuthWithHint(hint string) {
	a.mu.Lock()
	flowID, stopCh := a.cancelOAuthLocked()
	a.oauthErr = strings.TrimSpace(hint)
	a.mu.Unlock()
	a.finishOAuthCleanup(flowID, stopCh)
}

func (a *DesktopApp) finishOAuthCleanup(flowID string, stopCh chan struct{}) {
	if stopCh != nil {
		close(stopCh)
	}
	if flowID != "" && a.ctrl != nil {
		go func(id string) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = a.ctrl.CancelOAuth(ctx, id)
		}(flowID)
	}
}

// enterAddAccount 进入 02B 添加账号页并默认准备 OAuth 回调与拉取本机来源。
func (a *DesktopApp) enterAddAccount() {
	a.enterAddAccountWithName("")
}

func (a *DesktopApp) enterAddAccountWithName(initialName string) {
	a.mu.Lock()
	prevFlow, prevStop := a.cancelOAuthLocked()
	a.addingAccount = true
	a.reauthTargetID = ""
	a.oauthStatus = "pending"
	a.localSourcesLoaded = false
	a.pendingAddForm = defaultAddFormPatch(initialName)
	a.pendingTokenSet = false
	a.pendingTokenVal = ""
	a.addName = initialName
	a.mu.Unlock()

	a.finishOAuthCleanup(prevFlow, prevStop)
	a.prepareOAuthAsyncWith("", initialName, "global", "", "", 0)
	a.loadLocalSourcesAsync()
	a.invalidate()
}

// enterReauthAccount 进入 02B 重授权模式，保留原 Profile ID、名称及自定义上游出口配置。
func (a *DesktopApp) enterReauthAccount(prof *ProfileDTO) {
	if prof == nil {
		a.enterAddAccount()
		return
	}
	patch := defaultAddFormPatch(prof.Name)
	mode := "global"
	uType := ""
	host := ""
	port := 0
	if strings.EqualFold(strings.TrimSpace(prof.UpstreamMode), "custom") {
		mode = "custom"
		patch.exitMode = 1
		uType = "http"
		if strings.EqualFold(strings.TrimSpace(prof.CustomUpstreamType), "socks5") {
			patch.customType = 1
			uType = "socks5"
		}
		host = strings.TrimSpace(prof.CustomUpstreamHost)
		if host == "" {
			host = "127.0.0.1"
		}
		patch.customHost = host
		if prof.CustomUpstreamPort > 0 {
			port = prof.CustomUpstreamPort
			patch.customPort = strconv.Itoa(port)
		}
	}

	a.mu.Lock()
	prevFlow, prevStop := a.cancelOAuthLocked()
	a.addingAccount = true
	a.reauthTargetID = prof.ID
	a.oauthStatus = "pending"
	a.localSourcesLoaded = false
	a.pendingAddForm = patch
	a.pendingTokenSet = false
	a.pendingTokenVal = ""
	a.addName = prof.Name
	a.mu.Unlock()

	a.finishOAuthCleanup(prevFlow, prevStop)
	if mode == "custom" && (port < 1 || port > 65535 || host == "") {
		a.invalidateOAuthWithHint("请填写有效的独立上游地址与端口 (1-65535)")
	} else {
		a.prepareOAuthAsyncWith(prof.ID, prof.Name, mode, uType, host, port)
	}
	a.loadLocalSourcesAsync()
	a.invalidate()
}

// OpenAddAccount 切换到账号多开 Tab 并打开 02B 添加账号页。
func (a *DesktopApp) OpenAddAccount(initialName string) {
	a.mu.Lock()
	prevFlow, prevStop := a.cancelOAuthLocked()
	a.tab = int(TabProfiles)
	a.tabSeq++
	a.addingAccount = true
	a.reauthTargetID = ""
	a.oauthStatus = "pending"
	a.localSourcesLoaded = false
	a.pendingAddForm = defaultAddFormPatch(initialName)
	a.pendingTokenSet = false
	a.pendingTokenVal = ""
	a.addName = initialName
	a.mu.Unlock()

	a.finishOAuthCleanup(prevFlow, prevStop)
	a.prepareOAuthAsyncWith("", initialName, "global", "", "", 0)
	a.loadLocalSourcesAsync()
	a.invalidate()
}

func (a *DesktopApp) exitAddAccount() {
	a.mu.Lock()
	a.addingAccount = false
	a.reauthTargetID = ""
	a.pendingAddForm = defaultAddFormPatch("")
	a.pendingTokenSet = false
	a.pendingTokenVal = ""
	flowID, stopCh := a.cancelOAuthLocked()
	a.mu.Unlock()

	a.finishOAuthCleanup(flowID, stopCh)
	a.invalidate()
}

func (a *DesktopApp) selectProfileAndExitAdd(profileID string) {
	a.mu.Lock()
	a.selectedProfileID = profileID
	var flowID string
	var stopCh chan struct{}
	if a.addingAccount || a.oauthFlowID != "" || a.pollStop != nil || a.oauthAuthURL != "" {
		a.addingAccount = false
		a.reauthTargetID = ""
		a.pendingAddForm = defaultAddFormPatch("")
		a.pendingTokenSet = false
		a.pendingTokenVal = ""
		flowID, stopCh = a.cancelOAuthLocked()
	}
	a.mu.Unlock()

	a.finishOAuthCleanup(flowID, stopCh)
	a.invalidate()
}

func (a *DesktopApp) prepareOAuthAsyncWith(targetProfileID, name, mode, uType, host string, port int) {
	a.prepareOAuthAsync(targetProfileID, name, mode, uType, host, port, false)
}

func (a *DesktopApp) prepareOAuthAsync(targetProfileID, name, mode, uType, host string, port int, autoOpen bool) {
	if a.ctrl == nil {
		return
	}
	fp := addProxyFingerprint(mode, uType, host, port)
	a.mu.Lock()
	prevFlow, prevStop := a.cancelOAuthLocked()
	epoch := a.oauthEpoch
	a.oauthStatus = "pending"
	a.oauthPreparedFP = fp
	if autoOpen {
		a.pendingAutoOpenURL = true
		a.pendingAutoOpenEpoch = epoch
	}
	a.mu.Unlock()

	if prevStop != nil {
		close(prevStop)
	}
	go func() {
		if prevFlow != "" {
			ctxCancel, cancelFn := context.WithTimeout(context.Background(), 3*time.Second)
			_ = a.ctrl.CancelOAuth(ctxCancel, prevFlow)
			cancelFn()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		var res OAuthPrepareResult
		var err error
		if strings.TrimSpace(targetProfileID) != "" {
			res, err = a.ctrl.PrepareOAuthForTarget(ctx, targetProfileID, name, mode, uType, host, port)
		} else {
			res, err = a.ctrl.PrepareOAuth(ctx, name, mode, uType, host, port)
		}
		a.mu.Lock()
		stale := !a.addingAccount || a.tab != int(TabProfiles) || epoch != a.oauthEpoch
		if stale {
			a.mu.Unlock()
			if err == nil && res.FlowID != "" {
				go func(id string) {
					cCtx, cCancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cCancel()
					_ = a.ctrl.CancelOAuth(cCtx, id)
				}(res.FlowID)
			}
			return
		}
		if err != nil {
			a.oauthErr = err.Error()
			a.oauthStatus = "failed"
			a.oauthPreparedFP = ""
			a.pendingAutoOpenURL = false
			a.pendingAutoOpenEpoch = 0
			a.mu.Unlock()
			a.invalidate()
			return
		}
		a.oauthFlowID = res.FlowID
		a.oauthAuthURL = res.AuthURL
		a.oauthRedirectURI = res.RedirectURI
		a.oauthPreparedFP = fp
		a.oauthStatus = "pending"
		a.oauthErr = ""
		newStop := make(chan struct{})
		a.pollStop = newStop
		a.mu.Unlock()
		a.invalidate()

		// 监听本地内存回调完成态（零向 Google 轮询，仅查本地 ActiveFlow 状态）
		go a.watchLocalFlowCompletion(epoch, res.FlowID, newStop)
	}()
}

func (a *DesktopApp) watchLocalFlowCompletion(epoch uint64, flowID string, stopCh <-chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), 11*time.Minute)
	defer cancel()
	ticker := time.NewTicker(450 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			pollCtx, pollCancel := context.WithTimeout(ctx, 3*time.Second)
			st, err := a.ctrl.PollOAuthStatus(pollCtx, flowID)
			pollCancel()
			if err != nil {
				continue
			}
			if st.Status == "completed" {
				a.mu.Lock()
				if epoch != a.oauthEpoch || a.oauthFlowID != flowID {
					a.mu.Unlock()
					return
				}
				a.oauthEpoch++
				a.oauthFlowID = ""
				a.oauthAuthURL = ""
				a.oauthRedirectURI = ""
				a.oauthPreparedFP = ""
				a.oauthStatus = "completed"
				a.oauthErr = ""
				a.addingAccount = false
				a.reauthTargetID = ""
				a.pendingAutoOpenURL = false
				a.pendingAutoOpenEpoch = 0
				a.pendingAddForm = defaultAddFormPatch("")
				if st.Profile != nil {
					a.selectedProfileID = st.Profile.ID
				}
				a.statusMsg = "账号 OAuth 授权并写入独立沙盒成功"
				a.statusErr = false
				a.pollStop = nil
				a.mu.Unlock()
				a.RefreshSync()
				return
			}
			if st.Status == "failed" || st.Status == "canceled" {
				a.mu.Lock()
				if epoch != a.oauthEpoch || a.oauthFlowID != flowID {
					a.mu.Unlock()
					return
				}
				a.oauthStatus = st.Status
				a.oauthErr = st.Error
				a.pendingAutoOpenURL = false
				a.pendingAutoOpenEpoch = 0
				a.pollStop = nil
				a.mu.Unlock()
				a.invalidate()
				return
			}
		}
	}
}

func (a *DesktopApp) loadLocalSourcesAsync() {
	if a.ctrl == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		list, err := a.ctrl.ListLocalSources(ctx)
		a.mu.Lock()
		if err == nil {
			a.localSources = append([]LocalSourceDTO(nil), list...)
			a.localSourcesLoaded = true
		}
		a.mu.Unlock()
		a.invalidate()
	}()
}

func readAddProxyFromUI(u *desktopUIState) (mode, uType, host string, port int) {
	mode, uType, host, port, _ = readAddProxyStrictFromUI(u)
	return mode, uType, host, port
}

func readAddProxyStrictFromUI(u *desktopUIState) (mode, uType, host string, port int, portValid bool) {
	if u.addExitMode == 1 {
		mode = "custom"
		uType = "http"
		if u.addCustomType == 1 {
			uType = "socks5"
		}
		host = strings.TrimSpace(u.addCustomHost)
		if host == "" {
			host = "127.0.0.1"
		}
		p, valid := parseStrictPort(u.addCustomPort)
		return mode, uType, host, p, valid
	}
	return "global", "", "", 0, true
}

func parseStrictPort(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

func addProxyFingerprint(mode, uType, host string, port int) string {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m != "custom" {
		return "global|||0"
	}
	t := strings.ToLower(strings.TrimSpace(uType))
	if t != "socks5" {
		t = "http"
	}
	h := strings.ToLower(strings.TrimSpace(host))
	return fmt.Sprintf("custom|%s|%s|%d", t, h, port)
}

func addProxyFingerprintFromUI(u *desktopUIState) string {
	m, t, h, p, _ := readAddProxyStrictFromUI(u)
	return addProxyFingerprint(m, t, h, p)
}
