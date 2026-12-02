package desktop

import (
	"context"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
)

type mockDesktopController struct {
	mu             sync.Mutex
	snap           Snapshot
	diagCalls      int
	toggleCalls    int
	oauthPrep      int
	prepDelay      time.Duration
	prepStarted    chan struct{}
	prepRelease    chan struct{}
	prepBlockAll   bool
	cancelCalls    []string
	pollCalls      int
	localImports   []string
	tokenReqs      []TokenImportRequest
	i18nAllCalls   []bool
	capCalls       int
	verCalls       int
	launchCalls    []string
	resetCalls     int
	repairCalls    int
	manualUpCalls  []string
	overrideCalls  []string
	autoStartCalls []bool
	closeTrayCalls []bool
}

func newMockDesktopController() *mockDesktopController {
	return &mockDesktopController{
		snap: Snapshot{
			GatewayRunning:   true,
			ListenAddr:       "127.0.0.1:19100",
			UpstreamSummary:  "HTTP · 127.0.0.1:18080",
			UpstreamType:     "http",
			UpstreamHost:     "127.0.0.1",
			UpstreamPort:     18080,
			LatencyMs:        24,
			HealthStatus:     "healthy",
			TrafficBytes:     1048576,
			IntegrityIntact:  true,
			IntegrityChecked: true,
			IntegritySummary: "100% 本体零修改",
			MemoryMB:         18.4,
			CloseToTray:      true,
			ConfigDir:        `C:\demo-cfg`,
			Targets: []TargetDTO{
				{ID: "antigravity", DisplayName: "Antigravity", Installed: true, Running: true},
				{ID: "antigravity_ide", DisplayName: "Antigravity IDE", Installed: true, Running: true},
				{ID: "agy", DisplayName: "Antigravity CLI (agy)", Installed: true, Running: false},
			},
			Profiles: []ProfileDTO{
				{
					ID:             "work",
					Name:           "工作账号",
					AccountEmail:   "work@example.com",
					AuthSource:     "oauth",
					HasCredentials: true,
					UpstreamMode:   "global",
					RunningCount:   1,
					IDERunning:     true,
					IDEPID:         4321,
				},
				{
					ID:             "personal",
					Name:           "个人号",
					AccountEmail:   "me@example.com",
					AuthSource:     "local_import",
					HasCredentials: true,
					UpstreamMode:   "global",
				},
			},
			I18n: I18nStatusDTO{
				AllEnabled: true,
				DesktopOn:  true,
				IDEOn:      true,
				CLIOn:      true,
				Boundaries: []BoundaryDTO{
					{TargetName: "Antigravity 桌面版", Level: "只读 CDP", Mechanism: "DOM 物理隔离注入", IntactNote: "零改盘"},
				},
			},
			DiscoveredProxies: []UpstreamCandidateDTO{
				{Name: "本机 HTTP 代理", Type: "http", Host: "127.0.0.1", Port: 18080, LatencyMs: 12, Reachable: true, Active: true},
			},
			RecentLogs: []ConnLogDTO{
				{Time: time.Now(), TargetHost: "example.com:443", Protocol: "CONNECT", Status: "success", Bytes: 2048},
			},
		},
	}
}

func (m *mockDesktopController) LoadSnapshot(_ context.Context) (Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snap.Clone(), nil
}
func (m *mockDesktopController) ToggleGateway(_ context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.toggleCalls++
	m.snap.GatewayRunning = !m.snap.GatewayRunning
	return m.snap.GatewayRunning, nil
}
func (m *mockDesktopController) RunDiagnostics(_ context.Context, _ bool) (Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.diagCalls++
	return m.snap.Clone(), nil
}
func (m *mockDesktopController) LaunchTarget(_ context.Context, profileID string, targetID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.launchCalls = append(m.launchCalls, profileID+":"+targetID)
	return nil
}
func (m *mockDesktopController) LaunchAllForProfile(_ context.Context, profileID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.launchCalls = append(m.launchCalls, profileID+":all")
	return nil
}
func (m *mockDesktopController) StopTargetPID(_ context.Context, _ int) error { return nil }
func (m *mockDesktopController) UpdateProfile(_ context.Context, _, _, _, _, _ string, _ int) error {
	return nil
}
func (m *mockDesktopController) SaveProfileEdit(_ context.Context, _ ProfileUpdateRequest) error {
	return nil
}
func (m *mockDesktopController) UpdateProfileUpstream(_ context.Context, _, _, _, _ string, _ int) error {
	return nil
}
func (m *mockDesktopController) RenameProfile(_ context.Context, _, _ string) error { return nil }
func (m *mockDesktopController) DeleteProfile(_ context.Context, _ string) error    { return nil }
func (m *mockDesktopController) PrepareOAuth(ctx context.Context, accountName, upstreamMode, uType, host string, port int) (OAuthPrepareResult, error) {
	return m.PrepareOAuthForTarget(ctx, "", accountName, upstreamMode, uType, host, port)
}
func (m *mockDesktopController) PrepareOAuthForTarget(_ context.Context, _, _, _, _, _ string, _ int) (OAuthPrepareResult, error) {
	m.mu.Lock()
	m.oauthPrep++
	seq := m.oauthPrep
	delay := m.prepDelay
	startedCh := m.prepStarted
	releaseCh := m.prepRelease
	blockAll := m.prepBlockAll
	m.mu.Unlock()
	if (seq == 1 || blockAll) && startedCh != nil {
		select {
		case startedCh <- struct{}{}:
		default:
		}
	}
	if (seq == 1 || blockAll) && releaseCh != nil {
		<-releaseCh
	} else if delay > 0 {
		time.Sleep(delay)
	}
	flowID := fmt.Sprintf("flow-%d", seq)
	return OAuthPrepareResult{
		FlowID:      flowID,
		AuthURL:     "https://accounts.mock.local/auth?state=abc&flow=" + flowID,
		RedirectURI: "http://localhost:12345/oauth-callback",
	}, nil
}
func (m *mockDesktopController) PollOAuthStatus(_ context.Context, _ string) (OAuthStatusResult, error) {
	m.mu.Lock()
	m.pollCalls++
	m.mu.Unlock()
	return OAuthStatusResult{Status: "pending"}, nil
}
func (m *mockDesktopController) SubmitOAuthCallback(_ context.Context, _, _ string) (ProfileDTO, error) {
	return ProfileDTO{ID: "oauth-new", Name: "OAuth 新号", HasCredentials: true}, nil
}
func (m *mockDesktopController) CancelOAuth(_ context.Context, flowID string) error {
	m.mu.Lock()
	m.cancelCalls = append(m.cancelCalls, flowID)
	m.mu.Unlock()
	return nil
}
func (m *mockDesktopController) ListLocalSources(_ context.Context) ([]LocalSourceDTO, error) {
	return []LocalSourceDTO{
		{SourceID: "file_jetski", Label: "~/.gemini/jetski-standalone-oauth-token", Available: true, AccountEmail: "local@example.com", Warning: "只读"},
	}, nil
}
func (m *mockDesktopController) ImportLocalSource(ctx context.Context, sourceID, accountName, upstreamMode, uType, host string, port int) (ProfileDTO, error) {
	return m.ImportLocalSourceForTarget(ctx, "", sourceID, accountName, upstreamMode, uType, host, port)
}
func (m *mockDesktopController) ImportLocalSourceForTarget(_ context.Context, _, sourceID, _, _, _, _ string, _ int) (ProfileDTO, error) {
	m.mu.Lock()
	m.localImports = append(m.localImports, sourceID)
	m.mu.Unlock()
	return ProfileDTO{ID: "local-new", Name: "本机导入号", HasCredentials: true}, nil
}
func (m *mockDesktopController) ImportTokensOrJSON(_ context.Context, req TokenImportRequest) (TokenImportResult, error) {
	m.mu.Lock()
	m.tokenReqs = append(m.tokenReqs, req)
	m.mu.Unlock()
	return TokenImportResult{ImportedCount: 1, Profiles: []ProfileDTO{{ID: "tok-1", Name: "Token 号", HasCredentials: true}}}, nil
}
func (m *mockDesktopController) SetAllLocalization(_ context.Context, enable bool) error {
	m.mu.Lock()
	m.i18nAllCalls = append(m.i18nAllCalls, enable)
	m.snap.I18n.AllEnabled = enable
	m.snap.I18n.DesktopOn = enable
	m.snap.I18n.IDEOn = enable
	m.mu.Unlock()
	return nil
}
func (m *mockDesktopController) SetTargetLocalization(_ context.Context, _ string, _ bool) error {
	return nil
}
func (m *mockDesktopController) SetAutoStart(_ context.Context, enable bool) error {
	m.mu.Lock()
	m.autoStartCalls = append(m.autoStartCalls, enable)
	m.snap.AutoStart = enable
	m.mu.Unlock()
	return nil
}
func (m *mockDesktopController) SetCloseToTray(_ context.Context, closeToTray bool) error {
	m.mu.Lock()
	m.closeTrayCalls = append(m.closeTrayCalls, closeToTray)
	m.snap.CloseToTray = closeToTray
	m.mu.Unlock()
	return nil
}
func (m *mockDesktopController) SaveUpstreamManual(_ context.Context, uType string, host string, port int) error {
	m.mu.Lock()
	m.manualUpCalls = append(m.manualUpCalls, fmt.Sprintf("%s|%s|%d", uType, host, port))
	m.mu.Unlock()
	return nil
}
func (m *mockDesktopController) SaveTargetOverride(_ context.Context, targetID string, path string) error {
	m.mu.Lock()
	m.overrideCalls = append(m.overrideCalls, targetID+"|"+path)
	m.mu.Unlock()
	return nil
}
func (m *mockDesktopController) ResetConfig(_ context.Context) error {
	m.mu.Lock()
	m.resetCalls++
	m.mu.Unlock()
	return nil
}
func (m *mockDesktopController) RepairEnvironment(_ context.Context) (string, error) {
	m.mu.Lock()
	m.repairCalls++
	m.mu.Unlock()
	return "ok", nil
}
func (m *mockDesktopController) CaptureIntegrityBaseline(_ context.Context) (string, error) {
	m.mu.Lock()
	m.capCalls++
	m.snap.IntegritySummary = "基线已采集"
	m.mu.Unlock()
	return "基线已采集", nil
}
func (m *mockDesktopController) VerifyIntegrity(_ context.Context) (string, error) {
	m.mu.Lock()
	m.verCalls++
	m.snap.IntegritySummary = "校验全部完整"
	m.mu.Unlock()
	return "校验全部完整", nil
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("condition timed out")
}

func waitAsyncIdle(t *testing.T, app *DesktopApp) {
	t.Helper()
	waitUntil(t, app.isAsyncIdle)
}

func TestIconsAllSupported(t *testing.T) {
	icons := AllIcons()
	if len(icons) != 10 {
		t.Fatalf("expected 10 icons, got %d", len(icons))
	}
	for i, ic := range icons {
		if ic == nil {
			t.Fatalf("icon %d is nil", i)
		}
		if unsup := ic.Unsupported(); len(unsup) != 0 {
			t.Fatalf("icon %d has unsupported SVG features: %v", i, unsup)
		}
		w, h := ic.Size()
		if w != 18 || h != 18 {
			t.Fatalf("icon %d expected size 18x18, got %vx%v", i, w, h)
		}
	}
}

func TestThemeAndCopyCompliance(t *testing.T) {
	if CanvasHex != "#F2F3F6" {
		t.Fatalf("bg/canvas must be #F2F3F6, got %s", CanvasHex)
	}

	mc := newMockDesktopController()
	app := NewDesktopApp(mc, TabOverview)
	tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)
	tt.Frame()

	checkTexts := func(label string, texts []string) {
		joined := strings.Join(texts, "\n")
		for _, banned := range []string{"全局 TUN", "TUN 加速", "走 TUN", "78" + "90", "10" + "809"} {
			if strings.Contains(joined, banned) {
				t.Fatalf("[%s] contains banned prototype string %q", label, banned)
			}
		}
	}

	checkTexts("overview", tt.Texts())
	if !tt.HasText("定向本地代理已开启") || !tt.HasText("100% 本体零修改") {
		t.Fatalf("overview missing expected compliant copy")
	}

	if err := tt.Click("账号多开"); err != nil {
		t.Fatalf("Click 账号多开 failed: %v", err)
	}
	tt.Frame()
	checkTexts("profiles", tt.Texts())

	if err := tt.Click("+ 新建"); err != nil {
		t.Fatalf("Click + 新建 failed: %v", err)
	}
	waitUntil(t, func() bool {
		app.mu.Lock()
		defer app.mu.Unlock()
		return app.oauthAuthURL != "" && app.localSourcesLoaded
	})
	tt.Frame()
	checkTexts("02B", tt.Texts())

	if err := tt.Click("汉化"); err != nil {
		t.Fatalf("Click 汉化 failed: %v", err)
	}
	tt.Frame()
	checkTexts("i18n", tt.Texts())

	if err := tt.Click("设置"); err != nil {
		t.Fatalf("Click 设置 failed: %v", err)
	}
	tt.Frame()
	checkTexts("settings", tt.Texts())

	ft := ui.NewTester(app.FlyoutView, FlyoutWidth, FlyoutHeight)
	ft.Frame()
	checkTexts("flyout", ft.Texts())
}

func TestMainViewNavigationAndOverview(t *testing.T) {
	mc := newMockDesktopController()
	app := NewDesktopApp(mc, TabOverview)
	tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)
	tt.Frame()

	if !tt.HasText("快速启动账号（一实例一账号）") || !tt.HasText("工作账号") {
		t.Fatalf("overview missing expected profile cards: %v", tt.Texts())
	}

	if err := tt.Click("测一下"); err != nil {
		t.Fatalf("click 测一下 failed: %v", err)
	}
	waitUntil(t, func() bool {
		mc.mu.Lock()
		defer mc.mu.Unlock()
		return mc.diagCalls == 1
	})
	waitAsyncIdle(t, app)
	tt.Frame()

	for _, tab := range []struct {
		click  string
		expect string
	}{
		{"账号多开", "一键全开"},
		{"汉化", "三端独立控制"},
		{"设置", "日常使用"},
		{"总览", "已识别程序"},
	} {
		if err := tt.Click(tab.click); err != nil {
			t.Fatalf("click tab %q failed: %v", tab.click, err)
		}
		tt.Frame()
		if !tt.HasText(tab.expect) {
			t.Fatalf("after clicking %q, expected %q in view texts: %v", tab.click, tab.expect, tt.Texts())
		}
	}
}

func TestAddAccount02BThreeModesAndIME(t *testing.T) {
	mc := newMockDesktopController()
	app := NewDesktopApp(mc, TabProfiles)
	tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)
	tt.Frame()

	if err := tt.Click("+ 新建"); err != nil {
		t.Fatalf("click + 新建 failed: %v", err)
	}
	waitUntil(t, func() bool {
		mc.mu.Lock()
		defer mc.mu.Unlock()
		return mc.oauthPrep > 0
	})
	waitUntil(t, func() bool {
		app.mu.Lock()
		defer app.mu.Unlock()
		return app.oauthAuthURL != "" && app.localSourcesLoaded
	})
	tt.Frame()

	// 复制授权链接 & 打开浏览器授权
	if err := tt.Click("复制授权链接"); err != nil {
		t.Fatalf("click 复制授权链接 failed: %v", err)
	}
	if got := tt.Clipboard(); got != "https://accounts.mock.local/auth?state=abc&flow=flow-1" {
		t.Fatalf("clipboard mismatch: %q", got)
	}
	if err := tt.Click("打开浏览器授权"); err != nil {
		t.Fatalf("click 打开浏览器授权 failed: %v", err)
	}
	if urls := tt.OpenedURLs(); len(urls) == 0 || urls[0] != "https://accounts.mock.local/auth?state=abc&flow=flow-1" {
		t.Fatalf("OpenedURLs mismatch: %v", urls)
	}

	// 测试账号名称输入框 IME 组合输入与上屏
	if err := tt.Click("账号名称输入框"); err == nil {
		active, noIME := tt.TextInputActive()
		if !active || noIME {
			t.Fatalf("expected active IME-enabled text input, got active=%v noIME=%v", active, noIME)
		}
		tt.Compose("gongzuo", 7)
		tt.Frame()
		tt.Type("工作号A")
		tt.Frame()
		app.mu.Lock()
		nameVal := app.addName
		app.mu.Unlock()
		if !strings.Contains(nameVal, "工作号A") {
			t.Fatalf("expected IME composed name containing 工作号A, got %q", nameVal)
		}
	} else {
		t.Fatalf("could not locate account name input: %v", err)
	}

	// 切换到本机导入
	if err := tt.Click("本机导入"); err != nil {
		t.Fatalf("click 本机导入 failed: %v", err)
	}
	tt.Frame()
	if !tt.HasText("local@example.com") {
		t.Fatalf("expected local source preview email in view, got %v", tt.Texts())
	}
	if err := tt.Click("导入"); err != nil {
		t.Fatalf("click 导入 failed: %v", err)
	}
	waitUntil(t, func() bool {
		mc.mu.Lock()
		importsOK := len(mc.localImports) == 1 && mc.localImports[0] == "file_jetski"
		mc.mu.Unlock()
		app.mu.Lock()
		addedDone := !app.addingAccount
		app.mu.Unlock()
		return importsOK && addedDone && app.isAsyncIdle()
	})

	// 重新进入 02B 测试 Token / JSON 模式
	tt.Frame()
	if err := tt.Click("+ 新建"); err != nil {
		t.Fatalf("re-enter + 新建 failed: %v", err)
	}
	waitUntil(t, func() bool {
		app.mu.Lock()
		defer app.mu.Unlock()
		return app.addingAccount && app.oauthAuthURL != "" && app.localSourcesLoaded
	})
	tt.Frame()
	if err := tt.Click("Token / JSON"); err != nil {
		t.Fatalf("click Token / JSON failed: %v", err)
	}
	tt.Frame()
	app.SetTokenInput("1//test-token-123")
	tt.Frame()
	if err := tt.Click("验证并添加"); err != nil {
		t.Fatalf("click 验证并添加 failed: %v", err)
	}
	waitUntil(t, func() bool {
		mc.mu.Lock()
		tokOK := len(mc.tokenReqs) == 1 && mc.tokenReqs[0].RawInput == "1//test-token-123"
		mc.mu.Unlock()
		app.mu.Lock()
		addedDone := !app.addingAccount
		app.mu.Unlock()
		return tokOK && addedDone && app.isAsyncIdle()
	})
	tt.Frame()
}

func TestI18nAndSettingsAdvancedDrawer(t *testing.T) {
	mc := newMockDesktopController()
	app := NewDesktopApp(mc, TabI18n)
	tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)
	tt.Frame()

	if err := tt.Click("还原英文"); err != nil {
		t.Fatalf("click 还原英文 failed: %v", err)
	}
	waitUntil(t, func() bool {
		mc.mu.Lock()
		defer mc.mu.Unlock()
		return len(mc.i18nAllCalls) == 1 && !mc.i18nAllCalls[0]
	})
	waitAsyncIdle(t, app)
	tt.Frame()

	if err := tt.Click("设置"); err != nil {
		t.Fatalf("click 设置 failed: %v", err)
	}
	tt.Frame()

	if err := tt.Click("高级选项"); err != nil {
		t.Fatalf("click 高级选项 failed: %v", err)
	}
	tt.Frame()
	if !tt.HasText("采集基线") || !tt.HasText("执行校验") {
		t.Fatalf("advanced drawer did not open properly: %v", tt.Texts())
	}

	if err := tt.Click("采集基线"); err != nil {
		t.Fatalf("click 采集基线 failed: %v", err)
	}
	waitUntil(t, func() bool {
		mc.mu.Lock()
		defer mc.mu.Unlock()
		return mc.capCalls == 1
	})
	waitAsyncIdle(t, app)
	tt.Frame()

	tt.Key(0, ui.KeyEscape)
	tt.Frame()
	app.mu.Lock()
	open := app.advancedOpen
	app.mu.Unlock()
	if open {
		t.Fatalf("expected Escape key to close advanced drawer")
	}
}

func TestFlyout316x288(t *testing.T) {
	mc := newMockDesktopController()
	app := NewDesktopApp(mc, TabOverview)

	var shownTab TabIndex = -1
	app.SetHostHooks(HostHooks{
		ShowMain: func(tab TabIndex) {
			shownTab = tab
		},
	})

	ft := ui.NewTester(app.FlyoutView, FlyoutWidth, FlyoutHeight)
	ft.Frame()

	for _, must := range []string{
		"AGY-Proxy",
		"18.4 MB",
		"定向代理",
		"中文汉化",
		"工作账号 · 1开",
		"再开 IDE",
		"个人号 · 未运行",
		"开 IDE",
		"打开主窗口",
		"设置",
	} {
		if !ft.HasText(must) {
			t.Fatalf("flyout missing expected text %q: %v", must, ft.Texts())
		}
	}

	if err := ft.Click("定向代理"); err != nil {
		t.Fatalf("click 定向代理 failed: %v", err)
	}
	waitUntil(t, func() bool {
		mc.mu.Lock()
		defer mc.mu.Unlock()
		return mc.toggleCalls == 1
	})
	waitAsyncIdle(t, app)
	ft.Frame()

	if err := ft.Click("设置"); err != nil {
		t.Fatalf("click 设置 in flyout failed: %v", err)
	}
	if shownTab != TabSettings {
		t.Fatalf("expected ShowMain(TabSettings), got %v", shownTab)
	}
}

func TestDesktopFrontendBackendSeparationAST(t *testing.T) {
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return wErr
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		af, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		allowed := map[string]bool{
			"context":                   true,
			"fmt":                       true,
			"github.com/egoist/mygo/ui": true,
			"net":                       true,
			"strconv":                   true,
			"strings":                   true,
			"sync":                      true,
			"time":                      true,
		}
		for _, imp := range af.Imports {
			p, uErr := strconv.Unquote(imp.Path.Value)
			if uErr != nil {
				continue
			}
			if strings.HasPrefix(p, "github.com/agy-proxy/agy-proxy/internal/") ||
				strings.HasPrefix(p, "golang.org/x/sys") ||
				p == "os" || p == "os/exec" || !allowed[p] {
				t.Errorf("frontend/backend separation violated in %s: forbidden import %q", path, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDesktop_ConcurrentRaceStressAndSettingsPreservation(t *testing.T) {
	mc := newMockDesktopController()
	app := NewDesktopApp(mc, TabOverview)

	// 注册 HostHooks 模拟真实 tray_mygo.go 向单一 UI 线程派发非阻塞重绘信号
	invalidateCh := make(chan struct{}, 1)
	app.SetHostHooks(HostHooks{
		InvalidateAll: func() {
			select {
			case invalidateCh <- struct{}{}:
			default:
			}
		},
	})

	// 严格遵循 mygo 单一 UI 事件线程模型：MainView 与 FlyoutView 的 Tester 创建与 Frame() 均在同一 UI 协程执行
	tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)
	ft := ui.NewTester(app.FlyoutView, FlyoutWidth, FlyoutHeight)
	tt.Frame()
	ft.Frame()

	// 验证 RefreshSync 在配置未变更时绝不覆盖用户正在输入/修改的设置表单
	if err := tt.Click("设置"); err != nil {
		t.Fatalf("Click 设置 failed: %v", err)
	}
	tt.Frame()
	app.ui.manualUpAddr = "127.0.0.1:19999"
	app.RefreshSync()
	tt.Frame()
	if app.ui.manualUpAddr != "127.0.0.1:19999" {
		t.Fatalf("RefreshSync overwrote user unsaved setting input: got %q", app.ui.manualUpAddr)
	}

	// 后台多协程并发高频注入状态/指令（SetTab / RefreshSync / RefreshAsync / enterAddAccount / exitAddAccount / SetTokenInput）
	stopCh := make(chan struct{})
	var wg sync.WaitGroup

	// 协程 1：高频切换 Tab 与进出 02B（压测 a.mu / tabSeq / oauthEpoch / pendingAddForm / CancelOAuth）
	wg.Add(1)
	go func() {
		defer wg.Done()
		tabs := []TabIndex{TabOverview, TabProfiles, TabI18n, TabSettings}
		for i := 0; i < 60; i++ {
			select {
			case <-stopCh:
				return
			default:
			}
			app.SetTab(tabs[i%len(tabs)])
			if i%5 == 0 {
				app.enterAddAccount()
			} else if i%5 == 3 {
				app.exitAddAccount()
			}
			time.Sleep(time.Millisecond)
		}
	}()

	// 协程 2：高频更新快照（同时变动 MainView 展示的 IntegritySummary 与 FlyoutView 展示的 MemoryMB/TrafficBytes）并同步/异步刷新
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			select {
			case <-stopCh:
				return
			default:
			}
			mc.mu.Lock()
			mc.snap.IntegritySummary = fmt.Sprintf("校验进度 #%d", i)
			mc.snap.MemoryMB = 18.0 + float64(i%10)*0.1
			mc.snap.TrafficBytes = int64(1048576 + i*1024)
			mc.mu.Unlock()
			app.RefreshSync()
			if i%4 == 0 {
				app.RefreshAsync()
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	// 协程 3：高频通过跨线程通道写入 02B Token 输入（压测 pendingTokenSet / servicesMu / a.invalidate）
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			select {
			case <-stopCh:
				return
			default:
			}
			app.SetTokenInput(fmt.Sprintf("1//race-token-%d", i))
			time.Sleep(2 * time.Millisecond)
		}
	}()

	// 模拟单一 UI 事件线程：在后台多线程并发冲击下，同一协程内交替渲染 MainView 与 FlyoutView
	for i := 0; i < 40; i++ {
		select {
		case <-invalidateCh:
		default:
		}
		tt.Frame()
		ft.Frame()
		time.Sleep(2 * time.Millisecond)
	}
	close(stopCh)
	wg.Wait()
	tt.Frame()
	ft.Frame()
}

func TestDesktop_02BOAuthFiveLeakPathsAndSlowInFlightCancel(t *testing.T) {
	// 1. 路径 1 & 路径 5：进入 02B 准备完成后点击左侧已有账号行，以及 SetTab 切出清理
	mc := newMockDesktopController()
	app := NewDesktopApp(mc, TabProfiles)
	tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)
	tt.Frame()

	if err := tt.Click("+ 新建"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		app.mu.Lock()
		defer app.mu.Unlock()
		return app.oauthFlowID == "flow-1" && app.oauthAuthURL != "" && app.localSourcesLoaded
	})
	tt.Frame()

	// 点击左侧已有账号行退出 02B，必须调用 CancelOAuth("flow-1") 并清空流状态
	if err := tt.Click("工作账号"); err != nil {
		t.Fatalf("click sidebar account failed: %v", err)
	}
	waitUntil(t, func() bool {
		mc.mu.Lock()
		defer mc.mu.Unlock()
		return len(mc.cancelCalls) >= 1 && mc.cancelCalls[len(mc.cancelCalls)-1] == "flow-1"
	})
	app.mu.Lock()
	if app.addingAccount || app.oauthFlowID != "" || app.oauthAuthURL != "" || app.pollStop != nil {
		app.mu.Unlock()
		t.Fatalf("expected OAuth state cleared after clicking sidebar account")
	}
	app.mu.Unlock()

	// 路径 5：再次进入 02B 填写表单并通过 SetTab(TabOverview) 切走
	tt.Frame()
	if err := tt.Click("+ 新建"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		app.mu.Lock()
		defer app.mu.Unlock()
		return app.oauthFlowID == "flow-2" && app.oauthAuthURL != "" && app.localSourcesLoaded
	})
	app.SetTokenInput("1//stale-token")
	tt.Frame()
	app.ui.manualCallback = "/oauth-callback?code=x"

	app.SetTab(TabOverview)
	waitUntil(t, func() bool {
		mc.mu.Lock()
		defer mc.mu.Unlock()
		for _, id := range mc.cancelCalls {
			if id == "flow-2" {
				return true
			}
		}
		return false
	})
	tt.Frame()
	app.mu.Lock()
	if app.addingAccount || app.oauthFlowID != "" || app.oauthAuthURL != "" || app.pollStop != nil {
		app.mu.Unlock()
		t.Fatalf("SetTab did not clean OAuth state")
	}
	app.mu.Unlock()
	if app.ui.manualCallback != "" || app.ui.tokenRawInput != "" {
		t.Fatalf("SetTab did not clear 02B form fields: cb=%q tok=%q", app.ui.manualCallback, app.ui.tokenRawInput)
	}

	// 2. 路径 2（channel 确定性同步的慢 PrepareOAuth 飞行中取消）：覆盖 点取消 / 切 Tab / 点侧栏 / 切出口 / 本机导入完成
	slowScenario := func(name string, trigger func(subT *testing.T, smc *mockDesktopController, app *DesktopApp, tt *ui.Tester)) {
		t.Run(name, func(subT *testing.T) {
			smc := newMockDesktopController()
			smc.prepStarted = make(chan struct{}, 1)
			smc.prepRelease = make(chan struct{})
			sapp := NewDesktopApp(smc, TabProfiles)
			stt := ui.NewTester(sapp.MainView, WindowWidth, WindowHeight)
			stt.Frame()

			if err := stt.Click("+ 新建"); err != nil {
				subT.Fatal(err)
			}
			// 确定性等待 PrepareOAuth 进入飞行中（尚未返回 flow-1）
			select {
			case <-smc.prepStarted:
			case <-time.After(5 * time.Second):
				subT.Fatalf("timed out waiting for in-flight PrepareOAuth start")
			}
			trigger(subT, smc, sapp, stt)
			// 释放飞行中的 flow-1，使其在取消/切换之后返回并触发 stale 释放
			close(smc.prepRelease)

			// 等待飞行中 PrepareOAuth 结束并触发 stale 释放
			waitUntil(subT, func() bool {
				smc.mu.Lock()
				defer smc.mu.Unlock()
				for _, id := range smc.cancelCalls {
					if id == "flow-1" {
						return true
					}
				}
				return false
			})
			smc.mu.Lock()
			polls := smc.pollCalls
			smc.mu.Unlock()
			if polls != 0 {
				subT.Fatalf("stale in-flight PrepareOAuth unexpectedly started PollOAuthStatus (pollCalls=%d)", polls)
			}
			sapp.mu.Lock()
			fid := sapp.oauthFlowID
			pStop := sapp.pollStop
			sapp.mu.Unlock()
			if fid != "" && name != "switch-exit-mode" {
				subT.Fatalf("expected empty oauthFlowID after stale cancel, got %q", fid)
			}
			if pStop != nil && name != "switch-exit-mode" {
				subT.Fatalf("expected nil pollStop after stale cancel")
			}
		})
	}

	slowScenario("cancel-button", func(_ *testing.T, _ *mockDesktopController, _ *DesktopApp, stt *ui.Tester) {
		stt.Frame()
		_ = stt.Click("取消")
	})
	slowScenario("set-tab", func(_ *testing.T, _ *mockDesktopController, sapp *DesktopApp, _ *ui.Tester) {
		sapp.SetTab(TabSettings)
	})
	slowScenario("click-sidebar", func(_ *testing.T, _ *mockDesktopController, _ *DesktopApp, stt *ui.Tester) {
		stt.Frame()
		_ = stt.Click("工作账号")
	})
	slowScenario("switch-exit-mode", func(subT *testing.T, _ *mockDesktopController, sapp *DesktopApp, stt *ui.Tester) {
		stt.Frame()
		_ = stt.Click("独立端口")
		stt.Frame()
		// 端口为空时不向后端发无效 PrepareOAuth，填入有效端口后自动重生成 flow-2
		sapp.ui.addCustomPort = "18088"
		stt.Frame()
		waitUntil(subT, func() bool {
			sapp.mu.Lock()
			defer sapp.mu.Unlock()
			return sapp.oauthFlowID == "flow-2"
		})
	})
	slowScenario("complete-via-local-import", func(subT *testing.T, smc *mockDesktopController, sapp *DesktopApp, stt *ui.Tester) {
		waitUntil(subT, func() bool {
			sapp.mu.Lock()
			defer sapp.mu.Unlock()
			return sapp.localSourcesLoaded
		})
		stt.Frame()
		_ = stt.Click("本机导入")
		stt.Frame()
		_ = stt.Click("导入")
		waitUntil(subT, func() bool {
			smc.mu.Lock()
			impOK := len(smc.localImports) == 1
			smc.mu.Unlock()
			sapp.mu.Lock()
			done := !sapp.addingAccount
			sapp.mu.Unlock()
			return impOK && done && sapp.isAsyncIdle()
		})
	})

	// 3. 路径 4：PrepareOAuth 完成后改用本机导入/Token导入，必须取消已生成的 flow-1
	mc4 := newMockDesktopController()
	app4 := NewDesktopApp(mc4, TabProfiles)
	tt4 := ui.NewTester(app4.MainView, WindowWidth, WindowHeight)
	tt4.Frame()
	_ = tt4.Click("+ 新建")
	waitUntil(t, func() bool {
		app4.mu.Lock()
		defer app4.mu.Unlock()
		return app4.oauthFlowID == "flow-1" && app4.localSourcesLoaded
	})
	tt4.Frame()
	_ = tt4.Click("本机导入")
	tt4.Frame()
	_ = tt4.Click("导入")
	waitUntil(t, func() bool {
		mc4.mu.Lock()
		defer mc4.mu.Unlock()
		return len(mc4.cancelCalls) >= 1 && mc4.cancelCalls[len(mc4.cancelCalls)-1] == "flow-1"
	})
	waitAsyncIdle(t, app4)
}

func TestDesktop_02And02BAdaptiveLayoutWithBannerCustomPortAndErr(t *testing.T) {
	mc := newMockDesktopController()
	app := NewDesktopApp(mc, TabProfiles)
	tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)

	// 1. 02 页面同时显示 statusBanner，底部 "重授权"、"编辑"、"删除" 必须完整在窗口内且可点击打开弹窗
	app.setMessage("测试状态横幅：这是一个验证高度自适应的提示消息", false)
	tt.Frame()
	for _, lbl := range []string{"重授权", "编辑", "删除"} {
		if !tt.HasText(lbl) {
			t.Fatalf("02 bottom button %q missing with statusBanner", lbl)
		}
	}
	if err := tt.Click("编辑"); err != nil {
		t.Fatalf("02 bottom 编辑 button clipped/unclickable with statusBanner: %v", err)
	}
	tt.Frame()
	if !tt.HasText("编辑账号档案与代理出口") {
		t.Fatalf("expected profile edit modal opened")
	}
	if err := tt.Click("取消"); err != nil {
		t.Fatalf("Click 取消 failed: %v", err)
	}
	tt.Frame()

	// 1b. 点击独立 "删除" 按钮弹出二次确认窗口且可取消
	if err := tt.Click("删除"); err != nil {
		t.Fatalf("02 bottom 删除 button clipped/unclickable with statusBanner: %v", err)
	}
	tt.Frame()
	if !tt.HasText("确认删除账号档案") {
		t.Fatalf("expected profile delete confirmation modal opened")
	}
	if err := tt.Click("取消"); err != nil {
		t.Fatalf("Click delete 取消 failed: %v", err)
	}
	tt.Frame()

	// 2. 02B 页面同时显示 statusBanner + 展开独立端口 + oauthErr，所有操作按钮均可点击
	if err := tt.Click("+ 新建"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		app.mu.Lock()
		defer app.mu.Unlock()
		return app.oauthAuthURL != "" && app.localSourcesLoaded
	})
	app.mu.Lock()
	app.oauthErr = "模拟授权错误提示横幅"
	app.mu.Unlock()
	tt.Frame()
	if err := tt.Click("独立端口"); err != nil {
		t.Fatalf("click 独立端口 failed: %v", err)
	}
	tt.Frame()

	for _, btnLabel := range []string{"打开浏览器授权", "复制授权链接", "完成添加", "取消"} {
		if !tt.HasText(btnLabel) {
			t.Fatalf("02B button %q missing under banner+customPort+oauthErr", btnLabel)
		}
	}
	if err := tt.Click("复制授权链接"); err != nil {
		t.Fatalf("02B 复制授权链接 unclickable under banner+customPort+oauthErr: %v", err)
	}
	if err := tt.Click("取消"); err != nil {
		t.Fatalf("02B 取消 unclickable: %v", err)
	}
}

func TestDesktop_Tier5AtomicEditModalReauthAndPortInvalidation(t *testing.T) {
	// 1. 原子编辑弹窗：校验失败不关窗不发请求；后端失败不关窗并展示错误；成功单次原子更新后才关窗
	t.Run("AtomicEditModal", func(t *testing.T) {
		mc := newMockDesktopController()
		var updateCalls int
		var failUpdate bool
		mc2 := &atomicEditMock{
			mockDesktopController: mc,
			onUpdate: func(profileID, newName, mode, uType, host string, port int) error {
				updateCalls++
				if failUpdate {
					return fmt.Errorf("custom_upstream invalid on server")
				}
				cloned := append([]ProfileDTO(nil), mc.snap.Profiles...)
				for i := range cloned {
					if cloned[i].ID == profileID {
						cloned[i].Name = newName
						cloned[i].UpstreamMode = mode
						cloned[i].CustomUpstreamType = uType
						cloned[i].CustomUpstreamHost = host
						cloned[i].CustomUpstreamPort = port
					}
				}
				mc.snap.Profiles = cloned
				return nil
			},
		}
		app := NewDesktopApp(mc2, TabProfiles)
		tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)
		tt.Frame()

		if err := tt.Click("编辑"); err != nil {
			t.Fatal(err)
		}
		tt.Frame()
		if !app.ui.profileModalOpen {
			t.Fatalf("expected profile modal open")
		}

		// 切到独立专属端口但端口为空 -> 点击保存必须保留弹窗且不调用后端
		if err := tt.Click("独立专属端口"); err != nil {
			t.Fatal(err)
		}
		tt.Frame()
		app.ui.profileModalName = "NewAtomicName"
		app.ui.profileModalPort = ""
		if err := tt.Click("保存"); err != nil {
			t.Fatal(err)
		}
		tt.Frame()
		mc.mu.Lock()
		calls := updateCalls
		mc.mu.Unlock()
		if !app.ui.profileModalOpen || calls != 0 || app.ui.profileModalErr == "" {
			t.Fatalf("modal should stay open with validation error and 0 backend calls, open=%v calls=%d err=%q",
				app.ui.profileModalOpen, calls, app.ui.profileModalErr)
		}

		// 填入合法端口但后端拒绝 -> 弹窗必须保持打开且展示后端错误
		mc.mu.Lock()
		failUpdate = true
		mc.mu.Unlock()
		app.ui.profileModalPort = "19090"
		if err := tt.Click("保存"); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, func() bool {
			mc.mu.Lock()
			defer mc.mu.Unlock()
			return updateCalls == 1
		})
		waitAsyncIdle(t, app)
		tt.Frame()
		if !app.ui.profileModalOpen || !strings.Contains(app.ui.profileModalErr, "custom_upstream invalid") {
			t.Fatalf("modal should remain open on backend error, open=%v err=%q", app.ui.profileModalOpen, app.ui.profileModalErr)
		}

		// 后端成功 -> 单次原子更新后关闭弹窗
		mc.mu.Lock()
		failUpdate = false
		mc.mu.Unlock()
		if err := tt.Click("保存"); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, func() bool {
			app.mu.Lock()
			defer app.mu.Unlock()
			return app.pendingModalClose || !app.ui.profileModalOpen
		})
		waitAsyncIdle(t, app)
		tt.Frame()
		if app.ui.profileModalOpen {
			t.Fatalf("modal should close after atomic update succeeded")
		}
		mc.mu.Lock()
		prof0 := mc.snap.Profiles[0]
		mc.mu.Unlock()
		if prof0.Name != "NewAtomicName" || prof0.CustomUpstreamPort != 19090 {
			t.Fatalf("atomic profile update mismatch: %+v", prof0)
		}
	})

	// 2. 重授权保留原 ID 与 custom 上游配置；02B 改端口/协议后立即失效旧 authURL 并按新端口重生成
	t.Run("ReauthAndPortChangeInvalidation", func(t *testing.T) {
		mc := newMockDesktopController()
		mc.snap.Profiles[0].UpstreamMode = "custom"
		mc.snap.Profiles[0].CustomUpstreamType = "socks5"
		mc.snap.Profiles[0].CustomUpstreamHost = "127.0.0.1"
		mc.snap.Profiles[0].CustomUpstreamPort = 18881

		var prepRecords []string
		mc2 := &reauthTrackMock{
			mockDesktopController: mc,
			onPrep: func(targetID, name, mode, uType, host string, port int) {
				prepRecords = append(prepRecords, fmt.Sprintf("%s|%s|%s|%s|%s|%d", targetID, name, mode, uType, host, port))
			},
		}

		app := NewDesktopApp(mc2, TabProfiles)
		tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)
		tt.Frame()

		if err := tt.Click("重授权"); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, func() bool {
			app.mu.Lock()
			defer app.mu.Unlock()
			return app.oauthAuthURL != "" && app.localSourcesLoaded
		})
		tt.Frame()
		app.mu.Lock()
		firstURL := app.oauthAuthURL
		reauthID := app.reauthTargetID
		app.mu.Unlock()
		if reauthID != "work" || app.ui.addExitMode != 1 || app.ui.addCustomType != 1 || app.ui.addCustomPort != "18881" {
			t.Fatalf("reauth lost original config: id=%q exit=%d type=%d port=%q",
				reauthID, app.ui.addExitMode, app.ui.addCustomType, app.ui.addCustomPort)
		}

		// 修改自定义端口为 19999 -> 旧 authURL 必须立即失效并自动重建新 flow
		app.ui.addCustomPort = "19999"
		tt.Frame()
		waitUntil(t, func() bool {
			app.mu.Lock()
			defer app.mu.Unlock()
			return app.oauthAuthURL != "" && app.oauthAuthURL != firstURL
		})
		tt.Frame()
		mc.mu.Lock()
		recs := append([]string(nil), prepRecords...)
		mc.mu.Unlock()
		if len(recs) < 2 || !strings.HasPrefix(recs[len(recs)-1], "work|工作账号|custom|socks5|127.0.0.1|19999") {
			t.Fatalf("expected re-prepared authURL bound to new port 19999, prepRecords=%v", recs)
		}
	})

	// 3. 低覆盖按钮路径（OpenAddAccount、BoundariesModal、SetAutoStart、SetCloseToTray、SaveUpstreamManual、SaveTargetOverride、ResetConfig、RepairEnvironment）
	t.Run("LowCoverageActionsAndModals", func(t *testing.T) {
		mc := newMockDesktopController()
		app := NewDesktopApp(mc, TabI18n)
		tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)
		tt.Frame()

		if err := tt.Click("查看三端免改边界"); err != nil {
			t.Fatalf("Click 查看三端免改边界 failed: %v", err)
		}
		tt.Frame()
		if !tt.HasText("三端免修改软件本体技术边界") || !tt.HasText("只读 CDP") {
			t.Fatalf("boundaries modal did not open properly: %v", tt.Texts())
		}
		tt.Key(0, ui.KeyEscape)
		tt.Frame()

		// OpenAddAccount
		app.OpenAddAccount("快捷新号")
		waitUntil(t, func() bool {
			app.mu.Lock()
			defer app.mu.Unlock()
			return app.addingAccount && app.oauthAuthURL != "" && app.localSourcesLoaded
		})
		tt.Frame()

		// 设置页按钮交互：重置、修复、保存手动上游、高级选项执行校验
		app.SetTab(TabSettings)
		tt.Frame()
		if err := tt.Click("重置"); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, func() bool {
			mc.mu.Lock()
			defer mc.mu.Unlock()
			return mc.resetCalls == 1
		})
		waitAsyncIdle(t, app)
		tt.Frame()
		app.mu.Lock()
		resetMsg := app.statusMsg
		app.mu.Unlock()
		if resetMsg != "已重置为安全默认配置" {
			t.Fatalf("unexpected statusMsg after reset: %q", resetMsg)
		}

		if err := tt.Click("修复"); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, func() bool {
			mc.mu.Lock()
			defer mc.mu.Unlock()
			return mc.repairCalls == 1
		})
		waitAsyncIdle(t, app)
		tt.Frame()
		app.mu.Lock()
		repairMsg := app.statusMsg
		app.mu.Unlock()
		if repairMsg != "ok" {
			t.Fatalf("unexpected statusMsg after repair: %q", repairMsg)
		}

		app.ui.manualUpAddr = "127.0.0.1:18123"
		if err := tt.Click("保存"); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, func() bool {
			mc.mu.Lock()
			defer mc.mu.Unlock()
			return len(mc.manualUpCalls) == 1
		})
		waitAsyncIdle(t, app)
		tt.Frame()
		mc.mu.Lock()
		gotManual := mc.manualUpCalls[0]
		mc.mu.Unlock()
		if gotManual != "http|127.0.0.1|18123" {
			t.Fatalf("unexpected SaveUpstreamManual call args: %q", gotManual)
		}

		if err := tt.Click("高级选项"); err != nil {
			t.Fatal(err)
		}
		tt.Frame()
		if !app.ui.advancedOpen {
			t.Fatalf("expected advancedOpen=true after clicking 高级选项")
		}
		if err := tt.Click("执行校验"); err != nil {
			t.Fatalf("Click 执行校验 failed: %v", err)
		}
		waitUntil(t, func() bool {
			mc.mu.Lock()
			defer mc.mu.Unlock()
			return mc.verCalls >= 1
		})
		waitAsyncIdle(t, app)
		tt.Frame()
		app.mu.Lock()
		gotIntegrity := app.integrityDisplay
		app.mu.Unlock()
		if gotIntegrity != "校验全部完整" {
			t.Fatalf("expected integrityDisplay='校验全部完整', got %q", gotIntegrity)
		}
	})
}

type atomicEditMock struct {
	*mockDesktopController
	onUpdate func(profileID, newName, mode, uType, host string, port int) error
}

func (m *atomicEditMock) UpdateProfile(_ context.Context, profileID, newName, mode, uType, host string, port int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.onUpdate(profileID, newName, mode, uType, host, port)
}

func (m *atomicEditMock) SaveProfileEdit(_ context.Context, req ProfileUpdateRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.onUpdate(req.ProfileID, req.Name, req.UpstreamMode, req.CustomType, req.CustomHost, req.CustomPort)
}

type reauthTrackMock struct {
	*mockDesktopController
	onPrep func(targetID, name, mode, uType, host string, port int)
}

func (m *reauthTrackMock) PrepareOAuthForTarget(ctx context.Context, targetID, name, mode, uType, host string, port int) (OAuthPrepareResult, error) {
	m.mu.Lock()
	m.onPrep(targetID, name, mode, uType, host, port)
	m.mu.Unlock()
	return m.mockDesktopController.PrepareOAuthForTarget(ctx, targetID, name, mode, uType, host, port)
}

func TestSnapshotCloneDeepIsolation(t *testing.T) {
	orig := Snapshot{
		Targets: []TargetDTO{{ID: "antigravity", Running: true}},
		Profiles: []ProfileDTO{
			{ID: "work", Name: "Work"},
		},
		I18n: I18nStatusDTO{
			AllEnabled: true,
			Boundaries: []BoundaryDTO{{TargetName: "Desktop", Level: "CDP"}},
		},
		DiscoveredProxies: []UpstreamCandidateDTO{{Name: "p1", Port: 18080}},
		RecentLogs:        []ConnLogDTO{{TargetHost: "example.com:443", Bytes: 128}},
		TargetOverrides:   map[string]string{"antigravity": `C:\orig\Antigravity.exe`},
	}

	cloned := orig.Clone()
	cloned.Targets[0].Running = false
	cloned.Profiles[0].Name = "Mutated"
	cloned.I18n.Boundaries[0].Level = "Mutated"
	cloned.DiscoveredProxies[0].Port = 19999
	cloned.RecentLogs[0].Bytes = 9999
	cloned.TargetOverrides["antigravity"] = `C:\mutated\Antigravity.exe`
	cloned.TargetOverrides["extra"] = "added"

	if !orig.Targets[0].Running ||
		orig.Profiles[0].Name != "Work" ||
		orig.I18n.Boundaries[0].Level != "CDP" ||
		orig.DiscoveredProxies[0].Port != 18080 ||
		orig.RecentLogs[0].Bytes != 128 ||
		orig.TargetOverrides["antigravity"] != `C:\orig\Antigravity.exe` ||
		len(orig.TargetOverrides) != 1 {
		t.Fatalf("Snapshot.Clone mutated original snapshot: %+v", orig)
	}

	var empty Snapshot
	emptyCloned := empty.Clone()
	if emptyCloned.Targets != nil || emptyCloned.Profiles != nil || emptyCloned.TargetOverrides != nil {
		t.Fatalf("expected nil slices/map preserved on empty Snapshot.Clone, got %+v", emptyCloned)
	}
}

func TestDesktop_02BAutoOpenURLPendingAndPortChange(t *testing.T) {
	// (a) PrepareOAuth 正在 pending（尚未返回 authURL）时点击 "打开浏览器授权" -> 新 flow 就绪后立即自动打开新 authURL
	t.Run("PendingClickAutoOpen", func(t *testing.T) {
		mc := newMockDesktopController()
		mc.prepStarted = make(chan struct{}, 1)
		mc.prepRelease = make(chan struct{})
		app := NewDesktopApp(mc, TabProfiles)
		tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)
		tt.Frame()

		if err := tt.Click("+ 新建"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-mc.prepStarted:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for pending PrepareOAuth start")
		}
		tt.Frame()

		if err := tt.Click("打开浏览器授权"); err != nil {
			t.Fatalf("click 打开浏览器授权 while pending failed: %v", err)
		}
		close(mc.prepRelease)

		waitUntil(t, func() bool {
			app.mu.Lock()
			defer app.mu.Unlock()
			return app.oauthFlowID == "flow-2" && app.oauthAuthURL != ""
		})
		tt.Frame()

		urls := tt.OpenedURLs()
		want := "https://accounts.mock.local/auth?state=abc&flow=flow-2"
		if len(urls) != 1 || urls[0] != want {
			t.Fatalf("expected OpenedURLs=[%q] after pending click, got %v", want, urls)
		}
		// 再次渲染不应重复打开
		tt.Frame()
		if len(tt.OpenedURLs()) != 1 {
			t.Fatalf("expected OpenedURLs not repeated on next frame, got %v", tt.OpenedURLs())
		}
	})

	// (b) 修改自定义代理端口后直接点击 "打开浏览器授权" -> 新端口对应 authURL 就绪后立即自动打开
	t.Run("CustomPortChangeThenImmediateClick", func(t *testing.T) {
		mc := newMockDesktopController()
		app := NewDesktopApp(mc, TabProfiles)
		tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)
		tt.Frame()

		if err := tt.Click("+ 新建"); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, func() bool {
			app.mu.Lock()
			defer app.mu.Unlock()
			return app.oauthAuthURL != "" && app.localSourcesLoaded
		})
		tt.Frame()

		if err := tt.Click("独立端口"); err != nil {
			t.Fatalf("click 独立端口 failed: %v", err)
		}
		tt.Frame()
		app.ui.addCustomPort = "18088"
		if err := tt.Click("打开浏览器授权"); err != nil {
			t.Fatalf("click 打开浏览器授权 after changing port failed: %v", err)
		}

		waitUntil(t, func() bool {
			app.mu.Lock()
			defer app.mu.Unlock()
			return app.oauthAuthURL != "" && strings.Contains(app.oauthPreparedFP, "|18088")
		})
		app.mu.Lock()
		wantURL := app.oauthAuthURL
		app.mu.Unlock()
		tt.Frame()

		urls := tt.OpenedURLs()
		if len(urls) != 1 || urls[0] != wantURL {
			t.Fatalf("expected OpenedURLs=[%q] after custom port change, got %v", wantURL, urls)
		}
	})

	// (c) 正在 pending 时点击 "打开浏览器授权" 后在流尚未返回前点 "取消" -> 作废流程返回绝不误打开
	t.Run("CancelClearsPendingAutoOpen", func(t *testing.T) {
		mc := newMockDesktopController()
		mc.prepStarted = make(chan struct{}, 4)
		mc.prepRelease = make(chan struct{})
		mc.prepBlockAll = true
		app := NewDesktopApp(mc, TabProfiles)
		tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)
		tt.Frame()

		if err := tt.Click("+ 新建"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-mc.prepStarted:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for pending PrepareOAuth start")
		}
		tt.Frame()

		if err := tt.Click("打开浏览器授权"); err != nil {
			t.Fatal(err)
		}
		// 等待 flow-2 进入阻塞，确保还在 pending 时点击 "取消"
		select {
		case <-mc.prepStarted:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for flow-2 PrepareOAuth start")
		}
		if err := tt.Click("取消"); err != nil {
			t.Fatal(err)
		}
		close(mc.prepRelease)
		waitUntil(t, func() bool {
			mc.mu.Lock()
			defer mc.mu.Unlock()
			return len(mc.cancelCalls) >= 2
		})
		tt.Frame()
		if urls := tt.OpenedURLs(); len(urls) != 0 {
			t.Fatalf("expected no URL opened after cancel, got %v", urls)
		}
	})
}

type fullEditDeleteMock struct {
	*mockDesktopController
	savedReq    *ProfileUpdateRequest
	deleteCalls []string
	failDelete  bool
}

func (m *fullEditDeleteMock) SaveProfileEdit(_ context.Context, req ProfileUpdateRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := req
	m.savedReq = &cp
	cloned := append([]ProfileDTO(nil), m.snap.Profiles...)
	for i := range cloned {
		if cloned[i].ID == req.ProfileID {
			cloned[i].Name = req.Name
			cloned[i].Note = req.Note
			cloned[i].UpstreamMode = req.UpstreamMode
			cloned[i].CustomUpstreamType = req.CustomType
			cloned[i].CustomUpstreamHost = req.CustomHost
			cloned[i].CustomUpstreamPort = req.CustomPort
			cloned[i].CustomUpstreamUser = req.CustomUser
			if req.CustomPass != "" {
				cloned[i].CustomUpstreamPassSet = true
			} else if req.ClearPassword {
				cloned[i].CustomUpstreamPassSet = false
			}
			cloned[i].InheritGitSSH = req.InheritGitSSH
			cloned[i].LocalizationEnabled = req.LocalizationEnabled
		}
	}
	m.snap.Profiles = cloned
	return nil
}

func (m *fullEditDeleteMock) DeleteProfile(_ context.Context, profileID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleteCalls = append(m.deleteCalls, profileID)
	if m.failDelete {
		return fmt.Errorf("profile %q is currently running", profileID)
	}
	var kept []ProfileDTO
	for _, p := range m.snap.Profiles {
		if p.ID != profileID {
			kept = append(kept, p)
		}
	}
	m.snap.Profiles = kept
	return nil
}

func TestDesktop_ProfileFullEditAndDeleteConfirmation(t *testing.T) {
	mc := newMockDesktopController()
	mc.snap.Profiles[0].Note = "初始备注"
	mc.snap.Profiles[0].UpstreamMode = "custom"
	mc.snap.Profiles[0].CustomUpstreamType = "http"
	mc.snap.Profiles[0].CustomUpstreamHost = "127.0.0.1"
	mc.snap.Profiles[0].CustomUpstreamPort = 18080
	mc.snap.Profiles[0].CustomUpstreamUser = "olduser"
	mc.snap.Profiles[0].CustomUpstreamPassSet = true
	mc.snap.Profiles[0].InheritGitSSH = false
	mc.snap.Profiles[0].LocalizationEnabled = true

	fm := &fullEditDeleteMock{mockDesktopController: mc, failDelete: true}
	app := NewDesktopApp(fm, TabProfiles)
	tt := ui.NewTester(app.MainView, WindowWidth, WindowHeight)
	tt.Frame()

	// 1. 打开完整编辑弹窗并验证回显、清空密码与字段修改
	if err := tt.Click("编辑"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if app.ui.profileModalNote != "初始备注" || app.ui.profileModalUser != "olduser" || !app.ui.profileModalHasPass {
		t.Fatalf("edit modal failed to hydrate fields: note=%q user=%q hasPass=%v",
			app.ui.profileModalNote, app.ui.profileModalUser, app.ui.profileModalHasPass)
	}

	app.ui.profileModalName = "工作主号-新"
	app.ui.profileModalNote = "更新后备注"
	app.ui.profileModalUser = "newuser"
	app.ui.profileModalInheritGit = true
	app.ui.profileModalLocalization = false
	if err := tt.Click("清空密码"); err != nil {
		t.Fatalf("click 清空密码 failed: %v", err)
	}
	tt.Frame()
	if !app.ui.profileModalClearPass {
		t.Fatalf("expected profileModalClearPass=true after clicking 清空密码")
	}
	if err := tt.Click("保存"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		fm.mu.Lock()
		defer fm.mu.Unlock()
		return fm.savedReq != nil
	})
	waitAsyncIdle(t, app)
	tt.Frame()

	fm.mu.Lock()
	got := *fm.savedReq
	fm.mu.Unlock()
	if got.Name != "工作主号-新" || got.Note != "更新后备注" || got.CustomUser != "newuser" ||
		!got.ClearPassword || !got.InheritGitSSH || got.LocalizationEnabled {
		t.Fatalf("SaveProfileEdit mismatch: %+v", got)
	}

	// 2. 点击删除 -> 二次确认失败时不关窗且展示错误 -> 恢复成功后关窗并删掉
	if err := tt.Click("删除"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !app.ui.deleteModalOpen || !tt.HasText("确认删除账号档案") {
		t.Fatalf("expected delete confirmation modal open")
	}
	if err := tt.Click("确认删除"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		fm.mu.Lock()
		defer fm.mu.Unlock()
		return len(fm.deleteCalls) == 1
	})
	waitAsyncIdle(t, app)
	tt.Frame()
	if !app.ui.deleteModalOpen || !strings.Contains(app.ui.deleteModalErr, "currently running") {
		t.Fatalf("delete modal should stay open with error when backend refuses: open=%v err=%q",
			app.ui.deleteModalOpen, app.ui.deleteModalErr)
	}

	fm.mu.Lock()
	fm.failDelete = false
	fm.mu.Unlock()
	if err := tt.Click("确认删除"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		fm.mu.Lock()
		defer fm.mu.Unlock()
		return len(fm.deleteCalls) == 2
	})
	waitAsyncIdle(t, app)
	tt.Frame()
	if app.ui.deleteModalOpen {
		t.Fatalf("expected delete modal closed after deletion succeeded")
	}
	fm.mu.Lock()
	remCount := len(fm.snap.Profiles)
	fm.mu.Unlock()
	if remCount != 1 {
		t.Fatalf("expected remaining profiles=1 after deletion, got %d", remCount)
	}
}
