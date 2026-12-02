package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"testing"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/detector"
	"github.com/agy-proxy/agy-proxy/internal/proxy"
)

func TestRegressionDryRunZeroDiskAndNetworkSideEffects(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	hostHome := filepath.Join(root, "host_home")
	_ = os.MkdirAll(filepath.Join(hostHome, ".antigravity-ide", "extensions"), 0o755)
	_ = os.WriteFile(filepath.Join(hostHome, ".antigravity-ide", "argv.json"), []byte(`{"locale":"zh-cn"}`), 0o644)

	t.Setenv(config.ConfigDirEnvVar, cfgDir)
	t.Setenv("USERPROFILE", hostHome)
	t.Setenv("HOME", hostHome)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")

	ideExe := copyCurrentTestExe(t, filepath.Join(root, "local", "Programs", "Antigravity IDE", testIDEExeName()))
	cliExe := copyCurrentTestExe(t, filepath.Join(root, "cli", cliExecutableName()))

	// 1. custom Profile + DryRun=true：无活跃端口时绝不调用 CustomGatewayFactory 启动/关闭网关，也绝不写入任何磁盘文件
	if _, err := CreateProfile(cfgDir, Profile{
		ID:                  "dry-custom",
		Name:                "干跑专属",
		UpstreamMode:        UpstreamModeCustom,
		LocalizationEnabled: true,
		CustomUpstream: &config.UpstreamConfig{
			Type: "http",
			Host: "127.0.0.1",
			Port: 19991,
		},
	}); err != nil {
		t.Fatal(err)
	}

	// 删除 CreateProfile 建的空目录，验证 DryRun 本身也不会去建目录或写任何文件
	profRoot := filepath.Join(cfgDir, "profiles", "dry-custom")
	if err := os.RemoveAll(profRoot); err != nil {
		t.Fatal(err)
	}

	factoryCalls := 0
	opts := DefaultLaunchOptions()
	opts.DryRun = true
	opts.ConfigDir = cfgDir
	opts.ProfileID = "dry-custom"
	opts.HostHomeDir = hostHome
	opts.HostCLIPath = cliExe
	opts.CustomGatewayFactory = func(up config.UpstreamConfig) (*proxy.Gateway, error) {
		factoryCalls++
		return proxy.NewGateway("127.0.0.1:0", up)
	}

	res, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID:             detector.TargetIDE,
		Installed:      true,
		ExecutablePath: ideExe,
	}, config.DefaultConfig(), opts)
	if err != nil {
		t.Fatalf("DryRun custom IDE failed: %v", err)
	}
	if factoryCalls != 0 {
		t.Fatalf("DryRun must never create/start proxy gateway, factoryCalls=%d", factoryCalls)
	}
	if res.OwnedGateway != nil {
		t.Fatalf("DryRun must return OwnedGateway=nil")
	}
	if res.ListenAddr != "127.0.0.1:0" || res.ProxyAddr != "127.0.0.1:0" {
		t.Fatalf("expected placeholder 127.0.0.1:0 on DryRun without active runtime, got listen=%q proxy=%q", res.ListenAddr, res.ProxyAddr)
	}
	if _, statErr := os.Stat(profRoot); !os.IsNotExist(statErr) {
		t.Fatalf("DryRun created profile directory on disk: %s", profRoot)
	}
	if _, statErr := os.Stat(filepath.Join(cfgDir, "backups")); !os.IsNotExist(statErr) {
		t.Fatalf("DryRun created backup directory/markers on disk")
	}

	// 2. custom Profile 非法 CustomUpstream 时，DryRun 仍应校验并返回 error
	// 直接写入非法上游测试 LaunchTarget 校验路径
	rawList, _ := json.MarshalIndent(map[string]any{
		"profiles": []Profile{{
			ID:           "bad-custom",
			Name:         "bad",
			UpstreamMode: UpstreamModeCustom,
			CustomUpstream: &config.UpstreamConfig{
				Type: "http",
				Host: "",
				Port: 0,
			},
		}},
	}, "", "  ")
	if err := os.WriteFile(filepath.Join(cfgDir, ProfilesFileName), rawList, 0o600); err != nil {
		t.Fatal(err)
	}
	opts.ProfileID = "bad-custom"
	if _, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID:             detector.TargetIDE,
		Installed:      true,
		ExecutablePath: ideExe,
	}, config.DefaultConfig(), opts); err == nil {
		t.Fatalf("expected DryRun to validate invalid custom_upstream and return error")
	}
}

func TestRegressionProfileWindowsReservedAndCaseCollision(t *testing.T) {
	cfgDir := filepath.Join(t.TempDir(), "cfg")

	// 1. Windows 保留设备名大小写无关全部拒绝并返回 ErrInvalidProfileID
	reserved := []string{
		"CON", "con", "Prn", "AUX", "nul", "NuL",
		"COM1", "com5", "COM9", "LPT1", "lpt4", "LPT9",
	}
	for _, id := range reserved {
		if err := ValidateProfileID(id); !errors.Is(err, ErrInvalidProfileID) {
			t.Fatalf("ValidateProfileID(%q) expected ErrInvalidProfileID, got %v", id, err)
		}
		if _, err := CreateProfile(cfgDir, Profile{ID: id, Name: id}); !errors.Is(err, ErrInvalidProfileID) {
			t.Fatalf("CreateProfile(%q) expected ErrInvalidProfileID, got %v", id, err)
		}
	}

	// 2. 大小写防碰撞：创建 "dev" 后，"Dev" / "DEV" 必须被拒绝，且绝不摧毁 "dev" 的数据
	devProf, err := CreateProfile(cfgDir, Profile{ID: "dev", Name: "开发主号"})
	if err != nil {
		t.Fatalf("CreateProfile(dev): %v", err)
	}
	tokenPath := filepath.Join(devProf.RootDir, "home", ".gemini", "jetski-standalone-oauth-token")
	if err := os.MkdirAll(filepath.Dir(tokenPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenPath, []byte("dev-secret-token"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, dup := range []string{"Dev", "DEV", "dEv"} {
		if _, err := CreateProfile(cfgDir, Profile{ID: dup, Name: "碰撞"}); !errors.Is(err, ErrProfileExists) {
			t.Fatalf("CreateProfile(%q) expected ErrProfileExists against 'dev', got %v", dup, err)
		}
	}

	// GetProfile / UpdateProfile 大小写无关命中同一个 "dev"
	got, err := GetProfile(cfgDir, "Dev")
	if err != nil || got.ID != "dev" {
		t.Fatalf("GetProfile('Dev') mismatch: got=%+v err=%v", got, err)
	}
	upd, err := UpdateProfile(cfgDir, Profile{ID: "DEV", Name: "开发主号-更新", Note: "safe"})
	if err != nil || upd.ID != "dev" || upd.Note != "safe" {
		t.Fatalf("UpdateProfile('DEV') mismatch: upd=%+v err=%v", upd, err)
	}

	// token 文件完整存在
	tokRaw, err := os.ReadFile(tokenPath)
	if err != nil || string(tokRaw) != "dev-secret-token" {
		t.Fatalf("dev token damaged: %q err=%v", string(tokRaw), err)
	}
}

func TestRegressionIsProfileActiveNoPrefixCollisionAndDeleteOrder(t *testing.T) {
	// 1. 纯逻辑边界单元测试（覆盖跨分隔符与 p1 vs p10）
	p1Root := filepath.Join(`C:\cfg`, "profiles", "p1")
	p10Root := filepath.Join(`C:\cfg`, "profiles", "p10")
	if containsPathWithBoundary(strings.ToLower(`app.exe --user-data-dir="`+filepath.Join(p10Root, "ide-data")+`"`), strings.ToLower(p1Root)) {
		t.Fatalf("p10 cmdline falsely matched p1 root")
	}
	if !containsPathWithBoundary(strings.ToLower(`app.exe --user-data-dir="`+filepath.Join(p1Root, "ide-data")+`"`), strings.ToLower(p1Root)) {
		t.Fatalf("p1 cmdline failed to match p1 root")
	}
	if !containsPathWithBoundary(strings.ToLower(`app.exe --user-data-dir=c:/cfg/profiles/p1/ide-data`), strings.ToLower(p1Root)) {
		t.Fatalf("slash p1 cmdline failed to match p1 root")
	}

	if runtime.GOOS != "windows" {
		return
	}

	// 2. Windows 真实进程测试：p10 运行时（仅命令行 & 环境变量），p1 必须可安全删除且不损毁 p10
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	t.Setenv(config.ConfigDirEnvVar, cfgDir)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("AGY_LAUNCHER_TEST_STUB", "1")
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "local"))
	t.Setenv("APPDATA", filepath.Join(root, "roaming"))
	t.Setenv("USERPROFILE", filepath.Join(root, "home"))
	t.Setenv("PATH", filepath.Join(root, "empty_path"))

	if _, err := CreateProfile(cfgDir, Profile{ID: "p1", Name: "P1"}); err != nil {
		t.Fatal(err)
	}
	p10Prof, err := CreateProfile(cfgDir, Profile{ID: "p10", Name: "P10"})
	if err != nil {
		t.Fatal(err)
	}
	p10Marker := filepath.Join(p10Prof.RootDir, "home", "keep.txt")
	_ = os.WriteFile(p10Marker, []byte("p10-alive"), 0o644)

	ideExe := copyCurrentTestExe(t, filepath.Join(root, "local", "Programs", "Antigravity IDE", "Antigravity IDE.exe"))
	readyFile := filepath.Join(root, "p10_ready.json")
	lr, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID:             detector.TargetIDE,
		Installed:      true,
		ExecutablePath: ideExe,
	}, config.DefaultConfig(), LaunchOptions{
		ProxyAddr:   "127.0.0.1:18080",
		CDPPort:     -1,
		ProfileID:   "p10",
		ConfigDir:   cfgDir,
		HostCLIPath: "",
		ExtraArgs:   []string{"--ready-file", readyFile, "--sleep", "15s"},
	})
	if err != nil {
		t.Fatalf("LaunchTarget p10 failed: %v", err)
	}
	defer killPID(lr.PID)
	waitFileJSON(t, readyFile, 5*time.Second)

	activeP10, err := IsProfileActive(context.Background(), cfgDir, "p10")
	if err != nil || !activeP10 {
		t.Fatalf("expected p10 active=true, got active=%v err=%v", activeP10, err)
	}
	activeP1, err := IsProfileActive(context.Background(), cfgDir, "p1")
	if err != nil || activeP1 {
		t.Fatalf("expected p1 active=false while only p10 is running, got active=%v err=%v", activeP1, err)
	}

	if err := DeleteProfile(context.Background(), cfgDir, "p1"); err != nil {
		t.Fatalf("DeleteProfile(p1) failed while p10 running: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "profiles", "p1")); !os.IsNotExist(err) {
		t.Fatalf("p1 directory still exists after DeleteProfile")
	}
	if raw, err := os.ReadFile(p10Marker); err != nil || string(raw) != "p10-alive" {
		t.Fatalf("p10 data affected by deleting p1: %q err=%v", string(raw), err)
	}
}

func TestRegressionLaunchTargetWaitContextCancel(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	t.Setenv(config.ConfigDirEnvVar, cfgDir)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("AGY_LAUNCHER_TEST_STUB", "1")
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "local"))
	t.Setenv("APPDATA", filepath.Join(root, "roaming"))
	t.Setenv("USERPROFILE", filepath.Join(root, "home"))
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("PATH", filepath.Join(root, "empty_path"))

	cliExe := copyCurrentTestExe(t, filepath.Join(root, "cli", cliExecutableName()))

	if _, err := CreateProfile(cfgDir, Profile{
		ID:           "wait-cancel-p",
		Name:         "等待取消",
		UpstreamMode: UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type: "http",
			Host: "127.0.0.1",
			Port: 19992,
		},
	}); err != nil {
		t.Fatal(err)
	}

	readyFile := filepath.Join(root, "wait_ready.json")
	ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel()

	start := time.Now()
	res, err := LaunchTarget(ctx, detector.TargetStatus{
		ID:             detector.TargetCLI,
		Installed:      true,
		ExecutablePath: cliExe,
	}, config.DefaultConfig(), LaunchOptions{
		Wait:      true,
		ConfigDir: cfgDir,
		ProfileID: "wait-cancel-p",
		CDPPort:   -1,
		ExtraArgs: []string{"--ready-file", readyFile, "--sleep", "15s"},
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected error on Wait mode context timeout")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded in error chain, got %v", err)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("LaunchTarget Wait ignored ctx cancel and took %s", elapsed)
	}
	if res == nil || res.ListenAddr == "" {
		t.Fatalf("expected res.ListenAddr populated before cancel, got %+v", res)
	}
	if res.OwnedGateway != nil {
		t.Fatalf("expected OwnedGateway cleared after Wait cleanup")
	}
	if isTCPAlive(res.ListenAddr, 150*time.Millisecond) {
		t.Fatalf("expected temporary custom gateway %s stopped immediately after ctx cancel", res.ListenAddr)
	}
}

func TestRegressionLoadActiveRuntimeStateIndependentLiveness(t *testing.T) {
	cfgDir := t.TempDir()

	lnDeadGlobal, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadGlobalAddr := lnDeadGlobal.Addr().String()
	_ = lnDeadGlobal.Close()

	lnDeadProf, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadProfAddr := lnDeadProf.Addr().String()
	_ = lnDeadProf.Close()

	// 启动一个真实的 custom proxy.Gateway 作为存活 ProfileListener
	mockUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer mockUp.Close()
	u, _ := url.Parse(mockUp.URL)
	uHost, uPortStr, _ := net.SplitHostPort(u.Host)
	uPort, _ := strconv.Atoi(uPortStr)

	aliveGW, err := proxy.NewGateway("127.0.0.1:0", config.UpstreamConfig{Type: "http", Host: uHost, Port: uPort})
	if err != nil {
		t.Fatal(err)
	}
	if err := aliveGW.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = aliveGW.Stop(stopCtx)
	}()
	aliveAddr := aliveGW.ListenAddr()

	st := &RuntimeState{
		PID:        os.Getpid(),
		ListenAddr: deadGlobalAddr,
		ProfileListeners: map[string]string{
			"alive-custom": aliveAddr,
			"dead-custom":  deadProfAddr,
		},
	}
	if err := SaveRuntimeState(cfgDir, st); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadActiveRuntimeState(cfgDir)
	if err != nil || loaded == nil {
		t.Fatalf("expected non-nil RuntimeState when ProfileListeners remain alive, got loaded=%+v err=%v", loaded, err)
	}
	if loaded.ListenAddr != "" {
		t.Fatalf("expected dead global ListenAddr cleared, got %q", loaded.ListenAddr)
	}
	if loaded.ProfileListeners["alive-custom"] != aliveAddr {
		t.Fatalf("expected alive-custom=%s preserved, got %+v", aliveAddr, loaded.ProfileListeners)
	}
	if _, hasDead := loaded.ProfileListeners["dead-custom"]; hasDead {
		t.Fatalf("expected dead-custom listener pruned, got %+v", loaded.ProfileListeners)
	}

	// 验证 LaunchTarget 可直接复用存活的 alive-custom 监听器而不新开网关
	if _, err := CreateProfile(cfgDir, Profile{
		ID:           "alive-custom",
		Name:         "存活专属",
		UpstreamMode: UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type: "http", Host: uHost, Port: uPort,
		},
	}); err != nil {
		t.Fatal(err)
	}
	cliExe := copyCurrentTestExe(t, filepath.Join(t.TempDir(), cliExecutableName()))
	launchRes, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID: detector.TargetCLI, Installed: true, ExecutablePath: cliExe,
	}, config.DefaultConfig(), LaunchOptions{
		DryRun:    true,
		ConfigDir: cfgDir,
		ProfileID: "alive-custom",
	})
	if err != nil {
		t.Fatalf("LaunchTarget DryRun reuse failed: %v", err)
	}
	if launchRes.ListenAddr != aliveAddr || launchRes.OwnedGateway != nil {
		t.Fatalf("expected reuse of %s with OwnedGateway=nil, got %+v", aliveAddr, launchRes)
	}

	// PID 已死时，即使监听器端口还活着也应整体返回 nil
	stDeadPID := &RuntimeState{
		PID:        9999999,
		ListenAddr: aliveAddr,
		ProfileListeners: map[string]string{
			"alive-custom": aliveAddr,
		},
	}
	if err := SaveRuntimeState(cfgDir, stDeadPID); err != nil {
		t.Fatal(err)
	}
	if resDead, err := LoadActiveRuntimeState(cfgDir); err != nil || resDead != nil {
		t.Fatalf("expected nil when PID is dead, got %+v err=%v", resDead, err)
	}
}

func TestRegressionCheckEscapeNOProxyCommaAndQuotedFlag(t *testing.T) {
	// 1. 纯逻辑测试 NO_PROXY 逗号拆分与带引号 --proxy-server 解析
	if !isNoProxyWildcard("localhost,*") || !isNoProxyWildcard(" 127.0.0.1 , * , ::1 ") {
		t.Fatalf("expected wildcard '*' inside NO_PROXY list detected")
	}
	if isNoProxyWildcard("localhost,127.0.0.1,*.internal") {
		t.Fatalf("wildcard subdomain *.internal should not trigger full '*' bypass")
	}
	for _, validCmd := range []string{
		`agy.exe --proxy-server="http://127.0.0.1:18080" --sleep 10s`,
		`agy.exe --proxy-server='http://127.0.0.1:18080' --sleep 10s`,
		`agy.exe "--proxy-server=http://127.0.0.1:18080" --sleep 10s`,
		`agy.exe --proxy-server "http://127.0.0.1:18080"`,
		`agy.exe --proxy-server http://127.0.0.1:18080`,
	} {
		if !hasProxyServerFlag(validCmd) {
			t.Fatalf("hasProxyServerFlag(%q) expected true", validCmd)
		}
	}
	for _, invalidCmd := range []string{
		`agy.exe --proxy-server=""`,
		`agy.exe --proxy-server="direct://"`,
		`agy.exe --proxy-server direct://`,
		`agy.exe --proxy-server=`,
		`agy.exe --proxy-server`,
	} {
		if hasProxyServerFlag(invalidCmd) {
			t.Fatalf("hasProxyServerFlag(%q) expected false", invalidCmd)
		}
	}

	if runtime.GOOS != "windows" {
		return
	}

	// 2. 真实 Windows 进程验证 CheckEscape
	root := t.TempDir()
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("AGY_LAUNCHER_TEST_STUB", "1")
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "local"))
	t.Setenv("APPDATA", filepath.Join(root, "roaming"))
	t.Setenv("USERPROFILE", filepath.Join(root, "home"))
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("PATH", filepath.Join(root, "empty_path"))

	cliExe := copyCurrentTestExe(t, filepath.Join(root, "cli", cliExecutableName()))
	cfg := config.DefaultConfig()
	cfg.TargetOverrides = map[string]string{"agy": cliExe}

	// 进程 E1: NO_PROXY=localhost,*（逗号列表中含 * 必须检出为逃逸）
	rE1 := filepath.Join(root, "e1.json")
	cmdE1 := exec.Command(cliExe, "--ready-file", rE1, "--sleep", "15s")
	cmdE1.Env = append(stripProxyEnv(os.Environ()), "HTTP_PROXY=http://127.0.0.1:18080", "NO_PROXY=localhost,*")
	if err := cmdE1.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmdE1.Process.Kill(); _, _ = cmdE1.Process.Wait() }()

	// 进程 E2: 无代理 env 但命令行带引号 --proxy-server="http://127.0.0.1:18080"（绝不能误报）
	rE2 := filepath.Join(root, "e2.json")
	cmdE2 := exec.Command(cliExe)
	cmdE2.Env = stripProxyEnv(os.Environ())
	cmdE2.SysProcAttr = sysProcAttrWithCmdLine(fmt.Sprintf(`"%s" --proxy-server="http://127.0.0.1:18080" --ready-file "%s" --sleep 15s`, cliExe, rE2))
	if err := cmdE2.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmdE2.Process.Kill(); _, _ = cmdE2.Process.Wait() }()

	waitFileJSON(t, rE1, 5*time.Second)
	waitFileJSON(t, rE2, 5*time.Second)

	escRes, err := CheckEscape(context.Background(), cfg, detector.DetectOptions{NoRegistry: true})
	if err != nil {
		t.Fatalf("CheckEscape failed: %v", err)
	}
	escaped := make(map[int]bool)
	for _, p := range escRes.EscapedProcesses {
		escaped[p.PID] = true
	}
	if !escaped[cmdE1.Process.Pid] {
		t.Fatalf("NO_PROXY=localhost,* PID %d must be flagged as escaped", cmdE1.Process.Pid)
	}
	if escaped[cmdE2.Process.Pid] {
		t.Fatalf(`quoted --proxy-server="http://..." PID %d must NOT be falsely flagged`, cmdE2.Process.Pid)
	}
}

func TestRegressionSyncIDEProxyTwoCyclesAndCommentsOnlyJSONC(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	appData := filepath.Join(root, "appdata")
	settingsPath := filepath.Join(appData, "Antigravity IDE", "User", "settings.json")
	_ = os.MkdirAll(filepath.Dir(settingsPath), 0o755)

	// 1. 纯注释 JSONC 应被视为 {} 合法启用，未闭合块注释应报错且原文件不变
	commentsOnly := []byte("// user settings\n/* empty for now */\n")
	if err := os.WriteFile(settingsPath, commentsOnly, 0o644); err != nil {
		t.Fatal(err)
	}
	resEnable1, err := SyncIDEProxyWithConfigDir(cfgDir, appData, "127.0.0.1:18081", true)
	if err != nil {
		t.Fatalf("comments-only JSONC enable failed: %v", err)
	}
	resDisable1, err := SyncIDEProxyWithConfigDir(cfgDir, appData, "", false)
	if err != nil || !resDisable1.Restored {
		t.Fatalf("disable #1 failed: res=%+v err=%v", resDisable1, err)
	}
	if _, statErr := os.Stat(resEnable1.BackupPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected backup removed after disable #1, got stat err=%v", statErr)
	}

	// 用户在第一轮 disable 后修改配置新增 editor.fontSize=22
	edited := []byte("// updated by user\n{\n  \"editor.fontSize\": 22\n}\n")
	if err := os.WriteFile(settingsPath, edited, 0o644); err != nil {
		t.Fatal(err)
	}

	// 第二轮 enable -> disable 必须拍摄含 fontSize=22 的新快照并在还原时保留
	if _, err := SyncIDEProxyWithConfigDir(cfgDir, appData, "127.0.0.1:18082", true); err != nil {
		t.Fatalf("enable #2 failed: %v", err)
	}
	if _, err := SyncIDEProxyWithConfigDir(cfgDir, appData, "", false); err != nil {
		t.Fatalf("disable #2 failed: %v", err)
	}
	afterCycle2, err := os.ReadFile(settingsPath)
	if err != nil || string(afterCycle2) != string(edited) {
		t.Fatalf("cycle #2 overwrote user edit: got=%q want=%q err=%v", string(afterCycle2), string(edited), err)
	}

	// 2. 从文件不存在开始的两轮生命周期也应清理 .absent 标记
	absentApp := filepath.Join(root, "appdata_absent")
	absentSettings := filepath.Join(absentApp, "Antigravity IDE", "User", "settings.json")
	enAbs, err := SyncIDEProxyWithConfigDir(cfgDir, absentApp, "127.0.0.1:18083", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SyncIDEProxyWithConfigDir(cfgDir, absentApp, "", false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(enAbs.BackupPath); !os.IsNotExist(err) {
		t.Fatalf("expected .absent marker removed after disable")
	}
	_ = os.MkdirAll(filepath.Dir(absentSettings), 0o755)
	userNew := []byte("{\"editor.fontSize\": 24}\n")
	_ = os.WriteFile(absentSettings, userNew, 0o644)
	if _, err := SyncIDEProxyWithConfigDir(cfgDir, absentApp, "127.0.0.1:18084", true); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncIDEProxyWithConfigDir(cfgDir, absentApp, "", false); err != nil {
		t.Fatal(err)
	}
	gotNew, _ := os.ReadFile(absentSettings)
	if string(gotNew) != string(userNew) {
		t.Fatalf("expected newly created settings preserved across cycle 2, got=%q", string(gotNew))
	}

	// 3. 未闭合块注释应报错且保持原文件零改动
	unclosed := []byte("/* broken comment without end")
	_ = os.WriteFile(settingsPath, unclosed, 0o644)
	if _, err := SyncIDEProxyWithConfigDir(cfgDir, appData, "127.0.0.1:18081", true); err == nil {
		t.Fatalf("expected error on unterminated block comment")
	}
	afterUnclosed, _ := os.ReadFile(settingsPath)
	if string(afterUnclosed) != string(unclosed) {
		t.Fatalf("unterminated block comment file mutated: %q", string(afterUnclosed))
	}
}

func TestRegressionSyncExecutableLinkOrCopyFallbackSHA256(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src", "agy.exe")
	dst := filepath.Join(root, "dst", "agy.exe")
	_ = os.MkdirAll(filepath.Dir(src), 0o755)
	payload := []byte("MZ-mock-binary-payload-1234567890")
	if err := os.WriteFile(src, payload, 0o755); err != nil {
		t.Fatal(err)
	}

	origLink := osLinkFunc
	t.Cleanup(func() { osLinkFunc = origLink })

	// 模拟跨卷硬链接失败，强制触发 SHA-256 原子复制回退分支
	linkAttempts := 0
	osLinkFunc = func(oldname, newname string) error {
		linkAttempts++
		return errors.New("mock cross-device link failure")
	}

	if err := syncExecutableLinkOrCopy(src, dst); err != nil {
		t.Fatalf("syncExecutableLinkOrCopy fallback failed: %v", err)
	}
	if linkAttempts != 1 {
		t.Fatalf("expected 1 osLinkFunc attempt before fallback, got %d", linkAttempts)
	}

	srcInfo, _ := os.Stat(src)
	dstInfo, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(srcInfo, dstInfo) {
		t.Fatalf("expected separate copied file on link fallback, got SameFile=true")
	}
	srcSum, _ := fileSHA256(src)
	dstSum, _ := fileSHA256(dst)
	if srcSum == "" || srcSum != dstSum {
		t.Fatalf("fallback SHA-256 mismatch: src=%s dst=%s", srcSum, dstSum)
	}
	entries, _ := os.ReadDir(filepath.Dir(dst))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".agy-") {
			t.Fatalf("leftover temp file in dst dir: %s", e.Name())
		}
	}
}

func TestRegressionIsProfileActiveMixedSlashCmdLine(t *testing.T) {
	// 1. 纯逻辑边界校验：混合正反斜杠命中 p1，绝不误匹配 p10
	p1Root := filepath.Join(`C:\cfg`, "profiles", "p1")
	p1IDE := filepath.Join(p1Root, "ide-data")
	p1Desk := filepath.Join(p1Root, "desktop-data")
	p10Root := filepath.Join(`C:\cfg`, "profiles", "p10")
	p10IDE := filepath.Join(p10Root, "ide-data")
	p10Desk := filepath.Join(p10Root, "desktop-data")

	if runtime.GOOS == "windows" {
		if !matchesProfileCommandLine(`app.exe --user-data-dir=C:/cfg\profiles/p1\ide-data`, p1Root, p1IDE, p1Desk) {
			t.Fatalf("expected mixed-slash p1 cmdline to match p1")
		}
		if matchesProfileCommandLine(`app.exe --user-data-dir=C:/cfg\profiles\p10/ide-data`, p1Root, p1IDE, p1Desk) {
			t.Fatalf("expected mixed-slash p10 cmdline NOT to match p1")
		}
		if !matchesProfileCommandLine(`app.exe --user-data-dir=C:/cfg\profiles\p10/ide-data`, p10Root, p10IDE, p10Desk) {
			t.Fatalf("expected mixed-slash p10 cmdline to match p10")
		}
	}

	if runtime.GOOS != "windows" {
		return
	}

	// 2. Windows 真实进程验证：剥离 Profile 环境变量，纯靠混合斜杠命令行触发 IsProfileActive
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	neutralHome := filepath.Join(root, "neutral")
	_ = os.MkdirAll(neutralHome, 0o755)
	t.Setenv(config.ConfigDirEnvVar, cfgDir)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("AGY_LAUNCHER_TEST_STUB", "1")
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "local"))
	t.Setenv("APPDATA", filepath.Join(root, "roaming"))
	t.Setenv("USERPROFILE", filepath.Join(root, "home"))
	t.Setenv("PATH", filepath.Join(root, "empty_path"))

	if _, err := CreateProfile(cfgDir, Profile{ID: "p1", Name: "P1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateProfile(cfgDir, Profile{ID: "p10", Name: "P10"}); err != nil {
		t.Fatal(err)
	}
	p1Dirs, err := ResolveProfileDirs(cfgDir, "p1")
	if err != nil {
		t.Fatal(err)
	}
	p10Dirs, err := ResolveProfileDirs(cfgDir, "p10")
	if err != nil {
		t.Fatal(err)
	}

	ideExe := copyCurrentTestExe(t, filepath.Join(root, "local", "Programs", "Antigravity IDE", "Antigravity IDE.exe"))

	neutralEnv := buildNeutralStubEnv(neutralHome)
	quoteFlagVal := func(val string) string {
		if strings.ContainsAny(val, " \t") {
			return `"` + val + `"`
		}
		return val
	}

	// 2a. 仅运行混合斜杠 p10 进程（.../profiles\p10/ide-data）：p10 active=true, p1 active=false
	mixedP10 := strings.Replace(filepath.ToSlash(p10Dirs.IDEData), "/profiles/p10/ide-data", `/profiles\p10/ide-data`, 1)
	rP10 := filepath.Join(root, "mixed_p10.json")
	cmdP10 := exec.Command(ideExe)
	cmdP10.Env = neutralEnv
	cmdP10.SysProcAttr = sysProcAttrWithCmdLine(fmt.Sprintf(`"%s" --user-data-dir=%s --ready-file "%s" --sleep 15s`, ideExe, quoteFlagVal(mixedP10), rP10))
	if err := cmdP10.Start(); err != nil {
		t.Fatal(err)
	}
	waitFileJSON(t, rP10, 5*time.Second)

	activeP10, err := IsProfileActive(context.Background(), cfgDir, "p10")
	if err != nil || !activeP10 {
		_ = cmdP10.Process.Kill()
		_, _ = cmdP10.Process.Wait()
		t.Fatalf("expected p10 active=true for mixed-slash %s, got active=%v err=%v", mixedP10, activeP10, err)
	}
	activeP1, err := IsProfileActive(context.Background(), cfgDir, "p1")
	if err != nil || activeP1 {
		_ = cmdP10.Process.Kill()
		_, _ = cmdP10.Process.Wait()
		t.Fatalf("expected p1 active=false when only mixed-slash p10 is running, got active=%v err=%v", activeP1, err)
	}
	_ = cmdP10.Process.Kill()
	_, _ = cmdP10.Process.Wait()

	// 2b. 仅运行混合斜杠 p1 进程（C:/.../profiles/p1\ide-data）：p1 必须 active=true 且 DeleteProfile 拒绝
	mixedP1 := strings.Replace(filepath.ToSlash(p1Dirs.IDEData), "/p1/ide-data", `/p1\ide-data`, 1)
	rP1 := filepath.Join(root, "mixed_p1.json")
	cmdP1 := exec.Command(ideExe)
	cmdP1.Env = neutralEnv
	cmdP1.SysProcAttr = sysProcAttrWithCmdLine(fmt.Sprintf(`"%s" --user-data-dir=%s --ready-file "%s" --sleep 15s`, ideExe, quoteFlagVal(mixedP1), rP1))
	if err := cmdP1.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmdP1.Process.Kill()
		_, _ = cmdP1.Process.Wait()
	}()
	waitFileJSON(t, rP1, 5*time.Second)

	activeP1Only, err := IsProfileActive(context.Background(), cfgDir, "p1")
	if err != nil || !activeP1Only {
		t.Fatalf("expected p1 active=true for mixed-slash %s, got active=%v err=%v", mixedP1, activeP1Only, err)
	}
	if err := DeleteProfile(context.Background(), cfgDir, "p1"); !errors.Is(err, ErrProfileActive) {
		t.Fatalf("expected ErrProfileActive when deleting active mixed-slash p1, got %v", err)
	}
}

func TestRegressionIsProfileActiveDefaultModeNonStandardPathAndEmptyConfigDir(t *testing.T) {
	if runtime.GOOS != "windows" {
		return
	}

	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	t.Setenv(config.ConfigDirEnvVar, cfgDir)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "")
	t.Setenv("AGY_LAUNCHER_TEST_STUB", "1")
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "empty-local"))
	t.Setenv("APPDATA", filepath.Join(root, "empty-roaming"))
	t.Setenv("USERPROFILE", filepath.Join(root, "empty-home"))
	t.Setenv("PATH", filepath.Join(root, "empty-path"))

	cfg := config.DefaultConfig()
	if err := config.Save(filepath.Join(cfgDir, config.ConfigFileName), cfg); err != nil {
		t.Fatal(err)
	}

	if _, err := CreateProfile(cfgDir, Profile{ID: "p-nonstd", Name: "NonStd"}); err != nil {
		t.Fatal(err)
	}
	dirs, err := ResolveProfileDirs(cfgDir, "p-nonstd")
	if err != nil {
		t.Fatal(err)
	}

	// 将 Antigravity.exe 放在非 LOCALAPPDATA 的自定义目录且不写入 target_overrides
	nonStdExe := copyCurrentTestExe(t, filepath.Join(root, "custom-install", "Antigravity", "Antigravity.exe"))
	readyFile := filepath.Join(root, "nonstd_ready.json")
	cmd := exec.Command(nonStdExe, "--ready-file", readyFile, "--sleep", "20s")
	cmd.Env = append(stripProxyEnv(os.Environ()),
		"USERPROFILE="+dirs.Home,
		"HOME="+dirs.Home,
		"APPDATA="+dirs.Roaming,
		"LOCALAPPDATA="+dirs.Local,
		"AGY_LAUNCHER_TEST_STUB=1",
	)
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
	waitFileJSON(t, readyFile, 5*time.Second)

	// 1. 默认模式 (NoRegistry: false) 与空 configDir（从 AGY_PROXY_CONFIG_DIR 解析）必须检出活跃进程
	activeDefault, err := IsProfileActive(context.Background(), "", "p-nonstd", ProfileActiveOptions{NoRegistry: false})
	if err != nil || !activeDefault {
		t.Fatalf("expected IsProfileActive(NoRegistry=false, empty configDir) = true, got active=%v err=%v", activeDefault, err)
	}
	if err := DeleteProfile(context.Background(), "", "p-nonstd", ProfileActiveOptions{NoRegistry: false}); !errors.Is(err, ErrProfileActive) {
		t.Fatalf("expected DeleteProfile(NoRegistry=false) to return ErrProfileActive, got %v", err)
	}

	// 2. 显式隔离模式 (NoRegistry: true) 在无 target_overrides 且非 LOCALAPPDATA 时保持严格隔离
	activeStrict, err := IsProfileActive(context.Background(), cfgDir, "p-nonstd", ProfileActiveOptions{NoRegistry: true})
	if err != nil {
		t.Fatalf("IsProfileActive(NoRegistry=true) unexpected err: %v", err)
	}
	if activeStrict {
		t.Fatalf("expected IsProfileActive(NoRegistry=true) = false for non-standard path without overrides")
	}

	// 3. 停止进程后默认模式可成功删除
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
	cleaned = true
	if err := DeleteProfile(context.Background(), "", "p-nonstd", ProfileActiveOptions{NoRegistry: false}); err != nil {
		t.Fatalf("expected DeleteProfile after process exit to succeed, got %v", err)
	}
}

func buildNeutralStubEnv(neutralHome string) []string {
	skip := map[string]bool{
		"USERPROFILE":  true,
		"HOME":         true,
		"APPDATA":      true,
		"LOCALAPPDATA": true,
	}
	var out []string
	for _, entry := range os.Environ() {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		if skip[strings.ToUpper(entry[:eq])] {
			continue
		}
		out = append(out, entry)
	}
	out = append(out,
		"USERPROFILE="+neutralHome,
		"HOME="+neutralHome,
		"APPDATA="+filepath.Join(neutralHome, "roaming"),
		"LOCALAPPDATA="+filepath.Join(neutralHome, "local"),
		"AGY_LAUNCHER_TEST_STUB=1",
	)
	return out
}

func TestRegressionCheckEscapeLiteralQuotedNoProxy(t *testing.T) {
	// 1. 纯逻辑边界验证
	for _, tc := range []struct {
		val  string
		want bool
	}{
		{`"*,127.0.0.1"`, true},
		{`'localhost,*'`, true},
		{`localhost,"*"`, true},
		{`" * , 127.0.0.1 "`, true},
		{`"localhost,127.0.0.1"`, false},
		{`'localhost,*.internal'`, false},
		{`""`, false},
	} {
		if got := isNoProxyWildcard(tc.val); got != tc.want {
			t.Fatalf("isNoProxyWildcard(%s) = %v, want %v", tc.val, got, tc.want)
		}
	}

	if runtime.GOOS != "windows" {
		return
	}

	// 2. 真实 Windows 进程验证字面量引号 NO_PROXY 逃逸检出
	root := t.TempDir()
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("AGY_LAUNCHER_TEST_STUB", "1")
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "local"))
	t.Setenv("APPDATA", filepath.Join(root, "roaming"))
	t.Setenv("USERPROFILE", filepath.Join(root, "home"))
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("PATH", filepath.Join(root, "empty_path"))

	cliExe := copyCurrentTestExe(t, filepath.Join(root, "cli", cliExecutableName()))
	cfg := config.DefaultConfig()
	cfg.TargetOverrides = map[string]string{"agy": cliExe}

	startWithNoProxy := func(readyName, noProxyVal string) *exec.Cmd {
		readyPath := filepath.Join(root, readyName)
		cmd := exec.Command(cliExe, "--ready-file", readyPath, "--sleep", "15s")
		cmd.Env = append(stripProxyEnv(os.Environ()), "HTTP_PROXY=http://127.0.0.1:18080", "NO_PROXY="+noProxyVal)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		})
		waitFileJSON(t, readyPath, 5*time.Second)
		return cmd
	}

	cmdDoubleQuoted := startWithNoProxy("q_double.json", `"*,127.0.0.1"`)
	cmdSingleQuoted := startWithNoProxy("q_single.json", `'localhost,*'`)
	cmdSafeQuoted := startWithNoProxy("q_safe.json", `"localhost,127.0.0.1"`)

	escRes, err := CheckEscape(context.Background(), cfg, detector.DetectOptions{NoRegistry: true})
	if err != nil {
		t.Fatalf("CheckEscape failed: %v", err)
	}
	escaped := make(map[int]bool, len(escRes.EscapedProcesses))
	for _, p := range escRes.EscapedProcesses {
		escaped[p.PID] = true
	}
	if !escaped[cmdDoubleQuoted.Process.Pid] {
		t.Fatalf(`NO_PROXY="*,127.0.0.1" PID %d missed by CheckEscape`, cmdDoubleQuoted.Process.Pid)
	}
	if !escaped[cmdSingleQuoted.Process.Pid] {
		t.Fatalf(`NO_PROXY='localhost,*' PID %d missed by CheckEscape`, cmdSingleQuoted.Process.Pid)
	}
	if escaped[cmdSafeQuoted.Process.Pid] {
		t.Fatalf(`NO_PROXY="localhost,127.0.0.1" PID %d falsely flagged as escaped`, cmdSafeQuoted.Process.Pid)
	}
}

func TestRegressionConcurrentLaunchTargetIDEHardlinkNoFallback(t *testing.T) {
	const workers = 16

	// 1. 直接并发测试 syncExecutableLinkOrCopy 16 goroutine 同盘符硬链接零退化
	directRoot := t.TempDir()
	directSrc := filepath.Join(directRoot, "src", "agy.exe")
	directDst := filepath.Join(directRoot, "dst", "agy.exe")
	if err := os.MkdirAll(filepath.Dir(directSrc), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(directSrc, []byte("MZ-hardlink-concurrent-test-payload"), 0o755); err != nil {
		t.Fatal(err)
	}

	var directWG sync.WaitGroup
	directErrs := make([]error, workers)
	directGate := make(chan struct{})
	for i := 0; i < workers; i++ {
		directWG.Add(1)
		go func(idx int) {
			defer directWG.Done()
			<-directGate
			directErrs[idx] = syncExecutableLinkOrCopy(directSrc, directDst)
		}(i)
	}
	close(directGate)
	directWG.Wait()

	for i, err := range directErrs {
		if err != nil {
			t.Fatalf("concurrent syncExecutableLinkOrCopy[%d] failed: %v", i, err)
		}
	}
	dSrcInfo, err := os.Stat(directSrc)
	if err != nil {
		t.Fatal(err)
	}
	dDstInfo, err := os.Stat(directDst)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(dSrcInfo, dDstInfo) {
		t.Fatalf("concurrent syncExecutableLinkOrCopy degraded to non-hardlink copy (os.SameFile=false)")
	}
	dEntries, _ := os.ReadDir(filepath.Dir(directDst))
	for _, e := range dEntries {
		if strings.HasPrefix(e.Name(), ".agy-") || strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file after concurrent syncExecutableLinkOrCopy: %s", e.Name())
		}
	}

	// 2. 16 goroutine 并发对同一 custom Profile 调用 LaunchTarget(TargetIDE)
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	hostHome := filepath.Join(root, "host_home")
	_ = os.MkdirAll(filepath.Join(hostHome, ".antigravity-ide", "extensions"), 0o755)

	t.Setenv(config.ConfigDirEnvVar, cfgDir)
	t.Setenv("USERPROFILE", hostHome)
	t.Setenv("HOME", hostHome)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("AGY_LAUNCHER_TEST_STUB", "1")

	ideExe := copyCurrentTestExe(t, filepath.Join(root, "local", "Programs", "Antigravity IDE", testIDEExeName()))
	cliExe := copyCurrentTestExe(t, filepath.Join(root, "cli", cliExecutableName()))

	if _, err := CreateProfile(cfgDir, Profile{
		ID:           "concurrent-ide",
		Name:         "并发硬链接测试",
		UpstreamMode: UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type: "http",
			Host: "127.0.0.1",
			Port: 19993,
		},
	}); err != nil {
		t.Fatal(err)
	}

	targetIDE := detector.TargetStatus{
		ID:             detector.TargetIDE,
		Installed:      true,
		ExecutablePath: ideExe,
	}
	cfg := config.DefaultConfig()

	var wg sync.WaitGroup
	results := make([]*LaunchResult, workers)
	errs := make([]error, workers)
	gate := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-gate
			opts := DefaultLaunchOptions()
			opts.ConfigDir = cfgDir
			opts.ProfileID = "concurrent-ide"
			opts.HostHomeDir = hostHome
			opts.HostCLIPath = cliExe
			opts.ExtraArgs = []string{"--sleep", "200ms"}
			results[idx], errs[idx] = LaunchTarget(context.Background(), targetIDE, cfg, opts)
		}(i)
	}
	close(gate)
	wg.Wait()

	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for _, r := range results {
			if r != nil {
				_ = r.Close(stopCtx)
				killPID(r.PID)
			}
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			anyAlive := false
			for _, r := range results {
				if r != nil && r.PID > 0 && isPIDAlive(r.PID) {
					anyAlive = true
					break
				}
			}
			if !anyAlive {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
	})

	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent LaunchTarget[%d] failed: %v", i, err)
		}
	}

	dirs, err := ResolveProfileDirs(cfgDir, "concurrent-ide")
	if err != nil {
		t.Fatal(err)
	}
	dstCLI := filepath.Join(dirs.Home, ".gemini", "bin", cliExecutableName())
	srcInfo, err := os.Stat(cliExe)
	if err != nil {
		t.Fatal(err)
	}
	dstInfo, err := os.Stat(dstCLI)
	if err != nil {
		t.Fatalf("expected prelinked agy.exe at %s: %v", dstCLI, err)
	}
	if !os.SameFile(srcInfo, dstInfo) {
		t.Fatalf("concurrent LaunchTarget(TargetIDE) degraded hardlink to copy: os.SameFile(%s, %s)=false", cliExe, dstCLI)
	}
	binEntries, err := os.ReadDir(filepath.Dir(dstCLI))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range binEntries {
		if strings.HasPrefix(e.Name(), ".agy-") || strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file in profile bin dir: %s", e.Name())
		}
	}
}

func TestClassifyProfilesRuntime_NoPrefixCollisionAndCLIDetection(t *testing.T) {
	if runtime.GOOS != "windows" {
		return
	}
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	t.Setenv(config.ConfigDirEnvVar, cfgDir)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("AGY_LAUNCHER_TEST_STUB", "1")
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "local"))
	t.Setenv("APPDATA", filepath.Join(root, "roaming"))
	t.Setenv("USERPROFILE", filepath.Join(root, "home"))
	t.Setenv("PATH", filepath.Join(root, "empty_path"))

	p1, err := CreateProfile(cfgDir, Profile{ID: "p1", Name: "P1"})
	if err != nil {
		t.Fatal(err)
	}
	p10, err := CreateProfile(cfgDir, Profile{ID: "p10", Name: "P10"})
	if err != nil {
		t.Fatal(err)
	}

	ideExe := copyCurrentTestExe(t, filepath.Join(root, "local", "Programs", "Antigravity IDE", "Antigravity IDE.exe"))
	cliExe := copyCurrentTestExe(t, filepath.Join(root, "cli", "agy.exe"))

	// 启动 p10 的 IDE + p1 的 CLI
	readyIDE := filepath.Join(root, "p10_ide.json")
	lrIDE, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID:             detector.TargetIDE,
		Installed:      true,
		ExecutablePath: ideExe,
	}, config.DefaultConfig(), LaunchOptions{
		ProxyAddr: "127.0.0.1:18080",
		CDPPort:   -1,
		ProfileID: "p10",
		ConfigDir: cfgDir,
		ExtraArgs: []string{"--ready-file", readyIDE, "--sleep", "15s"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer killPID(lrIDE.PID)

	readyCLI := filepath.Join(root, "p1_cli.json")
	lrCLI, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID:             detector.TargetCLI,
		Installed:      true,
		ExecutablePath: cliExe,
	}, config.DefaultConfig(), LaunchOptions{
		ProxyAddr: "127.0.0.1:18080",
		ProfileID: "p1",
		ConfigDir: cfgDir,
		ExtraArgs: []string{"--ready-file", readyCLI, "--sleep", "15s"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer killPID(lrCLI.PID)

	waitFileJSON(t, readyIDE, 5*time.Second)
	waitFileJSON(t, readyCLI, 5*time.Second)

	cfg := config.DefaultConfig()
	cfg.TargetOverrides = map[string]string{
		"antigravity_ide": ideExe,
		"agy":             cliExe,
	}
	targets, err := detector.DetectAll(context.Background(), cfg, detector.DetectOptions{NoRegistry: true})
	if err != nil {
		t.Fatal(err)
	}
	rt := ClassifyProfilesRuntime(cfgDir, []Profile{*p1, *p10}, targets)

	rt1 := rt["p1"]
	if !rt1.CLIRunning || rt1.CLIPID != lrCLI.PID || rt1.IDERunning || rt1.DesktopRunning || rt1.RunningCount != 1 {
		t.Fatalf("unexpected runtime for p1 (expected only CLI PID %d, no IDE collision from p10): %+v", lrCLI.PID, rt1)
	}
	rt10 := rt["p10"]
	if !rt10.IDERunning || rt10.IDEPID != lrIDE.PID || rt10.CLIRunning || rt10.DesktopRunning || rt10.RunningCount != 1 {
		t.Fatalf("unexpected runtime for p10 (expected only IDE PID %d): %+v", lrIDE.PID, rt10)
	}
}

func TestLaunchTarget_OnStartedFiresBeforeWaitAndNotOnStartError(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	t.Setenv(config.ConfigDirEnvVar, cfgDir)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("AGY_LAUNCHER_TEST_STUB", "1")
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "local"))
	t.Setenv("APPDATA", filepath.Join(root, "roaming"))
	t.Setenv("USERPROFILE", filepath.Join(root, "home"))
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("PATH", filepath.Join(root, "empty_path"))

	cliExe := copyCurrentTestExe(t, filepath.Join(root, "cli", cliExecutableName()))
	readyFile := filepath.Join(root, "started_ready.json")

	startedCh := make(chan int, 1)
	launchDone := make(chan error, 1)
	go func() {
		_, err := LaunchTarget(context.Background(), detector.TargetStatus{
			ID:             detector.TargetCLI,
			Installed:      true,
			ExecutablePath: cliExe,
		}, config.DefaultConfig(), LaunchOptions{
			ProxyAddr:  "127.0.0.1:18080",
			CDPPort:    -1,
			Wait:       true,
			NoRegistry: true,
			ConfigDir:  cfgDir,
			ExtraArgs:  []string{"--ready-file", readyFile, "--sleep", "400ms"},
			OnStarted: func(pid int) {
				startedCh <- pid
			},
		})
		launchDone <- err
	}()

	var gotPID int
	select {
	case gotPID = <-startedCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for OnStarted callback")
	}
	if gotPID <= 0 {
		t.Fatalf("expected positive PID in OnStarted, got %d", gotPID)
	}
	// OnStarted 触发瞬间，Wait 必须尚未返回
	select {
	case err := <-launchDone:
		t.Fatalf("LaunchTarget Wait returned before OnStarted handoff finished (err=%v)", err)
	default:
	}

	select {
	case err := <-launchDone:
		if err != nil {
			t.Fatalf("LaunchTarget Wait failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for LaunchTarget Wait completion")
	}

	// 启动失败场景（坏二进制文件）：OnStarted 绝不能触发
	badFile := filepath.Join(root, "cli", "broken_"+cliExecutableName())
	_ = os.WriteFile(badFile, []byte("not-a-valid-binary"), 0o600)
	var calledOnErr bool
	_, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID:             detector.TargetCLI,
		Installed:      true,
		ExecutablePath: badFile,
	}, config.DefaultConfig(), LaunchOptions{
		ProxyAddr:  "127.0.0.1:18080",
		CDPPort:    -1,
		Wait:       true,
		NoRegistry: true,
		ConfigDir:  cfgDir,
		OnStarted: func(int) {
			calledOnErr = true
		},
	})
	if err == nil {
		t.Fatalf("expected error launching non-executable file")
	}
	if calledOnErr {
		t.Fatalf("OnStarted must not fire when cmd.Start fails")
	}
}

func TestLaunchTarget_NoRegistryPassthrough(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	hostHome := filepath.Join(root, "host_home")
	_ = os.MkdirAll(hostHome, 0o755)

	// 故意不设置 AGY_PROXY_NO_REGISTRY 环境变量，验证 opts.NoRegistry=true 自身独立生效
	t.Setenv(config.ConfigDirEnvVar, cfgDir)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "")
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "local"))
	t.Setenv("APPDATA", filepath.Join(root, "roaming"))
	t.Setenv("USERPROFILE", hostHome)
	t.Setenv("HOME", hostHome)
	t.Setenv("PATH", filepath.Join(root, "empty_path"))

	if _, err := CreateProfile(cfgDir, Profile{ID: "p-noreg", Name: "无注册表透传"}); err != nil {
		t.Fatal(err)
	}
	ideExe := copyCurrentTestExe(t, filepath.Join(root, "local", "Programs", "Antigravity IDE", testIDEExeName()))
	lr, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID:             detector.TargetIDE,
		Installed:      true,
		ExecutablePath: ideExe,
	}, config.DefaultConfig(), LaunchOptions{
		ProxyAddr:   "127.0.0.1:18080",
		CDPPort:     -1,
		DryRun:      true,
		NoRegistry:  true,
		ProfileID:   "p-noreg",
		ConfigDir:   cfgDir,
		HostHomeDir: hostHome,
	})
	if err != nil {
		t.Fatalf("LaunchTarget DryRun with NoRegistry=true failed: %v", err)
	}
	if len(lr.Warnings) == 0 {
		t.Fatalf("expected missing host CLI warning when NoRegistry=true in isolated env, got warnings=%v", lr.Warnings)
	}
	if got := resolveHostCLIExecutable(context.Background(), config.DefaultConfig(), "", true); got != "" {
		t.Fatalf("expected resolveHostCLIExecutable with noRegistry=true in empty env to return empty, got %q", got)
	}
}

func TestListProfiles_DoesNotBlockWritersDuringRuntimeProbe(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	t.Setenv(config.ConfigDirEnvVar, cfgDir)

	// 分配一个已关闭端口写入 runtime.json，使 LoadActiveRuntimeState 触发 TCP 验活探测
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()

	if _, err := CreateProfile(cfgDir, Profile{ID: "probe-p1", Name: "Probe1"}); err != nil {
		t.Fatal(err)
	}
	if err := SaveRuntimeState(cfgDir, &RuntimeState{
		PID:        os.Getpid(),
		ListenAddr: deadAddr,
		ProfileListeners: map[string]string{
			"probe-p1": deadAddr,
		},
	}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if _, lErr := ListProfiles(cfgDir); lErr != nil {
					errs <- lErr
					return
				}
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("probe-w-%d", idx)
			if _, cErr := CreateProfile(cfgDir, Profile{ID: id, Name: id}); cErr != nil {
				errs <- cErr
				return
			}
			if _, uErr := UpdateProfile(cfgDir, Profile{ID: id, Name: id + "-updated"}); uErr != nil {
				errs <- uErr
				return
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent ListProfiles/Create/Update error: %v", e)
	}
}
