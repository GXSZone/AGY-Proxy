package launcher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/detector"
	"github.com/agy-proxy/agy-proxy/internal/proxy"
)

type stubReport struct {
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
	HTTPGet string            `json:"http_get,omitempty"`
	HTTPRes string            `json:"http_res,omitempty"`
	HTTPErr string            `json:"http_err,omitempty"`
}

func TestMain(m *testing.M) {
	if os.Getenv("AGY_LAUNCHER_TEST_STUB") == "1" {
		os.Exit(runTestStub(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func runTestStub(args []string) int {
	var reportFile, readyFile, httpGet string
	var sleepDur time.Duration
	exitCode := 0
	var echoArgs []string

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--report-file":
			if i+1 < len(args) {
				reportFile = args[i+1]
				i++
			}
		case "--ready-file":
			if i+1 < len(args) {
				readyFile = args[i+1]
				i++
			}
		case "--sleep":
			if i+1 < len(args) {
				sleepDur, _ = time.ParseDuration(args[i+1])
				i++
			}
		case "--exit-code":
			if i+1 < len(args) {
				exitCode, _ = strconv.Atoi(args[i+1])
				i++
			}
		case "--http-get":
			if i+1 < len(args) {
				httpGet = args[i+1]
				i++
			}
		case "--echo":
			echoArgs = append(echoArgs, args[i+1:]...)
			i = len(args)
		}
	}

	envMap := make(map[string]string)
	for _, e := range os.Environ() {
		if eq := strings.IndexByte(e, '='); eq > 0 {
			envMap[e[:eq]] = e[eq+1:]
		}
	}

	rep := stubReport{
		Args:    append([]string(nil), args...),
		Env:     envMap,
		HTTPGet: httpGet,
	}

	if httpGet != "" {
		client := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
			},
		}
		resp, err := client.Get(httpGet)
		if err != nil {
			rep.HTTPErr = err.Error()
			if exitCode == 0 {
				exitCode = 1
			}
		} else {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			rep.HTTPRes = fmt.Sprintf("%d:%s", resp.StatusCode, string(body))
			if resp.StatusCode >= 500 && exitCode == 0 {
				exitCode = 1
			}
		}
	}

	if reportFile != "" {
		raw, _ := json.MarshalIndent(rep, "", "  ")
		_ = os.MkdirAll(filepath.Dir(reportFile), 0o755)
		_ = os.WriteFile(reportFile, raw, 0o644)
	}
	if readyFile != "" {
		raw, _ := json.Marshal(map[string]any{"pid": os.Getpid()})
		_ = os.MkdirAll(filepath.Dir(readyFile), 0o755)
		_ = os.WriteFile(readyFile, raw, 0o644)
	}
	if len(echoArgs) > 0 {
		fmt.Println(strings.Join(echoArgs, "|"))
	}
	if sleepDur > 0 {
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		select {
		case s := <-sigCh:
			fmt.Fprintf(os.Stderr, "STUB_SIGNAL:%v\n", s)
			return 143
		case <-time.After(sleepDur):
			fmt.Fprintf(os.Stderr, "STUB_SLEEP_DONE:%s\n", sleepDur)
		}
	}
	return exitCode
}

func testDesktopExeName() string {
	if runtime.GOOS == "windows" {
		return "Antigravity.exe"
	}
	return "Antigravity"
}

func testIDEExeName() string {
	if runtime.GOOS == "windows" {
		return "Antigravity IDE.exe"
	}
	return "antigravity-ide"
}

func copyCurrentTestExe(t *testing.T, dst string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	if err := copyFileAtomicWithSHA256(self, dst); err != nil {
		t.Fatalf("copy stub exe to %s: %v", dst, err)
	}
	return dst
}

func waitFileJSON(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if st, err := os.Stat(path); err == nil && st.Size() > 0 {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", path)
}

func killPID(pid int) {
	if pid <= 0 {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		func() {
			defer p.Release()
			_ = p.Kill()
		}()
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && isPIDAlive(pid) {
		time.Sleep(25 * time.Millisecond)
	}
}

func TestProfileCRUDValidationRedactionAndActiveDelete(t *testing.T) {
	cfgDir := filepath.Join(t.TempDir(), "cfg")
	t.Setenv(config.ConfigDirEnvVar, cfgDir)

	invalidIDs := []string{
		"",
		"../escape",
		"a/b",
		`a\b`,
		"bad id",
		"id$1",
		"..",
		strings.Repeat("x", 65),
	}
	for _, id := range invalidIDs {
		if _, err := CreateProfile(cfgDir, Profile{ID: id, Name: "bad"}); !errors.Is(err, ErrInvalidProfileID) {
			t.Fatalf("expected ErrInvalidProfileID for %q, got %v", id, err)
		}
	}

	valid64 := "a_b-1" + strings.Repeat("z", 64-len("a_b-1"))
	created64, err := CreateProfile(cfgDir, Profile{ID: valid64, Name: "boundary"})
	if err != nil {
		t.Fatalf("CreateProfile 64-char failed: %v", err)
	}
	for _, sub := range []string{"home", "roaming", "local", "config", "data", "cache", "ide-data", "desktop-data"} {
		subPath := filepath.Join(created64.RootDir, sub)
		if st, err := os.Stat(subPath); err != nil || !st.IsDir() {
			t.Fatalf("missing profile subdir %s: err=%v", subPath, err)
		}
	}
	if err := DeleteProfile(context.Background(), cfgDir, valid64); err != nil {
		t.Fatalf("DeleteProfile 64-char failed: %v", err)
	}

	// 测试 custom upstream 密码保留与脱敏
	customProf, err := CreateProfile(cfgDir, Profile{
		ID:           "work-acct",
		Name:         "工作账号",
		Note:         "keep-note",
		UpstreamMode: UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type:     "http",
			Host:     "127.0.0.1",
			Port:     18888,
			Username: "u1",
			Password: "secret-password",
		},
		InheritGitSSH:       true,
		LocalizationEnabled: true,
	})
	if err != nil {
		t.Fatalf("CreateProfile custom failed: %v", err)
	}
	if customProf.CustomUpstream.PasswordSet {
		t.Fatalf("stored profile should not persist PasswordSet=true")
	}

	// 重复 ID 不可覆盖
	if _, err := CreateProfile(cfgDir, Profile{ID: "work-acct", Name: "overwrite"}); !errors.Is(err, ErrProfileExists) {
		t.Fatalf("expected ErrProfileExists, got %v", err)
	}

	// 脱敏视图不暴露 Password
	redacted := customProf.Redacted()
	if redacted.CustomUpstream.Password != "" || !redacted.CustomUpstream.PasswordSet {
		t.Fatalf("Redacted mismatch: %+v", redacted.CustomUpstream)
	}

	// UpdateProfile 传入 password=="" 且 password_set==true 时保留原密码
	updated, err := UpdateProfile(cfgDir, Profile{
		ID:           "work-acct",
		Name:         "工作账号2",
		UpstreamMode: UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type:        "http",
			Host:        "127.0.0.1",
			Port:        18889,
			Username:    "u1",
			Password:    "",
			PasswordSet: true,
		},
	})
	if err != nil {
		t.Fatalf("UpdateProfile failed: %v", err)
	}
	if updated.CustomUpstream.Password != "secret-password" || updated.CustomUpstream.Port != 18889 {
		t.Fatalf("UpdateProfile did not preserve password: %+v", updated.CustomUpstream)
	}

	// 不存在 ID 报错
	if _, err := GetProfile(cfgDir, "missing"); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("expected ErrProfileNotFound, got %v", err)
	}
	if err := DeleteProfile(context.Background(), cfgDir, "missing"); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("expected ErrProfileNotFound on delete, got %v", err)
	}

	// 活跃进程占用时拒绝删除，停止后成功删除且不触碰宿主 .gemini
	sandboxRoot := t.TempDir()
	hostHome := filepath.Join(sandboxRoot, "host_home")
	hostToken := filepath.Join(hostHome, ".gemini", "jetski-standalone-oauth-token")
	if err := os.MkdirAll(filepath.Dir(hostToken), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostToken, []byte("host-sentinel"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("USERPROFILE", hostHome)
	t.Setenv("HOME", hostHome)
	t.Setenv("LOCALAPPDATA", filepath.Join(sandboxRoot, "local"))
	t.Setenv("APPDATA", filepath.Join(sandboxRoot, "roaming"))
	t.Setenv("PATH", filepath.Join(sandboxRoot, "empty_path"))
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("AGY_LAUNCHER_TEST_STUB", "1")

	deskExe := copyCurrentTestExe(t, filepath.Join(sandboxRoot, "local", "Programs", "antigravity", testDesktopExeName()))
	activeCfg := config.DefaultConfig()
	activeCfg.TargetOverrides = map[string]string{
		string(detector.TargetDesktop): deskExe,
	}
	if err := config.Save(filepath.Join(cfgDir, config.ConfigFileName), activeCfg); err != nil {
		t.Fatalf("save activeCfg failed: %v", err)
	}
	readyFile := filepath.Join(sandboxRoot, "desk_ready.json")
	var stubOut bytes.Buffer
	lr, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID:             detector.TargetDesktop,
		Installed:      true,
		ExecutablePath: deskExe,
	}, config.DefaultConfig(), LaunchOptions{
		ProxyAddr:   "127.0.0.1:18080",
		CDPPort:     -1,
		ProfileID:   "work-acct",
		ConfigDir:   cfgDir,
		HostHomeDir: hostHome,
		ExtraArgs:   []string{"--ready-file", readyFile, "--sleep", "10s"},
		Stdout:      &stubOut,
		Stderr:      &stubOut,
	})
	if err != nil {
		t.Fatalf("LaunchTarget active desktop failed: %v", err)
	}
	t0 := time.Now()
	waitFileJSON(t, readyFile, 5*time.Second)
	tReady := time.Since(t0)
	readyRaw, _ := os.ReadFile(readyFile)
	aliveBefore := isPIDAlive(lr.PID)
	psBefore, _ := exec.Command("ps", "-ww", "-p", strconv.Itoa(lr.PID), "-o", "pid=,ppid=,stat=,comm=,args=").CombinedOutput()
	time.Sleep(150 * time.Millisecond)
	aliveAfter150ms := isPIDAlive(lr.PID)
	ps150, _ := exec.Command("ps", "-ww", "-p", strconv.Itoa(lr.PID), "-o", "pid=,ppid=,stat=,comm=,args=").CombinedOutput()
	targetsBefore, _ := detector.DetectAll(context.Background(), activeCfg, detector.DetectOptions{NoRegistry: true})

	tDel0 := time.Now()
	delErr := DeleteProfile(context.Background(), cfgDir, "work-acct")
	tDel := time.Since(tDel0)
	if !errors.Is(delErr, ErrProfileActive) {
		diagTargets, diagErr := detector.DetectAll(context.Background(), activeCfg, detector.DetectOptions{})
		psComm, _ := exec.Command("ps", "-ww", "-p", strconv.Itoa(lr.PID), "-o", "pid=,ppid=,comm=").CombinedOutput()
		psArgs, _ := exec.Command("ps", "-ww", "-p", strconv.Itoa(lr.PID), "-o", "pid=,args=").CombinedOutput()
		csOut, _ := exec.Command("codesign", "-dv", deskExe).CombinedOutput()
		killPID(lr.PID)
		t.Fatalf("expected ErrProfileActive while running, got %v (pid=%d tReady=%s tDel=%s aliveBefore=%v alive150ms=%v aliveAfter=%v psBefore=%q ps150=%q ready=%q out=%q targetsBefore=%+v diagErr=%v targets=%+v psComm=%q psArgs=%q codesign=%q)",
			delErr, lr.PID, tReady, tDel, aliveBefore, aliveAfter150ms, isPIDAlive(lr.PID), string(psBefore), string(ps150), string(readyRaw), stubOut.String(), targetsBefore, diagErr, diagTargets, string(psComm), string(psArgs), string(csOut))
	}
	killPID(lr.PID)
	// 等待进程在 Windows 进程表中彻底退出
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && isPIDAlive(lr.PID) {
		time.Sleep(50 * time.Millisecond)
	}

	if err := DeleteProfile(context.Background(), cfgDir, "work-acct"); err != nil {
		t.Fatalf("DeleteProfile after stop failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "profiles", "work-acct")); !os.IsNotExist(err) {
		t.Fatalf("expected profile dir removed, stat err=%v", err)
	}
	hostAfter, err := os.ReadFile(hostToken)
	if err != nil || string(hostAfter) != "host-sentinel" {
		t.Fatalf("host token mutated: %q err=%v", string(hostAfter), err)
	}
}

func TestRuntimeStateLifecycle(t *testing.T) {
	cfgDir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	st := &RuntimeState{
		PID:        os.Getpid(),
		ListenAddr: ln.Addr().String(),
		WebUIAddr:  "127.0.0.1:18888",
		ProfileListeners: map[string]string{
			"p1": ln.Addr().String(),
		},
	}
	if err := SaveRuntimeState(cfgDir, st); err != nil {
		t.Fatalf("SaveRuntimeState: %v", err)
	}
	active, err := LoadActiveRuntimeState(cfgDir)
	if err != nil || active == nil || active.ListenAddr != ln.Addr().String() {
		t.Fatalf("LoadActiveRuntimeState mismatch: active=%+v err=%v", active, err)
	}

	_ = ln.Close()
	inactive, err := LoadActiveRuntimeState(cfgDir)
	if err != nil || inactive != nil {
		t.Fatalf("expected nil when listen port closed, got active=%+v err=%v", inactive, err)
	}

	if err := ClearRuntimeState(cfgDir); err != nil {
		t.Fatalf("ClearRuntimeState: %v", err)
	}
	if _, err := os.Stat(RuntimePath(cfgDir)); !os.IsNotExist(err) {
		t.Fatalf("expected runtime.json removed")
	}
}

func TestLaunchTargetDryRunWaitEnvAndProfileCustomUpstream(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	hostHome := filepath.Join(root, "host_home")
	if err := os.MkdirAll(filepath.Join(hostHome, ".antigravity-ide", "extensions"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostHome, ".gitconfig"), []byte("[user]\n\tname = Demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostHome, ".antigravity-ide", "argv.json"), []byte(`{"locale":"zh-cn"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv(config.ConfigDirEnvVar, cfgDir)
	t.Setenv("USERPROFILE", hostHome)
	t.Setenv("HOME", hostHome)
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "local"))
	t.Setenv("APPDATA", filepath.Join(root, "roaming"))
	t.Setenv("PATH", filepath.Join(root, "empty_path"))
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("AGY_LAUNCHER_TEST_STUB", "1")

	cliExe := copyCurrentTestExe(t, filepath.Join(root, "cli", cliExecutableName()))
	_ = os.WriteFile(filepath.Join(root, "cli", "agy.version.json"), []byte(`{"version":"1.2.3"}`), 0o644)
	ideExe := copyCurrentTestExe(t, filepath.Join(root, "ide", testIDEExeName()))

	// 1. DryRun 校验
	cfg := config.DefaultConfig()
	cfg.Upstream = config.UpstreamConfig{
		Type:     "http",
		Host:     "127.0.0.1",
		Port:     19999,
		Username: "secret-up-user",
		Password: "secret-up-password",
	}
	dryOpts := DefaultLaunchOptions()
	dryOpts.ProxyAddr = "127.0.0.1:18080"
	dryOpts.CDPPort = 0
	dryOpts.DryRun = true
	dryOpts.ExtraArgs = []string{"--msg", "hello world", "a&b"}

	dryRes, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID:             detector.TargetDesktop,
		Installed:      true,
		ExecutablePath: ideExe,
	}, cfg, dryOpts)
	if err != nil {
		t.Fatalf("DryRun failed: %v", err)
	}
	if dryRes.PID != 0 || !dryRes.SystemProxyUntouched {
		t.Fatalf("DryRun unexpected result: %+v", dryRes)
	}
	for _, wantKey := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "NODE_USE_ENV_PROXY"} {
		found := false
		for _, k := range dryRes.InjectedEnvKeys {
			if k == wantKey {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("DryRun InjectedEnvKeys missing %s: %v", wantKey, dryRes.InjectedEnvKeys)
		}
	}
	argsJoined := strings.Join(dryRes.Args, "\n")
	if !strings.Contains(argsJoined, "--proxy-server=http://127.0.0.1:18080") ||
		!strings.Contains(argsJoined, "--remote-debugging-port=0") ||
		!strings.Contains(argsJoined, "a&b") {
		t.Fatalf("DryRun args mismatch: %v", dryRes.Args)
	}

	// 2. 无效代理地址与缺失目标报错
	if _, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID: detector.TargetCLI, Installed: true, ExecutablePath: cliExe,
	}, cfg, LaunchOptions{ProxyAddr: "not_a_host_port"}); err == nil {
		t.Fatalf("expected invalid proxy addr error")
	}
	if _, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID: detector.TargetCLI, Installed: false,
	}, cfg, LaunchOptions{ProxyAddr: "127.0.0.1:18080"}); err == nil {
		t.Fatalf("expected uninstalled target error")
	}

	// 3. Wait 传播退出码 42
	waitOpts := DefaultLaunchOptions()
	waitOpts.ProxyAddr = "127.0.0.1:18080"
	waitOpts.Wait = true
	waitOpts.ExtraArgs = []string{"--exit-code", "42"}
	waitRes, waitErr := LaunchTarget(context.Background(), detector.TargetStatus{
		ID: detector.TargetCLI, Installed: true, ExecutablePath: cliExe,
	}, cfg, waitOpts)
	if waitErr == nil || waitRes.ExitCode != 42 {
		t.Fatalf("expected exit code 42, got res=%+v err=%v", waitRes, waitErr)
	}

	// 4. IDE Profile 预链接、Git/SSH 继承、缺失宿主 agy.exe 降级提示
	if _, err := CreateProfile(cfgDir, Profile{
		ID:                  "ide-p1",
		Name:                "IDE 隔离",
		UpstreamMode:        UpstreamModeGlobal,
		InheritGitSSH:       true,
		LocalizationEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	repIDE := filepath.Join(root, "ide_rep.json")
	ideOpts := DefaultLaunchOptions()
	ideOpts.ProxyAddr = "127.0.0.1:18080"
	ideOpts.Wait = true
	ideOpts.ConfigDir = cfgDir
	ideOpts.ProfileID = "ide-p1"
	ideOpts.HostHomeDir = hostHome
	ideOpts.HostCLIPath = cliExe
	ideOpts.ExtraArgs = []string{"--report-file", repIDE}
	if _, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID: detector.TargetIDE, Installed: true, ExecutablePath: ideExe,
	}, cfg, ideOpts); err != nil {
		t.Fatalf("IDE Profile launch failed: %v", err)
	}

	prelinkedCLI := filepath.Join(cfgDir, "profiles", "ide-p1", "home", ".gemini", "bin", cliExecutableName())
	srcHash, _ := fileSHA256(cliExe)
	dstHash, err := fileSHA256(prelinkedCLI)
	if err != nil || srcHash != dstHash {
		t.Fatalf("prelinked %s hash mismatch: src=%s dst=%s err=%v", cliExecutableName(), srcHash, dstHash, err)
	}
	rawRep, err := os.ReadFile(repIDE)
	if err != nil {
		t.Fatal(err)
	}
	var rep stubReport
	if err := json.Unmarshal(rawRep, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Env["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"] != "1" ||
		!strings.EqualFold(rep.Env["GIT_CONFIG_GLOBAL"], filepath.Join(hostHome, ".gitconfig")) {
		t.Fatalf("profile env mismatch: %+v", rep.Env)
	}
	if strings.Contains(strings.Join(rawEnvList(rep.Env), "\n"), "secret-up-password") {
		t.Fatalf("upstream password leaked into target env!")
	}
	ideP1Dirs, _ := ResolveProfileDirs(cfgDir, "ide-p1")
	if !fileExistsSimple(filepath.Join(ideP1Dirs.IDEData, "User", "settings.json")) ||
		!fileExistsSimple(filepath.Join(profileIDEConfigDir(ideP1Dirs), "Antigravity IDE", "User", "settings.json")) ||
		!fileExistsSimple(filepath.Join(ideP1Dirs.Home, ".antigravity-ide", "argv.json")) {
		t.Fatalf("IDE profile synced config files missing")
	}

	// 宿主 agy 缺失时，不写出 0 字节残缺文件并记录含 agy 的告警
	if _, err := CreateProfile(cfgDir, Profile{ID: "ide-no-cli", Name: "无CLI"}); err != nil {
		t.Fatal(err)
	}
	noCLIOpts := DefaultLaunchOptions()
	noCLIOpts.ProxyAddr = "127.0.0.1:18080"
	noCLIOpts.DryRun = true
	noCLIOpts.ConfigDir = cfgDir
	noCLIOpts.ProfileID = "ide-no-cli"
	noCLIOpts.HostHomeDir = hostHome
	noCLIOpts.HostCLIPath = ""
	noCLIRes, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID: detector.TargetIDE, Installed: true, ExecutablePath: ideExe,
	}, cfg, noCLIOpts)
	if err != nil {
		t.Fatalf("launch IDE without host CLI failed: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(cfgDir, "profiles", "ide-no-cli", "home", ".gemini", "bin", cliExecutableName())); statErr == nil {
		t.Fatalf("must not create partial/empty %s when host CLI is missing", cliExecutableName())
	}
	if !strings.Contains(strings.ToLower(strings.Join(noCLIRes.Warnings, " ")), "agy") {
		t.Fatalf("expected warning mentioning agy when host CLI missing, got %v", noCLIRes.Warnings)
	}

	// 5. Custom Profile 专属上游网关分流（覆盖全局 --proxy-addr）
	mockTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok-from-target")
	}))
	defer mockTarget.Close()

	// 使用非回环域名触发 http.ProxyFromEnvironment 经专属网关 -> mockCustomProxy -> mockTarget，完整验证端到端专属通道
	var customProxyHit int
	mockCustomProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		customProxyHit++
		reqOut, _ := http.NewRequest(r.Method, mockTarget.URL+r.URL.RequestURI(), r.Body)
		resp, err := http.DefaultTransport.RoundTrip(reqOut)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer mockCustomProxy.Close()

	uCustom, _ := url.Parse(mockCustomProxy.URL)
	cHost, cPortStr, _ := net.SplitHostPort(uCustom.Host)
	cPort, _ := strconv.Atoi(cPortStr)

	if _, err := CreateProfile(cfgDir, Profile{
		ID:           "custom-p",
		Name:         "专属上游",
		UpstreamMode: UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type: "http",
			Host: cHost,
			Port: cPort,
		},
	}); err != nil {
		t.Fatal(err)
	}

	// 5a. 未传 ProxyAddr 且为 custom Profile 时：托管临时专属网关（不回退全局 cfg.ListenAddr），并在 --wait 后优雅关闭
	deadLn, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	cfgDeadListen := cfg.Clone()
	cfgDeadListen.ListenAddr = deadAddr

	repCustom := filepath.Join(root, "custom_rep.json")
	customOpts := DefaultLaunchOptions()
	customOpts.Wait = true
	customOpts.ConfigDir = cfgDir
	customOpts.ProfileID = "custom-p"
	customOpts.ExtraArgs = []string{"--report-file", repCustom, "--http-get", "http://mock-target.local/echo"}

	custRes, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID: detector.TargetCLI, Installed: true, ExecutablePath: cliExe,
	}, cfgDeadListen, customOpts)
	if err != nil {
		t.Fatalf("custom profile launch failed: %v", err)
	}
	if custRes.ProxyAddr == "" || custRes.ListenAddr == "" || custRes.ProxyAddr == deadAddr {
		t.Fatalf("custom profile unexpected gateway addr: proxy=%q listen=%q", custRes.ProxyAddr, custRes.ListenAddr)
	}
	if isTCPAlive(custRes.ListenAddr, 100*time.Millisecond) {
		t.Fatalf("expected temporary custom gateway %s stopped after --wait exit", custRes.ListenAddr)
	}
	rawCustomRep, _ := os.ReadFile(repCustom)
	var customStub stubReport
	_ = json.Unmarshal(rawCustomRep, &customStub)
	if customStub.Env["HTTP_PROXY"] != "http://"+custRes.ListenAddr {
		t.Fatalf("child env HTTP_PROXY=%q want http://%s", customStub.Env["HTTP_PROXY"], custRes.ListenAddr)
	}
	if customProxyHit != 1 || customStub.HTTPRes != "200:ok-from-target" {
		t.Fatalf("custom upstream traffic did not route via custom gateway: hit=%d res=%q err=%q",
			customProxyHit, customStub.HTTPRes, customStub.HTTPErr)
	}

	// 5b. 显式传入 ProxyAddr 时，始终作为最高优先级覆盖（即使 Profile 为 custom 模式）
	overrideOpts := DefaultLaunchOptions()
	overrideOpts.ProxyAddr = "127.0.0.1:18089"
	overrideOpts.DryRun = true
	overrideOpts.ConfigDir = cfgDir
	overrideOpts.ProfileID = "custom-p"
	overrideRes, err := LaunchTarget(context.Background(), detector.TargetStatus{
		ID: detector.TargetCLI, Installed: true, ExecutablePath: cliExe,
	}, cfgDeadListen, overrideOpts)
	if err != nil {
		t.Fatalf("explicit ProxyAddr override on custom profile failed: %v", err)
	}
	if overrideRes.ProxyAddr != "127.0.0.1:18089" || overrideRes.ListenAddr != "127.0.0.1:18089" {
		t.Fatalf("expected explicit ProxyAddr 127.0.0.1:18089 to take highest priority, got %+v", overrideRes)
	}
	_ = proxy.ErrGatewayAlreadyRunning
}

func rawEnvList(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}

func TestIDEProxySyncJSONCByteBackupAndRestore(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	appData := filepath.Join(root, "appdata")
	settingsPath := filepath.Join(appData, "Antigravity IDE", "User", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. 损坏的 JSONC 必须报错且原封不动保留原字节
	corrupt := []byte("{broken json // keep intact")
	if err := os.WriteFile(settingsPath, corrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncIDEProxyWithConfigDir(cfgDir, appData, "127.0.0.1:18081", true); err == nil {
		t.Fatalf("expected error on corrupt settings.json")
	}
	afterCorrupt, _ := os.ReadFile(settingsPath)
	if string(afterCorrupt) != string(corrupt) {
		t.Fatalf("corrupt settings.json overwritten: %q", string(afterCorrupt))
	}

	// 2. 合法 JSONC（含字符串内 //、注释、尾随逗号、原 http.proxySupport: off）逐字节备份与幂等重复启用
	origJSONC := []byte("// user comment\n{\n  \"editor.tabSize\": 2,\n  \"custom.url\": \"http://example.com/a/*b*/\",\n  \"http.proxySupport\": \"off\",\n}\n")
	if err := os.WriteFile(settingsPath, origJSONC, 0o644); err != nil {
		t.Fatal(err)
	}
	res1, err := SyncIDEProxyWithConfigDir(cfgDir, appData, "127.0.0.1:18081", true)
	if err != nil {
		t.Fatalf("SyncIDEProxy enable #1 failed: %v", err)
	}
	bak1, err := os.ReadFile(res1.BackupPath)
	if err != nil || string(bak1) != string(origJSONC) {
		t.Fatalf("backup is not exact byte-for-byte copy: got=%q want=%q err=%v", string(bak1), string(origJSONC), err)
	}

	// 重复 enable 到另一端口，首次备份绝不能被覆写
	res2, err := SyncIDEProxyWithConfigDir(cfgDir, appData, "127.0.0.1:18082", true)
	if err != nil {
		t.Fatalf("SyncIDEProxy enable #2 failed: %v", err)
	}
	bak2, _ := os.ReadFile(res2.BackupPath)
	if string(bak2) != string(origJSONC) {
		t.Fatalf("second enable overwrote original backup!")
	}

	// Disable 必须逐字节精确还原
	disRes, err := SyncIDEProxyWithConfigDir(cfgDir, appData, "", false)
	if err != nil || !disRes.Restored {
		t.Fatalf("SyncIDEProxy disable failed: res=%+v err=%v", disRes, err)
	}
	restoredBytes, _ := os.ReadFile(settingsPath)
	if string(restoredBytes) != string(origJSONC) {
		t.Fatalf("restore mismatch:\ngot:  %q\nwant: %q", string(restoredBytes), string(origJSONC))
	}

	// 3. 无备份清理模式：仅移除 proxy 键并保留其他键
	freshAppData := filepath.Join(root, "appdata2")
	freshSettings := filepath.Join(freshAppData, "Antigravity IDE", "User", "settings.json")
	_ = os.MkdirAll(filepath.Dir(freshSettings), 0o755)
	_ = os.WriteFile(freshSettings, []byte(`{"editor.tabSize": 4, "http.proxy": "http://127.0.0.1:1999", "http.proxySupport": "on"}`), 0o644)
	dis2, err := SyncIDEProxyWithConfigDir(cfgDir, freshAppData, "", false)
	if err != nil || !dis2.Restored {
		t.Fatalf("disable without backup failed: %v", err)
	}
	var m map[string]any
	raw2, _ := os.ReadFile(freshSettings)
	_ = json.Unmarshal(raw2, &m)
	if _, exists := m["http.proxy"]; exists {
		t.Fatalf("http.proxy still present: %v", m)
	}
	if fmt.Sprintf("%v", m["editor.tabSize"]) != "4" {
		t.Fatalf("other setting lost: %v", m)
	}
}

func TestCLIShimInstallExecSpaceChineseAndCheckEscape(t *testing.T) {
	root := t.TempDir()
	shimDir := filepath.Join(root, "shim")
	missingExe := filepath.Join(root, "missing", "agy.exe")

	// 1. 缺失 agy.exe 拒绝安装
	if _, err := EnsureCLIShim(shimDir, missingExe, "127.0.0.1:18080", nil); err == nil {
		t.Fatalf("expected error when agy.exe is missing")
	}

	// 2. shimDir 为普通文件报错
	notDir := filepath.Join(root, "not_a_dir")
	_ = os.WriteFile(notDir, []byte("x"), 0o644)
	cliExe := copyCurrentTestExe(t, filepath.Join(root, "工具 目录", cliExecutableName()))
	if _, err := EnsureCLIShim(notDir, cliExe, "127.0.0.1:18080", nil); err == nil {
		t.Fatalf("expected error when shimDir is regular file")
	}

	// 3. 含空格与中文路径的 agy.exe 安装并实际执行，验证特殊参数透传与 Env 注入
	res, err := EnsureCLIShim(shimDir, cliExe, "127.0.0.1:18080", []string{"internal.local"})
	if err != nil {
		t.Fatalf("EnsureCLIShim failed: %v", err)
	}

	if runtime.GOOS == "windows" {
		t.Setenv("AGY_LAUNCHER_TEST_STUB", "1")
		repFile := filepath.Join(root, "shim_exec_rep.json")
		// 模拟真实终端对含空格和 & 的参数加引号传入 cmd.exe /c ""shim" ... "hello world" "a&b""
		cmdLine := fmt.Sprintf(`cmd.exe /c ""%s" --report-file "%s" --echo "hello world" "a&b""`, res.ShimPath, repFile)
		cmd := exec.Command("cmd.exe")
		cmd.SysProcAttr = sysProcAttrWithCmdLine(cmdLine)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("execute agy.cmd failed: %v\noutput:\n%s", err, string(out))
		}
		rawRep, err := os.ReadFile(repFile)
		if err != nil {
			t.Fatalf("read shim rep: %v", err)
		}
		var sr stubReport
		if err := json.Unmarshal(rawRep, &sr); err != nil {
			t.Fatal(err)
		}
		if sr.Env["HTTP_PROXY"] != "http://127.0.0.1:18080" || sr.Env["NODE_USE_ENV_PROXY"] != "1" {
			t.Fatalf("shim env injection mismatch: %+v", sr.Env)
		}
		if !strings.Contains(sr.Env["NO_PROXY"], "internal.local") || !strings.Contains(sr.Env["NO_PROXY"], "127.0.0.1") {
			t.Fatalf("shim NO_PROXY mismatch: %q", sr.Env["NO_PROXY"])
		}
		argsStr := strings.Join(sr.Args, "|")
		if !strings.Contains(argsStr, "hello world") || !strings.Contains(argsStr, "a&b") {
			t.Fatalf("shim arg forwarding truncated: %v", sr.Args)
		}
	}

	// 4. 幂等移除
	if err := RemoveCLIShim(shimDir); err != nil {
		t.Fatalf("RemoveCLIShim #1: %v", err)
	}
	if err := RemoveCLIShim(shimDir); err != nil {
		t.Fatalf("RemoveCLIShim #2 idempotent: %v", err)
	}

	// 5. 多进程精确逃逸检测：带代理 agy vs 裸跑 agy vs NO_PROXY=* agy vs IDE --hub
	if runtime.GOOS == "windows" {
		t.Setenv("LOCALAPPDATA", filepath.Join(root, "local"))
		t.Setenv("APPDATA", filepath.Join(root, "roaming"))
		t.Setenv("USERPROFILE", filepath.Join(root, "home"))
		t.Setenv("PATH", filepath.Join(root, "empty_path"))
		t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
		t.Setenv("AGY_LAUNCHER_TEST_STUB", "1")

		ideExe := copyCurrentTestExe(t, filepath.Join(root, "ide_dir", "Antigravity IDE.exe"))
		cfg := config.DefaultConfig()
		cfg.TargetOverrides = map[string]string{
			"agy":             cliExe,
			"antigravity_ide": ideExe,
		}

		// 进程 A: 带代理运行
		rA := filepath.Join(root, "pA.json")
		cmdA := exec.Command(cliExe, "--ready-file", rA, "--sleep", "15s")
		cmdA.Env = append(os.Environ(), "HTTP_PROXY=http://127.0.0.1:18080", "HTTPS_PROXY=http://127.0.0.1:18080")
		if err := cmdA.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cmdA.Process.Kill(); _, _ = cmdA.Process.Wait() }()

		// 进程 B: 裸跑逃逸（确保剥离外层可能存在的代理 env）
		rB := filepath.Join(root, "pB.json")
		cmdB := exec.Command(cliExe, "--ready-file", rB, "--sleep", "15s")
		cmdB.Env = stripProxyEnv(os.Environ())
		if err := cmdB.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cmdB.Process.Kill(); _, _ = cmdB.Process.Wait() }()

		// 进程 C: 设置 NO_PROXY=* 屏蔽逃逸
		rC := filepath.Join(root, "pC.json")
		cmdC := exec.Command(cliExe, "--ready-file", rC, "--sleep", "15s")
		cmdC.Env = append(stripProxyEnv(os.Environ()), "HTTP_PROXY=http://127.0.0.1:18080", "NO_PROXY=*")
		if err := cmdC.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cmdC.Process.Kill(); _, _ = cmdC.Process.Wait() }()

		// 进程 D: IDE 子树下的 agy.exe --hub（不能误报进 CLI 逃逸）
		rD := filepath.Join(root, "pD.json")
		cmdD := exec.Command(cliExe, "--hub", "--ready-file", rD, "--sleep", "15s")
		cmdD.Env = stripProxyEnv(os.Environ())
		if err := cmdD.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cmdD.Process.Kill(); _, _ = cmdD.Process.Wait() }()

		waitFileJSON(t, rA, 5*time.Second)
		waitFileJSON(t, rB, 5*time.Second)
		waitFileJSON(t, rC, 5*time.Second)
		waitFileJSON(t, rD, 5*time.Second)

		escRes, err := CheckEscape(context.Background(), cfg, detector.DetectOptions{NoRegistry: true})
		if err != nil {
			t.Fatalf("CheckEscape failed: %v", err)
		}
		escapedMap := make(map[int]bool)
		for _, p := range escRes.EscapedProcesses {
			escapedMap[p.PID] = true
		}
		if escapedMap[cmdA.Process.Pid] {
			t.Fatalf("proxied agy PID %d must NOT be in EscapedProcesses", cmdA.Process.Pid)
		}
		if !escapedMap[cmdB.Process.Pid] {
			t.Fatalf("bare unproxied agy PID %d missing from EscapedProcesses: %+v", cmdB.Process.Pid, escRes.EscapedProcesses)
		}
		if !escapedMap[cmdC.Process.Pid] {
			t.Fatalf("NO_PROXY=* agy PID %d missing from EscapedProcesses: %+v", cmdC.Process.Pid, escRes.EscapedProcesses)
		}
		if escapedMap[cmdD.Process.Pid] {
			t.Fatalf("agy --hub PID %d must NOT be in EscapedProcesses", cmdD.Process.Pid)
		}
	}
}

func stripProxyEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		k := strings.ToUpper(entry[:eq])
		switch k {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
			continue
		}
		out = append(out, entry)
	}
	return out
}

func TestLauncherASTComplianceRedline(t *testing.T) {
	forbidden := []string{
		"accounts." + "google.com",
		"oauth2." + "googleapis.com",
		"generativelanguage." + "googleapis.com",
		"gemini:" + "antigravity",
		"Cred" + "ReadW",
		"Cred" + "WriteW",
		"Cred" + "Read",
		"Cred" + "Write",
		"Create" + "Certificate",
	}

	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return wErr
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		af, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		ast.Inspect(af, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.BasicLit:
				if node.Kind == token.STRING {
					if unq, err := strconv.Unquote(node.Value); err == nil {
						for _, f := range forbidden {
							if strings.Contains(strings.ToLower(unq), strings.ToLower(f)) {
								t.Errorf("AST compliance redline violated: %q in %s", f, path)
							}
						}
					}
				}
			case *ast.Ident:
				for _, f := range forbidden {
					if node.Name == f {
						t.Errorf("AST compliance redline ident %q in %s", f, path)
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = hex.EncodeToString
	_ = sha256.New
}

func TestProfileAuthMetaPreservationAndCredentialSync(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv(config.ConfigDirEnvVar, cfgDir)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")

	created, err := CreateProfile(cfgDir, Profile{
		ID:   "meta-test",
		Name: "原名称",
	})
	if err != nil {
		t.Fatalf("CreateProfile failed: %v", err)
	}
	if created.HasCredentials {
		t.Fatalf("new profile should not have credentials initially")
	}

	updatedMeta, err := UpdateProfileAuthMeta(cfgDir, "META-TEST", "alice@example.com", "oauth", "缺少 aicode", true)
	if err != nil {
		t.Fatalf("UpdateProfileAuthMeta failed: %v", err)
	}
	if updatedMeta.AccountEmail != "alice@example.com" || updatedMeta.AuthSource != "oauth" || !updatedMeta.HasCredentials || updatedMeta.ScopeWarning != "缺少 aicode" {
		t.Fatalf("unexpected updated meta: %+v", updatedMeta)
	}

	// 调用 UpdateProfile 仅改名，不得抹除认证元字段
	renamed, err := UpdateProfile(cfgDir, Profile{
		ID:           "meta-test",
		Name:         "新名称",
		UpstreamMode: UpstreamModeGlobal,
	})
	if err != nil {
		t.Fatalf("UpdateProfile failed: %v", err)
	}
	if renamed.Name != "新名称" || renamed.AccountEmail != "alice@example.com" || renamed.AuthSource != "oauth" || !renamed.HasCredentials || renamed.ScopeWarning != "缺少 aicode" {
		t.Fatalf("UpdateProfile clobbered auth metadata: %+v", renamed)
	}

	// 新建一个未标记 meta 的 profile，直接在其沙盒写入 jetski-standalone-oauth-token，ListProfiles 应动态校准 HasCredentials=true
	p2, err := CreateProfile(cfgDir, Profile{ID: "manual-login", Name: "手动登录"})
	if err != nil {
		t.Fatal(err)
	}
	gemDir := filepath.Join(p2.RootDir, "home", ".gemini")
	if err := os.MkdirAll(gemDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gemDir, "jetski-standalone-oauth-token"), []byte(`{"auth_method":"consumer"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	list, err := ListProfiles(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	var foundManual bool
	for _, p := range list {
		if p.ID == "manual-login" {
			foundManual = true
			if !p.HasCredentials {
				t.Fatalf("expected ListProfiles to detect sandbox token file and set HasCredentials=true")
			}
		}
	}
	if !foundManual {
		t.Fatalf("manual-login profile missing from list")
	}
}

func TestEnsureCLIShim_RejectsInjectionBypassHosts(t *testing.T) {
	root := t.TempDir()
	shimDir := filepath.Join(root, "shim")
	cliExe := copyCurrentTestExe(t, filepath.Join(root, cliExecutableName()))

	for _, bad := range []string{
		`foo"&echo INJECTED`,
		`evil|calc`,
		`%TEMP%`,
		"host with space",
		"host\nline",
	} {
		if _, err := EnsureCLIShim(shimDir, cliExe, "127.0.0.1:18080", []string{"localhost", bad}); err == nil {
			t.Fatalf("EnsureCLIShim must reject malicious bypass host %q", bad)
		}
	}
	// buildNoProxyValue 即使被直接调用也绝不输出包含元字符的条目
	sanitized := buildNoProxyValue([]string{`foo"&echo pwn`, "internal.local"})
	if strings.ContainsAny(sanitized, `"&|%`) || !strings.Contains(sanitized, "internal.local") {
		t.Fatalf("buildNoProxyValue leaked metacharacters: %q", sanitized)
	}
}

func TestUpdateProfile_DoesNotBackfillPasswordAcrossTypeOrHost(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv(config.ConfigDirEnvVar, cfgDir)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")

	_, err := CreateProfile(cfgDir, Profile{
		ID:           "r6-host-test",
		Name:         "跨主机密码隔离",
		UpstreamMode: UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type:     "http",
			Host:     "[::1]",
			Port:     18888,
			Username: "corp-u",
			Password: "corp-secret-password",
		},
	})
	if err != nil {
		t.Fatalf("CreateProfile failed: %v", err)
	}

	// 1. 同协议且规范化主机一致（[::1] 与 ::1）仅修改端口时，保留原密码
	sameHostUpdated, err := UpdateProfile(cfgDir, Profile{
		ID:           "r6-host-test",
		Name:         "跨主机密码隔离",
		UpstreamMode: UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type:        "HTTP",
			Host:        "::1",
			Port:        18889,
			Username:    "corp-u",
			Password:    "",
			PasswordSet: true,
		},
	})
	if err != nil {
		t.Fatalf("UpdateProfile same normalized host failed: %v", err)
	}
	if sameHostUpdated.CustomUpstream.Password != "corp-secret-password" || sameHostUpdated.CustomUpstream.Port != 18889 {
		t.Fatalf("expected password preserved for same normalized host port change, got %+v", sameHostUpdated.CustomUpstream)
	}

	// 2. 更换主机（::1 -> 127.0.0.1）即使传 password_set=true 也绝不可回填旧密码
	diffHostUpdated, err := UpdateProfile(cfgDir, Profile{
		ID:           "r6-host-test",
		Name:         "跨主机密码隔离",
		UpstreamMode: UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type:        "http",
			Host:        "127.0.0.1",
			Port:        18889,
			Username:    "corp-u",
			Password:    "",
			PasswordSet: true,
		},
	})
	if err != nil {
		t.Fatalf("UpdateProfile different host failed: %v", err)
	}
	if diffHostUpdated.CustomUpstream.Password != "" || diffHostUpdated.CustomUpstream.PasswordSet {
		t.Fatalf("expected password NOT backfilled when host changed, got %+v", diffHostUpdated.CustomUpstream)
	}
	reloaded, err := GetProfile(cfgDir, "r6-host-test")
	if err != nil {
		t.Fatalf("GetProfile failed: %v", err)
	}
	if reloaded.CustomUpstream.Password != "" || reloaded.CustomUpstream.PasswordSet {
		t.Fatalf("expected persisted profile password empty after host change, got %+v", reloaded.CustomUpstream)
	}

	// 3. 重新设置密码后更换协议类型（http -> socks5），即使同主机同端口也绝不可回填旧密码
	if _, err := UpdateProfile(cfgDir, Profile{
		ID:           "r6-host-test",
		Name:         "跨主机密码隔离",
		UpstreamMode: UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type:     "http",
			Host:     "proxy-a.internal",
			Port:     18888,
			Username: "corp-u",
			Password: "corp-secret-password",
		},
	}); err != nil {
		t.Fatalf("reset profile password failed: %v", err)
	}

	diffTypeUpdated, err := UpdateProfile(cfgDir, Profile{
		ID:           "r6-host-test",
		Name:         "跨主机密码隔离",
		UpstreamMode: UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type:        "socks5",
			Host:        "proxy-a.internal",
			Port:        18888,
			Username:    "corp-u",
			Password:    "",
			PasswordSet: true,
		},
	})
	if err != nil {
		t.Fatalf("UpdateProfile different type failed: %v", err)
	}
	if diffTypeUpdated.CustomUpstream.Password != "" || diffTypeUpdated.CustomUpstream.PasswordSet {
		t.Fatalf("expected password NOT backfilled when type changed, got %+v", diffTypeUpdated.CustomUpstream)
	}
}
