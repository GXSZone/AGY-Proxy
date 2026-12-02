//go:build windows

package detector

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
	"golang.org/x/sys/windows"
)

func TestParseLnkTarget_LinkInfoRelativeAndEnvBlock(t *testing.T) {
	dir := t.TempDir()

	// 1. 仅 HasRelativePath + HasWorkingDir + IsUnicode（Inno Setup Start Menu 形态，无 HasLinkInfo）
	// 验证相对路径基准是 .lnk 自身所在目录，而非 WorkingDir。
	startMenuSub := filepath.Join(dir, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Antigravity IDE")
	if err := os.MkdirAll(startMenuSub, 0o755); err != nil {
		t.Fatal(err)
	}
	lnkRel := filepath.Join(startMenuSub, "Antigravity IDE.lnk")
	relBytes := buildTestLnk(lnkSpec{
		flags:      lnkFlagHasRelPath | lnkFlagHasWorkingDir | lnkFlagIsUnicode,
		relPath:    `..\..\..\..\..\..\Local\Programs\Antigravity IDE\Antigravity IDE.exe`,
		workingDir: `C:\should-not-be-used-as-base`,
	})
	if err := os.WriteFile(lnkRel, relBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	gotRel, err := ParseLnkTarget(lnkRel)
	if err != nil {
		t.Fatalf("ParseLnkTarget rel failed: %v", err)
	}
	wantRel := filepath.Join(dir, "AppData", "Local", "Programs", "Antigravity IDE", "Antigravity IDE.exe")
	if !strings.EqualFold(gotRel, wantRel) {
		t.Fatalf("rel path got %q, want %q", gotRel, wantRel)
	}

	// 2. LinkInfo Unicode 路径
	lnkInfoPath := filepath.Join(dir, "desktop.lnk")
	wantInfo := filepath.Join(dir, "Programs", "antigravity", "Antigravity.exe")
	infoBytes := buildTestLnk(lnkSpec{
		flags:        lnkFlagHasLinkInfo | lnkFlagIsUnicode,
		linkInfoBase: filepath.Join(dir, "Programs", "antigravity"),
		linkInfoSuf:  "Antigravity.exe",
	})
	if err := os.WriteFile(lnkInfoPath, infoBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	gotInfo, err := ParseLnkTarget(lnkInfoPath)
	if err != nil {
		t.Fatalf("ParseLnkTarget LinkInfo failed: %v", err)
	}
	if !strings.EqualFold(gotInfo, wantInfo) {
		t.Fatalf("LinkInfo path got %q, want %q", gotInfo, wantInfo)
	}

	// 3. ExtraData EnvironmentVariableDataBlock (%LOCALAPPDATA% 展开)
	sandboxLocal := filepath.Join(dir, "LocalSandbox")
	t.Setenv("LOCALAPPDATA", sandboxLocal)
	lnkEnvPath := filepath.Join(dir, "env.lnk")
	envBytes := buildTestLnk(lnkSpec{
		flags:     lnkFlagIsUnicode,
		envTarget: `%LOCALAPPDATA%\Programs\antigravity\Antigravity.exe`,
	})
	if err := os.WriteFile(lnkEnvPath, envBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	gotEnv, err := ParseLnkTarget(lnkEnvPath)
	if err != nil {
		t.Fatalf("ParseLnkTarget env block failed: %v", err)
	}
	wantEnv := filepath.Join(sandboxLocal, "Programs", "antigravity", "Antigravity.exe")
	if !strings.EqualFold(gotEnv, wantEnv) {
		t.Fatalf("EnvBlock path got %q, want %q", gotEnv, wantEnv)
	}
}

func TestDetectAll_SandboxIsolationAndInstalledDiscovery(t *testing.T) {
	sandbox := t.TempDir()
	localAppData := filepath.Join(sandbox, "AppData", "Local")
	appData := filepath.Join(sandbox, "AppData", "Roaming")
	userProfile := filepath.Join(sandbox, "UserProfile")
	emptyPathDir := filepath.Join(sandbox, "EmptyPath")
	for _, d := range []string{localAppData, appData, userProfile, emptyPathDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("LOCALAPPDATA", localAppData)
	t.Setenv("APPDATA", appData)
	t.Setenv("USERPROFILE", userProfile)
	t.Setenv("PATH", emptyPathDir)

	// 1. 空白沙盒：确保绝不会被宿主机真实软件或运行中进程污染
	emptyStatuses, err := DetectAll(context.Background(), config.DefaultConfig(), DetectOptions{NoRegistry: true})
	if err != nil {
		t.Fatalf("DetectAll empty sandbox failed: %v", err)
	}
	if len(emptyStatuses) != 3 {
		t.Fatalf("expected 3 targets, got %d", len(emptyStatuses))
	}
	for _, st := range emptyStatuses {
		if st.Installed || st.Running {
			t.Fatalf("expected uninstalled/not running in isolated sandbox for %s, got %+v", st.ID, st)
		}
	}

	// 2. 构造沙盒三端安装 + IDE _ 暂存目录 + PATH + 快捷方式过滤第三方 + 第三方残留
	deskDir := filepath.Join(localAppData, "Programs", "antigravity")
	if err := os.MkdirAll(filepath.Join(deskDir, "resources"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(deskDir, "Antigravity.exe"), []byte("MZ-desk"))
	mustWriteFile(t, filepath.Join(deskDir, "version"), []byte("44.9.1"))
	mustWriteFile(t, filepath.Join(deskDir, "resources", "app.asar"), buildTestAsar(`{"version":"2.36.0"}`))
	mustWriteFile(t, filepath.Join(deskDir, "version.dll"), []byte("hijack"))
	mustWriteFile(t, filepath.Join(deskDir, "config.json"), []byte(`{"_version":"2.6.8"}`))
	mustWriteFile(t, filepath.Join(deskDir, "antigravity-proxy.vsix"), []byte("vsix"))
	mustWriteFile(t, filepath.Join(deskDir, "resources", "app.asar.bak"), []byte("bak"))

	desktopLnkDir := filepath.Join(userProfile, "Desktop")
	if err := os.MkdirAll(desktopLnkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	thirdPartyLauncher := filepath.Join(sandbox, "ThirdParty", "AntigravityLauncher.exe")
	if err := os.MkdirAll(filepath.Dir(thirdPartyLauncher), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, thirdPartyLauncher, []byte("MZ-launcher"))
	mustWriteFile(t, filepath.Join(desktopLnkDir, "Antigravity (Proxy).lnk"), buildTestLnk(lnkSpec{
		flags:        lnkFlagHasLinkInfo | lnkFlagIsUnicode,
		linkInfoBase: filepath.Dir(thirdPartyLauncher),
		linkInfoSuf:  "AntigravityLauncher.exe",
	}))

	ideDir := filepath.Join(sandbox, "CustomVolume", "Antigravity IDE")
	if err := os.MkdirAll(filepath.Join(ideDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ideDir, "resources", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ideDir, "_", "resources", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(ideDir, "Antigravity IDE.exe"), []byte("MZ-ide"))
	mustWriteFile(t, filepath.Join(ideDir, "bin", "antigravity-ide.cmd"), []byte("@echo off"))
	mustWriteFile(t, filepath.Join(ideDir, "resources", "app", "product.json"), []byte(`{"ideVersion":"2.8.0"}`))
	mustWriteFile(t, filepath.Join(ideDir, "_", "Antigravity IDE.exe"), []byte("MZ-ide-staged"))
	mustWriteFile(t, filepath.Join(ideDir, "_", "resources", "app", "product.json"), []byte(`{"ideVersion":"2.9.0"}`))

	shimDir := filepath.Join(sandbox, "ShimBin")
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(shimDir, "agy.cmd"), []byte("@echo off"))
	cliDir := filepath.Join(userProfile, ".gemini", "bin")
	if err := os.MkdirAll(cliDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(cliDir, "agy.exe"), []byte("MZ-cli"))
	mustWriteFile(t, filepath.Join(cliDir, "agy.version.json"), []byte(`{"version":"1.5.21"}`))

	t.Setenv("PATH", filepath.Join(ideDir, "bin")+string(os.PathListSeparator)+shimDir)

	statuses, err := DetectAll(context.Background(), config.DefaultConfig())
	if err != nil {
		t.Fatalf("DetectAll sandbox failed: %v", err)
	}

	byID := map[TargetID]TargetStatus{}
	for _, s := range statuses {
		byID[s.ID] = s
	}

	desk := byID[TargetDesktop]
	if !desk.Installed || !strings.EqualFold(desk.ExecutablePath, filepath.Join(deskDir, "Antigravity.exe")) {
		t.Fatalf("unexpected desktop status: %+v", desk)
	}
	if desk.Version != "2.36.0" {
		t.Fatalf("desktop version got %q, want 2.36.0", desk.Version)
	}
	if len(desk.ThirdPartyArtifacts) != 4 {
		t.Fatalf("expected 4 third-party artifacts, got %v", desk.ThirdPartyArtifacts)
	}

	ide := byID[TargetIDE]
	if !ide.Installed || !strings.EqualFold(ide.InstallDir, ideDir) {
		t.Fatalf("unexpected IDE status: %+v", ide)
	}
	if ide.Version != "2.8.0" {
		t.Fatalf("IDE version got %q, want 2.8.0", ide.Version)
	}
	if !containsFold(ide.ExtraPaths, filepath.Join(ideDir, "_", "Antigravity IDE.exe")) {
		t.Fatalf("expected staged _ executable in ExtraPaths, got %v", ide.ExtraPaths)
	}

	cli := byID[TargetCLI]
	if !cli.Installed || !strings.EqualFold(cli.ExecutablePath, filepath.Join(cliDir, "agy.exe")) {
		t.Fatalf("unexpected CLI status: %+v", cli)
	}
	if cli.Version != "1.5.21" {
		t.Fatalf("CLI version got %q, want 1.5.21", cli.Version)
	}

	cfgOverride := config.DefaultConfig()
	cfgOverride.TargetOverrides[string(TargetDesktop)] = filepath.Join(sandbox, "DoesNotExist", "Antigravity.exe")
	overridden, err := DetectAll(context.Background(), cfgOverride)
	if err != nil {
		t.Fatalf("DetectAll override failed: %v", err)
	}
	if overridden[0].Installed {
		t.Fatalf("expected TargetDesktop Installed=false for invalid override, got %+v", overridden[0])
	}
}

func TestCaptureProcessSnapshot_LivePEBSelfRead(t *testing.T) {
	t.Setenv("AGY_PROXY_TEST_MARKER", "peb_verified_value")
	snap, _, err := captureProcessSnapshot(context.Background())
	if err != nil {
		t.Fatalf("captureProcessSnapshot failed: %v", err)
	}
	selfPID := os.Getpid()
	self, ok := snap.byPID[selfPID]
	if !ok {
		t.Fatalf("current process PID %d missing from snapshot", selfPID)
	}
	if self.ExePath == "" {
		t.Fatalf("expected non-empty ExePath for self PID %d", selfPID)
	}
	if self.CommandLine == "" {
		t.Fatalf("expected non-empty CommandLine from PEB for self PID %d", selfPID)
	}
	if got := self.Env["AGY_PROXY_TEST_MARKER"]; got != "peb_verified_value" {
		t.Fatalf("expected PEB env AGY_PROXY_TEST_MARKER=peb_verified_value, got %q", got)
	}
}

func TestDetectAll_CorruptJSONVersionNotes(t *testing.T) {
	sandbox := t.TempDir()
	localAppData := filepath.Join(sandbox, "Local")
	appData := filepath.Join(sandbox, "Roaming")
	userProfile := filepath.Join(sandbox, "Home")
	cliDir := filepath.Join(userProfile, ".gemini", "bin")
	deskDir := filepath.Join(localAppData, "Programs", "antigravity")
	ideDir := filepath.Join(localAppData, "Programs", "Antigravity IDE")

	for _, d := range []string{
		appData,
		cliDir,
		filepath.Join(deskDir, "resources"),
		filepath.Join(ideDir, "resources", "app"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	mustWriteFile(t, filepath.Join(deskDir, "Antigravity.exe"), []byte("MZ-desk"))
	mustWriteFile(t, filepath.Join(deskDir, "resources", "app.asar"), []byte("MOCK_ELECTRON_ASAR_ARCHIVE_V1_1.2.0"))

	mustWriteFile(t, filepath.Join(ideDir, "Antigravity IDE.exe"), []byte("MZ-ide"))
	mustWriteFile(t, filepath.Join(ideDir, "resources", "app", "product.json"), []byte("{bad"))

	mustWriteFile(t, filepath.Join(cliDir, "agy.exe"), []byte("MZ-cli"))
	mustWriteFile(t, filepath.Join(cliDir, "agy.version.json"), []byte("{bad"))

	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("LOCALAPPDATA", localAppData)
	t.Setenv("APPDATA", appData)
	t.Setenv("USERPROFILE", userProfile)
	t.Setenv("PATH", cliDir)

	statuses, err := DetectAll(context.Background(), config.DefaultConfig(), DetectOptions{NoRegistry: true})
	if err != nil {
		t.Fatalf("DetectAll failed: %v", err)
	}
	byID := map[TargetID]TargetStatus{}
	for _, s := range statuses {
		byID[s.ID] = s
	}

	if desk := byID[TargetDesktop]; len(desk.Notes) != 0 {
		t.Fatalf("expected no false-positive Notes for desktop mock app.asar, got %v", desk.Notes)
	}

	ide := byID[TargetIDE]
	if !ide.Installed || ide.Version != "unknown" {
		t.Fatalf("unexpected IDE status on corrupt product.json: %+v", ide)
	}
	if len(ide.Notes) == 0 || !strings.Contains(strings.Join(ide.Notes, " | "), "product.json") {
		t.Fatalf("expected product.json parse warning in IDE Notes, got %v", ide.Notes)
	}

	cli := byID[TargetCLI]
	if !cli.Installed || cli.Version != "unknown" {
		t.Fatalf("unexpected CLI status on corrupt agy.version.json: %+v", cli)
	}
	if len(cli.Notes) == 0 || !strings.Contains(strings.Join(cli.Notes, " | "), "agy.version.json") {
		t.Fatalf("expected agy.version.json parse warning in CLI Notes, got %v", cli.Notes)
	}

	mustWriteFile(t, filepath.Join(ideDir, "resources", "app", "product.json"), []byte(`{"name":"Antigravity"}`))
	statusesMissingField, err := DetectAll(context.Background(), config.DefaultConfig(), DetectOptions{NoRegistry: true})
	if err != nil {
		t.Fatalf("DetectAll missing field failed: %v", err)
	}
	if len(statusesMissingField[1].Notes) == 0 {
		t.Fatalf("expected warning when product.json lacks version field, got empty Notes")
	}

	_ = os.Remove(filepath.Join(ideDir, "resources", "app", "product.json"))
	_ = os.Remove(filepath.Join(cliDir, "agy.version.json"))
	statusesNoFiles, err := DetectAll(context.Background(), config.DefaultConfig(), DetectOptions{NoRegistry: true})
	if err != nil {
		t.Fatalf("DetectAll without version files failed: %v", err)
	}
	for _, id := range []TargetID{TargetIDE, TargetCLI} {
		for _, s := range statusesNoFiles {
			if s.ID == id && len(s.Notes) != 0 {
				t.Fatalf("expected no parse warning when version file does not exist for %s, got %v", id, s.Notes)
			}
		}
	}
}

func TestDetectAll_SpaceAndUnicodeCustomInstallDirs(t *testing.T) {
	sandbox := t.TempDir()
	localAppData := filepath.Join(sandbox, "Local")
	appData := filepath.Join(sandbox, "Roaming")
	userProfile := filepath.Join(sandbox, "Home")
	emptyPath := filepath.Join(sandbox, "EmptyPath")

	customDeskExe := filepath.Join(localAppData, "Program Files (Mock)", "Antigravity 测试版", "Antigravity.exe")
	customIDEExe := filepath.Join(localAppData, "我的应用 目录", "Antigravity IDE.exe")
	customCLIExe := filepath.Join(localAppData, "CLI 工具", "agy.exe")
	profileLeakCLI := filepath.Join(localAppData, "agy-proxy", "profiles", "work-1", "home", ".gemini", "bin", "agy.exe")
	stagingOnlyIDE := filepath.Join(localAppData, "OnlyStaged", "_", "Antigravity IDE.exe")

	for _, p := range []string{customDeskExe, customIDEExe, customCLIExe, profileLeakCLI, stagingOnlyIDE} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		mustWriteFile(t, p, []byte("MZ-stub"))
	}
	for _, d := range []string{appData, userProfile, emptyPath} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("LOCALAPPDATA", localAppData)
	t.Setenv("APPDATA", appData)
	t.Setenv("USERPROFILE", userProfile)
	t.Setenv("PATH", emptyPath)

	statuses, err := DetectAll(context.Background(), config.DefaultConfig(), DetectOptions{NoRegistry: true})
	if err != nil {
		t.Fatalf("DetectAll custom dirs failed: %v", err)
	}
	byID := map[TargetID]TargetStatus{}
	for _, s := range statuses {
		byID[s.ID] = s
	}

	if desk := byID[TargetDesktop]; !desk.Installed || !strings.EqualFold(filepath.Clean(desk.ExecutablePath), filepath.Clean(customDeskExe)) {
		t.Fatalf("desktop custom path mismatch: got %+v, want %q", desk, customDeskExe)
	}
	if ide := byID[TargetIDE]; !ide.Installed || !strings.EqualFold(filepath.Clean(ide.ExecutablePath), filepath.Clean(customIDEExe)) {
		t.Fatalf("IDE custom path mismatch: got %+v, want %q", ide, customIDEExe)
	}
	if cli := byID[TargetCLI]; !cli.Installed || !strings.EqualFold(filepath.Clean(cli.ExecutablePath), filepath.Clean(customCLIExe)) {
		t.Fatalf("CLI custom path mismatch: got %+v, want %q", cli, customCLIExe)
	}

	sandboxIso := t.TempDir()
	isoLocal := filepath.Join(sandboxIso, "Local")
	isoHome := filepath.Join(sandboxIso, "Home")
	isoProfilesCLI := filepath.Join(isoLocal, "agy-proxy", "profiles", "p1", "home", ".gemini", "bin", "agy.exe")
	if err := os.MkdirAll(filepath.Dir(isoProfilesCLI), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(isoHome, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, isoProfilesCLI, []byte("MZ-profile-prelinked"))

	t.Setenv("LOCALAPPDATA", isoLocal)
	t.Setenv("USERPROFILE", isoHome)
	isoStatuses, err := DetectAll(context.Background(), config.DefaultConfig(), DetectOptions{NoRegistry: true})
	if err != nil {
		t.Fatalf("DetectAll profile isolation check failed: %v", err)
	}
	for _, s := range isoStatuses {
		if s.Installed {
			t.Fatalf("expected %s Installed=false when only profile prelinked binary exists, got %+v", s.ID, s)
		}
	}
}

func TestScanShortcutTargets_DesktopTopLevelOnlyAndAttachProcesses(t *testing.T) {
	sandbox := t.TempDir()
	userProfile := filepath.Join(sandbox, "UserProfile")
	appData := filepath.Join(sandbox, "AppData", "Roaming")
	localAppData := filepath.Join(sandbox, "AppData", "Local")
	deskDir := filepath.Join(userProfile, "Desktop")
	nestedProjDir := filepath.Join(deskDir, "MyProject", "sub")
	startMenuSub := filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Antigravity IDE")
	for _, d := range []string{deskDir, nestedProjDir, startMenuSub, localAppData} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("USERPROFILE", userProfile)
	t.Setenv("APPDATA", appData)
	t.Setenv("LOCALAPPDATA", localAppData)
	t.Setenv("PATH", filepath.Join(sandbox, "EmptyPath"))
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")

	deepTarget := filepath.Join(sandbox, "DeepTarget", "Antigravity.exe")
	if err := os.MkdirAll(filepath.Dir(deepTarget), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, deepTarget, []byte("MZ-deep"))
	mustWriteFile(t, filepath.Join(nestedProjDir, "Antigravity.lnk"), buildTestLnk(lnkSpec{
		flags:        lnkFlagHasLinkInfo | lnkFlagIsUnicode,
		linkInfoBase: filepath.Dir(deepTarget),
		linkInfoSuf:  "Antigravity.exe",
	}))
	if got := scanShortcutTargets(context.Background(), true, "antigravity", "Antigravity.exe"); len(got) != 0 {
		t.Fatalf("expected nested desktop folder .lnk to be skipped, got %v", got)
	}

	ideExe := filepath.Join(sandbox, "CustomIDE", "Antigravity IDE.exe")
	if err := os.MkdirAll(filepath.Dir(ideExe), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, ideExe, []byte("MZ-ide"))
	mustWriteFile(t, filepath.Join(startMenuSub, "Antigravity IDE.lnk"), buildTestLnk(lnkSpec{
		flags:        lnkFlagHasLinkInfo | lnkFlagIsUnicode,
		linkInfoBase: filepath.Dir(ideExe),
		linkInfoSuf:  "Antigravity IDE.exe",
	}))
	gotIDE := scanShortcutTargets(context.Background(), true, "antigravity ide", "Antigravity IDE.exe")
	if len(gotIDE) != 1 || !strings.EqualFold(filepath.Clean(gotIDE[0]), filepath.Clean(ideExe)) {
		t.Fatalf("expected Start Menu depth=2 .lnk to match %s, got %v", ideExe, gotIDE)
	}

	base, err := DetectAll(context.Background(), config.DefaultConfig(), DetectOptions{NoRegistry: true})
	if err != nil {
		t.Fatal(err)
	}
	attached, err := AttachProcesses(context.Background(), base, config.DefaultConfig(), DetectOptions{NoRegistry: true})
	if err != nil {
		t.Fatalf("AttachProcesses failed: %v", err)
	}
	if len(attached) != 3 {
		t.Fatalf("expected 3 targets from AttachProcesses, got %d", len(attached))
	}
	var ideFound bool
	for _, s := range attached {
		if s.ID == TargetIDE && s.Installed && strings.EqualFold(filepath.Clean(s.ExecutablePath), filepath.Clean(ideExe)) {
			ideFound = true
		}
	}
	if !ideFound {
		t.Fatalf("AttachProcesses did not preserve installed IDE baseline: %+v", attached)
	}
}

func containsFold(items []string, target string) bool {
	for _, item := range items {
		if strings.EqualFold(filepath.Clean(item), filepath.Clean(target)) {
			return true
		}
	}
	return false
}

func TestResolveOverrideIDEExe_FileDirAndStaged(t *testing.T) {
	root := t.TempDir()

	// 1. 直接指向文件
	directFile := filepath.Join(root, "direct", ideExeName)
	_ = os.MkdirAll(filepath.Dir(directFile), 0o755)
	_ = os.WriteFile(directFile, []byte("MZ"), 0o755)
	if got := resolveOverrideIDEExe(directFile); got != directFile {
		t.Fatalf("direct file expected %q, got %q", directFile, got)
	}

	// 2. 指向目录（含直接 exe 与 _ 暂存 exe）
	dirOnly := filepath.Join(root, "dir_main")
	mainExe := filepath.Join(dirOnly, ideExeName)
	_ = os.MkdirAll(dirOnly, 0o755)
	_ = os.WriteFile(mainExe, []byte("MZ"), 0o755)
	if got := resolveOverrideIDEExe(dirOnly); got != mainExe {
		t.Fatalf("dir main expected %q, got %q", mainExe, got)
	}

	dirStaged := filepath.Join(root, "dir_staged")
	stagedExe := filepath.Join(dirStaged, "_", ideExeName)
	_ = os.MkdirAll(filepath.Dir(stagedExe), 0o755)
	_ = os.WriteFile(stagedExe, []byte("MZ"), 0o755)
	if got := resolveOverrideIDEExe(dirStaged); got != stagedExe {
		t.Fatalf("dir staged expected %q, got %q", stagedExe, got)
	}

	// 3. 空目录回退 direct
	emptyDir := filepath.Join(root, "empty")
	_ = os.MkdirAll(emptyDir, 0o755)
	if got := resolveOverrideIDEExe(emptyDir); got != filepath.Join(emptyDir, ideExeName) {
		t.Fatalf("empty dir expected fallback %q, got %q", filepath.Join(emptyDir, ideExeName), got)
	}
}

func TestCaptureProcessSnapshot_SkipsExitedZombieHandle(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(self, "-test.run=^$")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start short-lived child: %v", err)
	}
	pid := cmd.Process.Pid

	// 显式持有子进程句柄以复现“进程已退出但句柄未关闭时 CreateToolhelp32Snapshot 仍可枚举该 PID”的窗口
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		_ = cmd.Wait()
		t.Fatalf("OpenProcess(%d): %v", pid, err)
	}
	defer func() {
		_ = windows.CloseHandle(h)
		_ = cmd.Wait()
	}()

	if _, waitErr := windows.WaitForSingleObject(h, 5000); waitErr != nil {
		t.Fatalf("WaitForSingleObject: %v", waitErr)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var code uint32
		if gErr := windows.GetExitCodeProcess(h, &code); gErr == nil && code != 259 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	snap, _, err := captureProcessSnapshot(context.Background())
	if err != nil {
		t.Fatalf("captureProcessSnapshot failed: %v", err)
	}
	if _, exists := snap.byPID[pid]; exists {
		t.Fatalf("expected exited zombie PID %d to be filtered out of snapshot", pid)
	}
}
