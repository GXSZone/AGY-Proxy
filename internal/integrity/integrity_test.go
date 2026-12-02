package integrity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/agy-proxy/agy-proxy/internal/detector"
)

func TestCaptureAndVerify_ZeroChangeNonCoreAndCoreViolations(t *testing.T) {
	dir := t.TempDir()
	resDir := filepath.Join(dir, "resources", "bin")
	if err := os.MkdirAll(resDir, 0o755); err != nil {
		t.Fatal(err)
	}

	writeTestFile(t, filepath.Join(dir, "Antigravity.exe"), []byte("exe-content"))
	writeTestFile(t, filepath.Join(dir, "ffmpeg.dll"), []byte("dll-content"))
	writeTestFile(t, filepath.Join(dir, "resources", "app.asar"), []byte("asar-content"))
	writeTestFile(t, filepath.Join(dir, "resources", "native.node"), []byte("node-content"))
	writeTestFile(t, filepath.Join(resDir, "language_server.exe"), []byte("ls-content"))
	writeTestFile(t, filepath.Join(dir, "resources", "driver.sys"), []byte("sys-content"))
	writeTestFile(t, filepath.Join(dir, "resources", "config.txt"), []byte("plain-text"))
	writeTestFile(t, filepath.Join(dir, "empty.dat"), nil)

	target := detector.TargetStatus{
		ID:             detector.TargetDesktop,
		Installed:      true,
		InstallDir:     dir,
		ExecutablePath: filepath.Join(dir, "Antigravity.exe"),
	}

	snap, err := CaptureSnapshot(target)
	if err != nil {
		t.Fatalf("CaptureSnapshot failed: %v", err)
	}
	if snap.TotalFiles != 8 {
		t.Fatalf("expected 8 files, got %d", snap.TotalFiles)
	}

	// 验证空文件哈希常量以及 .asar 与 .sys 的核心二进制分类语义
	var seenAsar, seenSys bool
	for _, e := range snap.Entries {
		switch e.RelPath {
		case "empty.dat":
			if e.SHA256 != emptyFileSHA256 {
				t.Fatalf("empty file hash mismatch: got %q", e.SHA256)
			}
		case "resources/app.asar":
			seenAsar = true
			if e.IsCoreBinary {
				t.Fatalf("resources/app.asar must have IsCoreBinary == false")
			}
		case "resources/driver.sys":
			seenSys = true
			if !e.IsCoreBinary {
				t.Fatalf("resources/driver.sys must have IsCoreBinary == true")
			}
		}
	}
	if !seenAsar || !seenSys {
		t.Fatalf("expected both resources/app.asar and resources/driver.sys in snapshot")
	}

	// 1. 零变动校验
	repClean, err := VerifyAgainst(snap, target)
	if err != nil {
		t.Fatalf("VerifyAgainst clean failed: %v", err)
	}
	if !repClean.IntactInstallDir || !repClean.IntactCoreBinaries {
		t.Fatalf("expected clean intact report, got %+v", repClean)
	}
	// 验证切片非 nil，确保 JSON 输出 [] 而非 null
	rawClean, err := json.Marshal(repClean)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawClean), `"modified":null`) || strings.Contains(string(rawClean), `"added":null`) || strings.Contains(string(rawClean), `"removed":null`) {
		t.Fatalf("diff slices must serialize as [] not null: %s", string(rawClean))
	}

	// 2. 仅修改非核心文件（config.txt + resources/app.asar）：IntactInstallDir=false 且 IntactCoreBinaries=true
	writeTestFile(t, filepath.Join(dir, "resources", "app.asar"), []byte("asar-tampered"))
	repAsar, err := VerifyAgainst(snap, target)
	if err != nil {
		t.Fatalf("VerifyAgainst app.asar failed: %v", err)
	}
	if repAsar.IntactInstallDir || !repAsar.IntactCoreBinaries {
		t.Fatalf("tampered app.asar must yield IntactInstallDir=false and IntactCoreBinaries=true; got %+v", repAsar)
	}
	if len(repAsar.CoreModified) != 0 {
		t.Fatalf("tampered app.asar must leave CoreModified empty, got %v", repAsar.CoreModified)
	}
	if len(repAsar.Modified) != 1 || repAsar.Modified[0] != "resources/app.asar" {
		t.Fatalf("unexpected modified list for app.asar: %v", repAsar.Modified)
	}

	writeTestFile(t, filepath.Join(dir, "resources", "config.txt"), []byte("modified-text"))
	repNonCore, err := VerifyAgainst(snap, target)
	if err != nil {
		t.Fatalf("VerifyAgainst non-core failed: %v", err)
	}
	if repNonCore.IntactInstallDir || !repNonCore.IntactCoreBinaries {
		t.Fatalf("expected IntactInstallDir=false, IntactCoreBinaries=true; got %+v", repNonCore)
	}
	if len(repNonCore.Modified) != 2 {
		t.Fatalf("unexpected modified list: %v", repNonCore.Modified)
	}

	// 3. 篡改核心二进制（含 .exe 与 .sys）+ 新增劫持 DLL
	writeTestFile(t, filepath.Join(dir, "Antigravity.exe"), []byte("tampered-exe"))
	writeTestFile(t, filepath.Join(dir, "resources", "driver.sys"), []byte("tampered-sys"))
	writeTestFile(t, filepath.Join(dir, "version.dll"), []byte("newly-injected-dll"))
	repCore, err := VerifyAgainst(snap, target)
	if err != nil {
		t.Fatalf("VerifyAgainst core failed: %v", err)
	}
	if repCore.IntactInstallDir || repCore.IntactCoreBinaries {
		t.Fatalf("expected both IntactInstallDir and IntactCoreBinaries false; got %+v", repCore)
	}
	if len(repCore.CoreModified) != 2 || repCore.CoreModified[0] != "Antigravity.exe" || repCore.CoreModified[1] != "resources/driver.sys" {
		t.Fatalf("unexpected CoreModified: %v", repCore.CoreModified)
	}
	if len(repCore.CoreAdded) != 1 || repCore.CoreAdded[0] != "version.dll" {
		t.Fatalf("newly added version.dll must mark CoreAdded, got %v", repCore.CoreAdded)
	}
}

func TestVerifyAgainst_ExistingThirdPartyLogAppendKeepsCoreIntact(t *testing.T) {
	dir := t.TempDir()
	logsDir := filepath.Join(dir, "logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dir, "Antigravity.exe"), []byte("core-exe"))
	writeTestFile(t, filepath.Join(dir, "version.dll"), []byte("preexisting-hijack-dll"))
	logPath := filepath.Join(logsDir, "proxy-20261201.log")
	writeTestFile(t, logPath, []byte("line 1\n"))

	target := detector.TargetStatus{
		ID:             detector.TargetDesktop,
		Installed:      true,
		InstallDir:     dir,
		ExecutablePath: filepath.Join(dir, "Antigravity.exe"),
	}

	snap, err := CaptureSnapshot(target)
	if err != nil {
		t.Fatal(err)
	}

	// 模拟运行期间已有第三方 DLL 写入日志
	writeTestFile(t, logPath, []byte("line 1\nline 2\n"))

	rep, err := VerifyAgainst(snap, target)
	if err != nil {
		t.Fatal(err)
	}
	if rep.IntactInstallDir {
		t.Fatalf("expected IntactInstallDir=false when proxy log grew")
	}
	if !rep.IntactCoreBinaries {
		t.Fatalf("expected IntactCoreBinaries=true when only existing third-party log changed, got %+v", rep)
	}
	if len(rep.ThirdPartyModified) != 1 || rep.ThirdPartyModified[0] != "logs/proxy-20261201.log" {
		t.Fatalf("expected ThirdPartyModified to contain proxy log, got %v", rep.ThirdPartyModified)
	}
	if len(rep.Warnings) == 0 {
		t.Fatalf("expected warning about third-party log change")
	}
}

func TestCaptureSnapshot_LargeStreamedFileCorrectness(t *testing.T) {
	dir := t.TempDir()
	const fileSize = 33 * 1024 * 1024 // 33 MB
	payload := bytes.Repeat([]byte("AGY-STREAM-TEST-0123456789ABCDEF"), fileSize/32)
	expectedSum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(expectedSum[:])

	largePath := filepath.Join(dir, "Antigravity.exe")
	writeTestFile(t, largePath, payload)

	var beforeMem runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&beforeMem)

	snap, err := CaptureSnapshot(detector.TargetStatus{
		ID:             detector.TargetDesktop,
		Installed:      true,
		InstallDir:     dir,
		ExecutablePath: largePath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Entries) != 1 || snap.Entries[0].SHA256 != expectedHex {
		t.Fatalf("streamed SHA-256 mismatch: got %+v, want %s", snap.Entries, expectedHex)
	}
}

func TestCaptureSnapshot_JunctionSkippedAndCaseInsensitiveDiff(t *testing.T) {
	base := t.TempDir()
	installDir := filepath.Join(base, "InstallDir")
	outsideDir := filepath.Join(base, "OutsideDir")
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(installDir, "Antigravity.exe"), []byte("exe"))
	writeTestFile(t, filepath.Join(outsideDir, "secret.txt"), []byte("do-not-traverse"))

	// 创建 Windows 目录 Junction（无管理员权限也可执行 mklink /J）
	junctionPath := filepath.Join(installDir, "linked_outside")
	cmd := exec.Command("cmd.exe", "/c", "mklink", "/J", junctionPath, outsideDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable (%v: %s)", err, string(out))
	}

	snap, err := CaptureSnapshot(detector.TargetStatus{
		ID:             detector.TargetDesktop,
		Installed:      true,
		InstallDir:     installDir,
		ExecutablePath: filepath.Join(installDir, "Antigravity.exe"),
	})
	if err != nil {
		t.Fatalf("CaptureSnapshot with junction failed: %v", err)
	}
	if snap.TotalFiles != 1 {
		t.Fatalf("junction target must not be traversed; got TotalFiles=%d entries=%+v", snap.TotalFiles, snap.Entries)
	}
	if len(snap.SkippedEntries) == 0 {
		t.Fatalf("expected junction recorded in SkippedEntries")
	}

	// 验证大小写不同路径下对比不误报
	rep, err := VerifyAgainst(snap, detector.TargetStatus{
		ID:             detector.TargetDesktop,
		Installed:      true,
		InstallDir:     strings.ToUpper(installDir),
		ExecutablePath: filepath.Join(strings.ToUpper(installDir), "antigravity.exe"),
	})
	if err != nil {
		t.Fatalf("VerifyAgainst case-insensitive root failed: %v", err)
	}
	if !rep.IntactInstallDir || !rep.IntactCoreBinaries {
		t.Fatalf("expected case-insensitive intact report, got %+v", rep)
	}
}

func TestCaptureSnapshot_CLISharedDirFocusedAndErrors(t *testing.T) {
	dir := t.TempDir()

	// 未安装目标与 nil 快照必须报错
	if _, err := CaptureSnapshot(detector.TargetStatus{ID: detector.TargetCLI, Installed: false}); !errors.Is(err, ErrTargetNotInstalled) {
		t.Fatalf("expected ErrTargetNotInstalled, got %v", err)
	}
	if _, err := VerifyAgainst(nil, detector.TargetStatus{ID: detector.TargetCLI, Installed: true, InstallDir: dir}); !errors.Is(err, ErrNilSnapshot) {
		t.Fatalf("expected ErrNilSnapshot, got %v", err)
	}

	// CLI 位于共享目录（如 scoop/shims）时仅聚焦采集 agy 相关文件
	shims := filepath.Join(dir, "scoop", "shims")
	if err := os.MkdirAll(shims, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(shims, "agy.exe"), []byte("agy-bin"))
	writeTestFile(t, filepath.Join(shims, "agy.version.json"), []byte(`{"version":"1.5.21"}`))
	writeTestFile(t, filepath.Join(shims, "unrelated-tool.exe"), []byte("ignore-me"))

	cliSnap, err := CaptureSnapshot(detector.TargetStatus{
		ID:             detector.TargetCLI,
		Installed:      true,
		InstallDir:     shims,
		ExecutablePath: filepath.Join(shims, "agy.exe"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if cliSnap.TotalFiles != 2 {
		t.Fatalf("expected focused CLI snapshot with 2 files, got %d (%+v)", cliSnap.TotalFiles, cliSnap.Entries)
	}
	if len(cliSnap.Warnings) == 0 {
		t.Fatalf("expected warning for shared CLI directory")
	}

	// 即使在共享目录聚焦采样模式下，同目录新增劫持 DLL 也必须被捕获
	writeTestFile(t, filepath.Join(shims, "version.dll"), []byte("shared-hijack-dll"))
	sharedRep, err := VerifyAgainst(cliSnap, detector.TargetStatus{
		ID:             detector.TargetCLI,
		Installed:      true,
		InstallDir:     shims,
		ExecutablePath: filepath.Join(shims, "agy.exe"),
	})
	if err != nil {
		t.Fatalf("VerifyAgainst shared dir failed: %v", err)
	}
	if sharedRep.IntactInstallDir || sharedRep.IntactCoreBinaries {
		t.Fatalf("expected IntactInstallDir=false and IntactCoreBinaries=false in shared dir when version.dll added, got %+v", sharedRep)
	}
	if len(sharedRep.Added) != 1 || sharedRep.Added[0] != "version.dll" {
		t.Fatalf("expected Added=[version.dll] in shared dir, got %v", sharedRep.Added)
	}
}

func TestIntegrity_CLIDirUnderDesktopSubstringPath(t *testing.T) {
	cliDir := filepath.Join(t.TempDir(), "Desktop", "my_agy_dir")
	if err := os.MkdirAll(cliDir, 0o755); err != nil {
		t.Fatal(err)
	}
	agyExe := filepath.Join(cliDir, "agy.exe")
	writeTestFile(t, agyExe, []byte("agy-core-binary"))

	target := detector.TargetStatus{
		ID:             detector.TargetCLI,
		Installed:      true,
		InstallDir:     cliDir,
		ExecutablePath: agyExe,
	}

	snap, err := CaptureSnapshot(target)
	if err != nil {
		t.Fatalf("CaptureSnapshot failed: %v", err)
	}
	if len(snap.Warnings) != 0 {
		t.Fatalf("dedicated CLI dir under Desktop/my_agy_dir must not trigger shared-dir warning, got %v", snap.Warnings)
	}

	// 随后向该目录植入恶意 version.dll，VerifyAgainst 必须精确捕获
	writeTestFile(t, filepath.Join(cliDir, "version.dll"), []byte("malicious-dll"))

	rep, err := VerifyAgainst(snap, target)
	if err != nil {
		t.Fatalf("VerifyAgainst failed: %v", err)
	}
	if rep.IntactInstallDir || rep.IntactCoreBinaries {
		t.Fatalf("expected IntactInstallDir=false and IntactCoreBinaries=false, got %+v", rep)
	}
	if len(rep.Added) != 1 || rep.Added[0] != "version.dll" {
		t.Fatalf("expected Added=[version.dll], got %v", rep.Added)
	}
	if len(rep.CoreAdded) != 1 || rep.CoreAdded[0] != "version.dll" {
		t.Fatalf("expected CoreAdded=[version.dll], got %v", rep.CoreAdded)
	}
}

func TestCaptureAllAndVerifyAll_JSONContract(t *testing.T) {
	base := t.TempDir()
	deskDir := filepath.Join(base, "antigravity")
	cliDir := filepath.Join(base, ".gemini", "bin")
	if err := os.MkdirAll(deskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cliDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(deskDir, "Antigravity.exe"), []byte("desk"))
	writeTestFile(t, filepath.Join(cliDir, "agy.exe"), []byte("cli"))

	targets := []detector.TargetStatus{
		{ID: detector.TargetDesktop, Installed: true, InstallDir: deskDir, ExecutablePath: filepath.Join(deskDir, "Antigravity.exe")},
		{ID: detector.TargetIDE, Installed: false},
		{ID: detector.TargetCLI, Installed: true, InstallDir: cliDir, ExecutablePath: filepath.Join(cliDir, "agy.exe")},
	}

	bundle, err := CaptureAll(context.Background(), targets)
	if err != nil {
		t.Fatalf("CaptureAll failed: %v", err)
	}
	if len(bundle.Snapshots) != 2 {
		t.Fatalf("expected 2 snapshots, got %d", len(bundle.Snapshots))
	}

	allRep, err := VerifyAll(context.Background(), bundle, targets)
	if err != nil {
		t.Fatalf("VerifyAll failed: %v", err)
	}
	if !allRep.AllIntact || !allRep.AllCoreIntact || len(allRep.Reports) != 2 {
		t.Fatalf("unexpected VerifyAllReport: %+v", allRep)
	}

	raw, err := json.Marshal(allRep)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"checked_at", "all_intact", "all_core_intact", "reports"} {
		if _, ok := m[key]; !ok {
			t.Fatalf("missing snake_case key %q in VerifyAllReport JSON: %s", key, string(raw))
		}
	}
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestIsCoreBinary_CrossPlatformExtensionsAndMagic(t *testing.T) {
	dir := t.TempDir()
	resDir := filepath.Join(dir, "resources")
	if err := os.MkdirAll(resDir, 0o755); err != nil {
		t.Fatal(err)
	}

	writeTestFile(t, filepath.Join(dir, "libhelper.dylib"), []byte("dylib-bytes"))
	writeTestFile(t, filepath.Join(dir, "libffmpeg.so"), []byte("so-bytes"))
	writeTestFile(t, filepath.Join(dir, "libcrypto.so.3"), []byte("so-ver-bytes"))
	writeTestFile(t, filepath.Join(dir, "libstdc++.so.6.0.32"), []byte("so-multi-ver"))
	writeTestFile(t, filepath.Join(dir, "agy"), []byte{0x7F, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00})
	writeTestFile(t, filepath.Join(dir, "macho_bin"), []byte{0xCF, 0xFA, 0xED, 0xFE, 0x07, 0x00, 0x00, 0x01})
	writeTestFile(t, filepath.Join(dir, "fat_bin"), []byte{0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02})

	// 非核心二进制：.asar、纯文本、伪造后缀、Java .class (0xCAFEBABE + 大版本非 nfat_arch < 64)、空文件
	writeTestFile(t, filepath.Join(resDir, "app.asar"), []byte("asar-content"))
	writeTestFile(t, filepath.Join(dir, "config.txt"), []byte("plain-text"))
	writeTestFile(t, filepath.Join(dir, "foo.so.bak"), []byte("backup-so"))
	writeTestFile(t, filepath.Join(dir, "Main"), []byte{0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x41})
	writeTestFile(t, filepath.Join(dir, "empty"), nil)

	target := detector.TargetStatus{
		ID:             detector.TargetDesktop,
		Installed:      true,
		InstallDir:     dir,
		ExecutablePath: filepath.Join(dir, "agy"),
	}
	snap, err := CaptureSnapshot(target)
	if err != nil {
		t.Fatalf("CaptureSnapshot failed: %v", err)
	}

	wantCore := map[string]bool{
		"libhelper.dylib":     true,
		"libffmpeg.so":        true,
		"libcrypto.so.3":      true,
		"libstdc++.so.6.0.32": true,
		"agy":                 true,
		"macho_bin":           true,
		"fat_bin":             true,
		"resources/app.asar":  false,
		"config.txt":          false,
		"foo.so.bak":          false,
		"Main":                false,
		"empty":               false,
	}
	seen := make(map[string]bool)
	for _, e := range snap.Entries {
		seen[e.RelPath] = true
		want, ok := wantCore[e.RelPath]
		if !ok {
			t.Fatalf("unexpected entry %q", e.RelPath)
		}
		if e.IsCoreBinary != want {
			t.Fatalf("entry %q IsCoreBinary=%v, want %v", e.RelPath, e.IsCoreBinary, want)
		}
	}
	if len(seen) != len(wantCore) {
		t.Fatalf("entry count mismatch: got %d, want %d", len(seen), len(wantCore))
	}
}

func TestCaptureSnapshot_MacOSAppBundleRootAnchoring(t *testing.T) {
	base := t.TempDir()
	appRoot := filepath.Join(base, "Antigravity.app")
	macOSDir := filepath.Join(appRoot, "Contents", "MacOS")
	resDir := filepath.Join(appRoot, "Contents", "Resources")
	sigDir := filepath.Join(appRoot, "Contents", "_CodeSignature")
	fwDir := filepath.Join(appRoot, "Contents", "Frameworks")
	for _, d := range []string{macOSDir, resDir, sigDir, fwDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	writeTestFile(t, filepath.Join(appRoot, "Contents", "Info.plist"), []byte("<plist></plist>"))
	writeTestFile(t, filepath.Join(macOSDir, "Antigravity"), []byte{0xCF, 0xFA, 0xED, 0xFE, 0x07, 0x00, 0x00, 0x01})
	writeTestFile(t, filepath.Join(fwDir, "libnode.dylib"), []byte("dylib-bytes"))
	writeTestFile(t, filepath.Join(resDir, "app.asar"), []byte("asar-v1"))
	writeTestFile(t, filepath.Join(resDir, "app.asar.bak"), []byte("asar-bak"))
	writeTestFile(t, filepath.Join(sigDir, "CodeResources"), []byte("sig-manifest"))

	// 故意传入 Contents/MacOS 作为 InstallDir，应自动向上锚定回 .app 根目录
	target := detector.TargetStatus{
		ID:             detector.TargetDesktop,
		Installed:      true,
		InstallDir:     macOSDir,
		ExecutablePath: filepath.Join(macOSDir, "Antigravity"),
	}
	snap, err := CaptureSnapshot(target)
	if err != nil {
		t.Fatalf("CaptureSnapshot failed: %v", err)
	}
	if filepath.Clean(snap.RootDir) != filepath.Clean(appRoot) {
		t.Fatalf("expected RootDir anchored to %q, got %q", appRoot, snap.RootDir)
	}

	var sawAsar, sawBak, sawMachO, sawDylib, sawSig bool
	for _, e := range snap.Entries {
		switch e.RelPath {
		case "Contents/Resources/app.asar":
			sawAsar = true
			if e.IsCoreBinary {
				t.Fatalf("Contents/Resources/app.asar must not be CoreBinary")
			}
		case "Contents/Resources/app.asar.bak":
			sawBak = true
			if !e.IsThirdParty {
				t.Fatalf("Contents/Resources/app.asar.bak must be marked IsThirdParty")
			}
		case "Contents/MacOS/Antigravity":
			sawMachO = true
			if !e.IsCoreBinary {
				t.Fatalf("Contents/MacOS/Antigravity Mach-O must be CoreBinary")
			}
		case "Contents/Frameworks/libnode.dylib":
			sawDylib = true
			if !e.IsCoreBinary {
				t.Fatalf("Contents/Frameworks/libnode.dylib must be CoreBinary")
			}
		case "Contents/_CodeSignature/CodeResources":
			sawSig = true
		}
	}
	if !sawAsar || !sawBak || !sawMachO || !sawDylib || !sawSig {
		t.Fatalf("missing expected .app bundle files: asar=%v bak=%v macho=%v dylib=%v sig=%v", sawAsar, sawBak, sawMachO, sawDylib, sawSig)
	}

	// 修改 app.asar 仅触发 IntactInstallDir=false 而不触发 IntactCoreBinaries=false
	writeTestFile(t, filepath.Join(resDir, "app.asar"), []byte("asar-v2"))
	repAsar, err := VerifyAgainst(snap, target)
	if err != nil {
		t.Fatal(err)
	}
	if repAsar.IntactInstallDir || !repAsar.IntactCoreBinaries {
		t.Fatalf("app.asar tamper mismatch: %+v", repAsar)
	}

	// 修改无扩展名 Mach-O 主程序必须触发 IntactCoreBinaries=false
	writeTestFile(t, filepath.Join(macOSDir, "Antigravity"), []byte{0xCF, 0xFA, 0xED, 0xFE, 0x99})
	repBin, err := VerifyAgainst(snap, target)
	if err != nil {
		t.Fatal(err)
	}
	if repBin.IntactInstallDir || repBin.IntactCoreBinaries {
		t.Fatalf("Mach-O tamper must break IntactCoreBinaries: %+v", repBin)
	}
}

func TestIsCoreBinary_MagicBoundariesAndDottedExtensions(t *testing.T) {
	dir := t.TempDir()
	resDir := filepath.Join(dir, "resources")
	if err := os.MkdirAll(resDir, 0o755); err != nil {
		t.Fatal(err)
	}

	elfMagic := []byte{0x7F, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00}
	// FINDING-4C / 4D: 带点号或自定义扩展名 .bin 的原生 ELF 二进制必须标记 IsCoreBinary=true
	writeTestFile(t, filepath.Join(dir, "agy_v1.0"), elfMagic)
	writeTestFile(t, filepath.Join(dir, "antigravity.bin"), elfMagic)
	// Mach-O Fat Binary 上界 nfat=20 合法
	writeTestFile(t, filepath.Join(dir, "fat_20"), []byte{0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 20})

	// FINDING-4A / 4B: 4 字节截断 0xCAFEBABE/0xBEBAFECA 与 Java 8 .class (major=52) 绝不误判为 IsCoreBinary
	writeTestFile(t, filepath.Join(dir, "trunc_cafe"), []byte{0xCA, 0xFE, 0xBA, 0xBE})
	writeTestFile(t, filepath.Join(dir, "trunc_beba"), []byte{0xBE, 0xBA, 0xFE, 0xCA})
	writeTestFile(t, filepath.Join(dir, "Java8"), []byte{0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 52})

	// .asar 与已知非二进制扩展名即使含 ELF 魔数也绝不标记 IsCoreBinary=true
	for _, rel := range []string{
		"resources/fake_elf.asar",
		"resources/app.json",
		"resources/bundle.js",
		"resources/style.css",
		"resources/icon.png",
		"resources/Info.plist",
		"resources/data.pak",
		"resources/cache.dat",
		"resources/app.bak",
	} {
		writeTestFile(t, filepath.Join(dir, filepath.FromSlash(rel)), elfMagic)
	}

	snap, err := CaptureSnapshot(detector.TargetStatus{
		ID:             detector.TargetDesktop,
		Installed:      true,
		InstallDir:     dir,
		ExecutablePath: filepath.Join(dir, "agy_v1.0"),
	})
	if err != nil {
		t.Fatalf("CaptureSnapshot failed: %v", err)
	}

	want := map[string]bool{
		"agy_v1.0":                true,
		"antigravity.bin":         true,
		"fat_20":                  true,
		"trunc_cafe":              false,
		"trunc_beba":              false,
		"Java8":                   false,
		"resources/fake_elf.asar": false,
		"resources/app.json":      false,
		"resources/bundle.js":     false,
		"resources/style.css":     false,
		"resources/icon.png":      false,
		"resources/Info.plist":    false,
		"resources/data.pak":      false,
		"resources/cache.dat":     false,
		"resources/app.bak":       false,
	}
	if len(snap.Entries) != len(want) {
		t.Fatalf("entry count mismatch: got %d, want %d", len(snap.Entries), len(want))
	}
	for _, e := range snap.Entries {
		exp, ok := want[e.RelPath]
		if !ok {
			t.Fatalf("unexpected entry %q", e.RelPath)
		}
		if e.IsCoreBinary != exp {
			t.Fatalf("entry %q IsCoreBinary=%v, want %v", e.RelPath, e.IsCoreBinary, exp)
		}
	}
}
