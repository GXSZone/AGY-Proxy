package detector

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

func TestParseInfoPlist_XMLAndBinaryPlist(t *testing.T) {
	xmlData := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>com.google.antigravity</string>
	<key>CFBundleExecutable</key>
	<string>Antigravity</string>
	<key>NestedDict</key>
	<dict>
		<key>CFBundleShortVersionString</key>
		<string>99.9.9</string>
	</dict>
	<key>CFBundleShortVersionString</key>
	<string>2.36.0</string>
	<key>CFBundleVersion</key>
	<string>2360</string>
</dict>
</plist>`

	p, err := ParseInfoPlist(strings.NewReader(xmlData))
	if err != nil {
		t.Fatalf("ParseInfoPlist XML failed: %v", err)
	}
	if p.CFBundleIdentifier != "com.google.antigravity" ||
		p.CFBundleExecutable != "Antigravity" ||
		p.BestVersion() != "2.36.0" {
		t.Fatalf("unexpected InfoPlist parsed: %+v", p)
	}

	// 缺少 CFBundleShortVersionString 时回退 CFBundleVersion
	xmlFallback := `<plist version="1.0"><dict><key>CFBundleVersion</key><string>1.9.0</string></dict></plist>`
	p2, err := ParseInfoPlist(strings.NewReader(xmlFallback))
	if err != nil || p2.BestVersion() != "1.9.0" {
		t.Fatalf("InfoPlist BestVersion fallback failed: got %+v err=%v", p2, err)
	}

	// 二进制 plist 必须返回 ErrBinaryPlist
	if _, err := ParseInfoPlist(strings.NewReader("bplist00\x01\x02\x03")); !errors.Is(err, ErrBinaryPlist) {
		t.Fatalf("expected ErrBinaryPlist, got %v", err)
	}
}

func TestParseDesktopEntry_AndExtractExecBinary(t *testing.T) {
	raw := `
# Desktop file comment
[Desktop Entry]
Type=Application
Name=Antigravity IDE
Exec=env FOO=1 "/opt/Antigravity IDE/antigravity-ide" --no-sandbox %F
TryExec=/opt/Antigravity IDE/antigravity-ide
NoDisplay=false
Hidden=false

[Desktop Action new-window]
Name=New Window
Exec=/opt/Antigravity IDE/antigravity-ide --new-window
`
	de, err := ParseDesktopEntry(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseDesktopEntry failed: %v", err)
	}
	if de.Name != "Antigravity IDE" || de.Hidden || de.NoDisplay {
		t.Fatalf("unexpected DesktopEntry: %+v", de)
	}
	bin := ExtractDesktopExecBinary(de.Exec)
	if bin != "/opt/Antigravity IDE/antigravity-ide" {
		t.Fatalf("ExtractDesktopExecBinary got %q", bin)
	}

	// 反斜杠转义空格
	if got := ExtractDesktopExecBinary(`/opt/My\ App/antigravity %U`); got != "/opt/My App/antigravity" {
		t.Fatalf("escaped space exec binary got %q", got)
	}
}

func TestBuildMacOSProcSnapshot_SpaceBundleAndSIPTolerance(t *testing.T) {
	commOut := strings.Join([]string{
		"100 1 /Applications/Antigravity IDE.app/Contents/MacOS/Electron",
		"101 100 /Applications/Antigravity IDE.app/Contents/Frameworks/Electron Helper (Renderer).app/Contents/MacOS/Electron Helper (Renderer)",
		"102 100 /Users/example/.gemini/bin/agy",
		"200 1 /Applications/Antigravity.app/Contents/MacOS/Antigravity",
		"201 1 /Applications/Antigravity.app/Contents/MacOS/Antigravity",
	}, "\n")

	argsOut := strings.Join([]string{
		"100 /Applications/Antigravity IDE.app/Contents/MacOS/Electron --user-data-dir=/tmp/ide",
		"101 /Applications/Antigravity IDE.app/Contents/Frameworks/Electron Helper (Renderer).app/Contents/MacOS/Electron Helper (Renderer) --type=renderer",
		"102 /Users/example/.gemini/bin/agy --hub --hub-port=1234",
		"200 /Applications/Antigravity.app/Contents/MacOS/Antigravity --proxy-server=http://127.0.0.1:17890",
		"201 /Applications/Antigravity.app/Contents/MacOS/Antigravity",
	}, "\n")

	readEnv := func(pid int, cmd string) (map[string]string, string, bool) {
		switch pid {
		case 100:
			return ParseMacOSPSEnviron([]byte(cmd+" HOME=/Users/example/Library/Application Support HTTPS_PROXY=http://127.0.0.1:17890"), cmd)
		case 102:
			return ParseMacOSPSEnviron([]byte(cmd+" HTTP_PROXY=http://127.0.0.1:17890"), cmd)
		case 200:
			// --proxy-server=... 绝不能被误当作环境变量，仅真实环境变量键被识别
			return ParseMacOSPSEnviron([]byte("/Applications/Antigravity.app/Contents/MacOS/Antigravity --proxy-server=http://127.0.0.1:17890 PATH=/usr/bin HTTPS_PROXY=http://127.0.0.1:17890"), cmd)
		case 201:
			// 模拟 SIP 拒绝对环境变量的读取（无 KEY=VAL 输出）
			return ParseMacOSPSEnviron([]byte("/Applications/Antigravity.app/Contents/MacOS/Antigravity"), cmd)
		default:
			return nil, cmd, false
		}
	}

	snap, _, err := BuildMacOSProcSnapshot(strings.NewReader(commOut), strings.NewReader(argsOut), readEnv)
	if err != nil {
		t.Fatalf("BuildMacOSProcSnapshot failed: %v", err)
	}

	p100 := snap.byPID[100]
	if p100 == nil || p100.ExePath != "/Applications/Antigravity IDE.app/Contents/MacOS/Electron" {
		t.Fatalf("unexpected macOS IDE proc 100: %+v", p100)
	}
	if p100.Env["HOME"] != "/Users/example/Library/Application Support" {
		t.Fatalf("space-containing env HOME not preserved: %+v", p100.Env)
	}
	if p100.VMReadDenied {
		t.Fatalf("expected VMReadDenied=false for PID 100")
	}

	p200 := snap.byPID[200]
	if p200 == nil || p200.Env["HTTPS_PROXY"] != "http://127.0.0.1:17890" {
		t.Fatalf("unexpected PID 200 env: %+v", p200)
	}
	if _, badFlag := p200.Env["--PROXY-SERVER"]; badFlag {
		t.Fatalf("CLI flag misparsed as env var: %+v", p200.Env)
	}

	p201 := snap.byPID[201]
	if p201 == nil || !p201.VMReadDenied {
		t.Fatalf("expected VMReadDenied=true when SIP strips ps eww env for PID 201, got %+v", p201)
	}

	// 验证分类树可正确识别无 .exe 后缀的 macOS 进程
	results := []TargetStatus{
		{ID: TargetDesktop, DisplayName: "Antigravity", Installed: true, InstallDir: "/Applications/Antigravity.app", ExecutablePath: "/Applications/Antigravity.app/Contents/MacOS/Antigravity"},
		{ID: TargetIDE, DisplayName: "Antigravity IDE", Installed: true, InstallDir: "/Applications/Antigravity IDE.app", ExecutablePath: "/Applications/Antigravity IDE.app/Contents/MacOS/Electron"},
		{ID: TargetCLI, DisplayName: "Antigravity CLI (agy)", Installed: true, InstallDir: "/Users/example/.gemini/bin", ExecutablePath: "/Users/example/.gemini/bin/agy"},
	}
	attachAndClassifyProcesses(results, config.DefaultConfig(), true, snap, nil)
	if !results[1].Running || !reflect.DeepEqual(results[1].MainPIDs, []int{100}) {
		t.Fatalf("macOS IDE classification failed: %+v", results[1])
	}
	ideRoles := roleMap(results[1].Processes)
	if ideRoles[101] != "renderer" || ideRoles[102] != "hub" {
		t.Fatalf("unexpected macOS IDE child roles: %v", ideRoles)
	}
	if results[2].Running {
		t.Fatalf("IDE child agy --hub must not leak to CLI target: %+v", results[2])
	}
}

type permDeniedEnvironFS struct {
	fs.FS
	deniedPaths map[string]bool
}

func (p permDeniedEnvironFS) Open(name string) (fs.File, error) {
	if p.deniedPaths[name] {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return p.FS.Open(name)
}

func TestBuildProcSnapshotFromFS_LinuxProcTreeAndPIDReuse(t *testing.T) {
	// 验证 comm 含空格与括号（如 "(Web Content)"）和第 22 字段 starttime
	statLine := func(pid int, comm string, ppid int, start int64) []byte {
		// pid (comm) S ppid pgrp session tty_nr tpgid flags minflt cminflt majflt cmajflt utime stime cutime cstime priority nice num_threads itrealvalue starttime vsize
		return []byte(
			strings.Join([]string{
				strconvItoa(pid),
				"(" + comm + ")",
				"S",
				strconvItoa(ppid),
				"1 1 0 -1 4194304 100 0 0 0 1 1 0 0 20 0 4 0",
				strconvItoa(int(start)),
				"1024",
			}, " "),
		)
	}

	memFS := fstest.MapFS{
		"100/stat":    {Data: statLine(100, "antigravity", 1, 1000)},
		"100/cmdline": {Data: []byte("/opt/Antigravity/antigravity\x00--proxy-server=http://127.0.0.1:17890\x00")},
		"100/environ": {Data: []byte("HTTPS_PROXY=http://127.0.0.1:17890\x00NO_PROXY=localhost\x00")},

		// comm 含括号与空格的 renderer
		"101/stat":    {Data: statLine(101, "Antigravity (Renderer)", 100, 1010)},
		"101/cmdline": {Data: []byte("/opt/Antigravity/antigravity\x00--type=renderer\x00")},
		"101/environ": {Data: []byte("HOME=/home/example\x00")},

		// Linux node 无 .exe 后缀
		"102/stat":    {Data: statLine(102, "node", 100, 1020)},
		"102/cmdline": {Data: []byte("/opt/Antigravity/resources/node\x00/opt/Antigravity/sidecar_sdk/index.js\x00")},
		"102/environ": {Data: []byte("HTTP_PROXY=http://127.0.0.1:17890\x00")},

		// PID 复用：starttime 500 < 父进程 1000，绝不可挂载
		"103/stat":    {Data: statLine(103, "unrelated", 100, 500)},
		"103/cmdline": {Data: []byte("/usr/bin/unrelated\x00")},
		"103/environ": {Data: []byte("PATH=/usr/bin\x00")},

		// 独立 CLI agy（权限拒绝 environ -> VMReadDenied=true）
		"300/stat":    {Data: statLine(300, "agy", 1, 2000)},
		"300/cmdline": {Data: []byte("/home/example/.gemini/bin/agy\x00chat\x00")},
		"300/environ": {Data: []byte("ignored")},
	}

	wrappedFS := permDeniedEnvironFS{
		FS:          memFS,
		deniedPaths: map[string]bool{"300/environ": true},
	}

	exeMap := map[string]string{
		"100": "/opt/Antigravity/antigravity",
		"101": "/opt/Antigravity/antigravity",
		"102": "/opt/Antigravity/resources/node",
		"103": "/usr/bin/unrelated",
		"300": "/home/example/.gemini/bin/agy",
	}

	snap, _, err := BuildProcSnapshotFromFS(context.Background(), wrappedFS, func(pid string) string {
		return exeMap[pid]
	})
	if err != nil {
		t.Fatalf("BuildProcSnapshotFromFS failed: %v", err)
	}

	results := []TargetStatus{
		{ID: TargetDesktop, DisplayName: "Antigravity", Installed: true, InstallDir: "/opt/Antigravity", ExecutablePath: "/opt/Antigravity/antigravity"},
		{ID: TargetIDE, DisplayName: "Antigravity IDE", Installed: false},
		{ID: TargetCLI, DisplayName: "Antigravity CLI (agy)", Installed: true, InstallDir: "/home/example/.gemini/bin", ExecutablePath: "/home/example/.gemini/bin/agy"},
	}
	attachAndClassifyProcesses(results, config.DefaultConfig(), true, snap, nil)

	desk := results[0]
	if !desk.Running || !desk.ProxyEnvActive || !reflect.DeepEqual(desk.MainPIDs, []int{100}) {
		t.Fatalf("unexpected Linux desktop classification: %+v", desk)
	}
	roles := roleMap(desk.Processes)
	if roles[101] != "renderer" || roles[102] != "node" {
		t.Fatalf("unexpected Linux desktop child roles: %v", roles)
	}
	if _, leaked := roles[103]; leaked {
		t.Fatalf("Linux starttime PID reuse guard failed: 103 leaked into desktop")
	}

	cli := results[2]
	if !cli.Running || !reflect.DeepEqual(cli.MainPIDs, []int{300}) {
		t.Fatalf("unexpected Linux CLI classification: %+v", cli)
	}
	if !snap.byPID[300].VMReadDenied {
		t.Fatalf("expected VMReadDenied=true for EACCES /proc/300/environ")
	}
	if len(cli.Processes) != 1 || !cli.Processes[0].VMReadDenied {
		t.Fatalf("expected VMReadDenied=true propagated to ProcessInfo, got %+v", cli.Processes)
	}
}

func TestIsSelfGeneratedCLIShim(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)

	shimPath := filepath.Join(dir, ".agy-proxy", "bin", "agy")
	if err := os.MkdirAll(filepath.Dir(shimPath), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, shimPath, []byte("#!/usr/bin/env sh\nexport NODE_USE_ENV_PROXY='1'\nexport ALL_PROXY='http://127.0.0.1:17890'\nexec '/usr/bin/agy' \"$@\"\n"))
	if !isSelfGeneratedCLIShim(shimPath) {
		t.Fatalf("expected ~/.agy-proxy/bin/agy to be detected as self shim")
	}

	// 另存路径同样应凭脚本内容识别为 shim，而真实二进制不被误判
	otherShim := filepath.Join(dir, "other_bin", "agy")
	if err := os.MkdirAll(filepath.Dir(otherShim), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, otherShim, []byte("#!/usr/bin/env sh\nexport ALL_PROXY='http://127.0.0.1:17890'\nexport NODE_USE_ENV_PROXY='1'\n"))
	if !isSelfGeneratedCLIShim(otherShim) {
		t.Fatalf("expected shell shim marker script to be detected")
	}

	realBin := filepath.Join(dir, ".gemini", "bin", "agy")
	if err := os.MkdirAll(filepath.Dir(realBin), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, realBin, []byte{0x7F, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00})
	if isSelfGeneratedCLIShim(realBin) {
		t.Fatalf("real ELF agy binary falsely marked as shim")
	}
}

func strconvItoa(v int) string {
	if v == 0 {
		return "0"
	}
	var neg bool
	if v < 0 {
		neg = true
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func TestParseMacOSPSEnviron_ExpectedCmdStripAndKeyBoundaries(t *testing.T) {
	// 1. FINDING-1A: 命令行参数含 MODE=prod，剥离 expectedCmd 后尾段为空，必须判定 vmDenied=true
	env1, cmd1, denied1 := ParseMacOSPSEnviron(
		[]byte("/usr/local/bin/agy run MODE=prod --flag"),
		"/usr/local/bin/agy run MODE=prod --flag",
	)
	if !denied1 || len(env1) != 0 || cmd1 != "/usr/local/bin/agy run MODE=prod --flag" {
		t.Fatalf("expected vmDenied=true when ps eww matches expectedCmd with KEY=VAL flag, got env=%+v cmd=%q denied=%v", env1, cmd1, denied1)
	}

	// 2. 剥离 expectedCmd 后尾段带真实环境变量，MODE=prod 不得污染 env
	env2, cmd2, denied2 := ParseMacOSPSEnviron(
		[]byte("/usr/local/bin/agy run MODE=prod --flag HTTPS_PROXY=http://127.0.0.1:17890"),
		"/usr/local/bin/agy run MODE=prod --flag",
	)
	if denied2 || env2["HTTPS_PROXY"] != "http://127.0.0.1:17890" {
		t.Fatalf("unexpected parse after stripping expectedCmd: env=%+v cmd=%q denied=%v", env2, cmd2, denied2)
	}
	if _, polluted := env2["MODE"]; polluted {
		t.Fatalf("CLI flag MODE=prod leaked into env: %+v", env2)
	}

	// 3. FINDING-1B: GIT_SSH_COMMAND 值内含混合大小写 ProxyCommand= 不得误切分；小写白名单应保留
	env3, _, denied3 := ParseMacOSPSEnviron(
		[]byte("/usr/local/bin/agy run GIT_SSH_COMMAND=ssh -o ProxyCommand=nc -F /tmp/cfg http_proxy=http://127.0.0.1:17890 home=/Users/demo"),
		"/usr/local/bin/agy run",
	)
	if denied3 {
		t.Fatalf("expected denied=false for valid env segment")
	}
	if env3["GIT_SSH_COMMAND"] != "ssh -o ProxyCommand=nc -F /tmp/cfg" {
		t.Fatalf("GIT_SSH_COMMAND split unexpectedly: got %q", env3["GIT_SSH_COMMAND"])
	}
	if _, bad := env3["PROXYCOMMAND"]; bad {
		t.Fatalf("ProxyCommand falsely treated as separate env key: %+v", env3)
	}
	if env3["HTTP_PROXY"] != "http://127.0.0.1:17890" || env3["HOME"] != "/Users/demo" {
		t.Fatalf("expected lowercase whitelist keys parsed: %+v", env3)
	}

	// 4. macOS ProcessInfo 必须透传 VMReadDenied=true
	commOut := "201 1 /Users/example/.gemini/bin/agy\n"
	argsOut := "201 /Users/example/.gemini/bin/agy chat MODE=prod\n"
	snap, _, err := BuildMacOSProcSnapshot(strings.NewReader(commOut), strings.NewReader(argsOut), func(pid int, cmd string) (map[string]string, string, bool) {
		return ParseMacOSPSEnviron([]byte(cmd), cmd)
	})
	if err != nil {
		t.Fatalf("BuildMacOSProcSnapshot failed: %v", err)
	}
	results := []TargetStatus{
		{ID: TargetDesktop},
		{ID: TargetIDE},
		{ID: TargetCLI, Installed: true, InstallDir: "/Users/example/.gemini/bin", ExecutablePath: "/Users/example/.gemini/bin/agy"},
	}
	attachAndClassifyProcesses(results, config.DefaultConfig(), true, snap, nil)
	if len(results[2].Processes) != 1 || !results[2].Processes[0].VMReadDenied {
		t.Fatalf("expected macOS SIP ProcessInfo.VMReadDenied=true, got %+v", results[2].Processes)
	}
}

func TestExtractDesktopExecBinary_EnvOptionsAndFlags(t *testing.T) {
	cases := []struct {
		exec string
		want string
	}{
		{`/bin/env FOO=bar /opt/antigravity/antigravity`, `/opt/antigravity/antigravity`},
		{`env -i FOO=bar /opt/antigravity/antigravity`, `/opt/antigravity/antigravity`},
		{`env --ignore-environment -u DISPLAY -C /tmp FOO=1 /opt/agy --flag`, `/opt/agy`},
		{`/usr/bin/env -0 --unset=HOME -S "/opt/My App/antigravity" %U`, `/opt/My App/antigravity`},
		{`env -iu VAR /opt/agy`, `/opt/agy`},
		{`env -- /opt/antigravity-ide --no-sandbox`, `/opt/antigravity-ide`},
	}
	for _, tc := range cases {
		if got := ExtractDesktopExecBinary(tc.exec); got != tc.want {
			t.Fatalf("ExtractDesktopExecBinary(%q) = %q, want %q", tc.exec, got, tc.want)
		}
	}
}
