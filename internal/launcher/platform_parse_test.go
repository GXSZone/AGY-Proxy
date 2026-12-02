package launcher

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/agy-proxy/agy-proxy/internal/detector"
)

func TestParseDarwinInfoPlistExecutable_AndBundleResolve(t *testing.T) {
	xmlPlist := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>com.google.antigravity</string>
	<key>Nested</key>
	<dict>
		<key>CFBundleExecutable</key>
		<string>WrongNested</string>
	</dict>
	<key>CFBundleExecutable</key>
	<string>Antigravity</string>
</dict>
</plist>`

	exeName, err := parseDarwinInfoPlistExecutable(strings.NewReader(xmlPlist))
	if err != nil || exeName != "Antigravity" {
		t.Fatalf("parseDarwinInfoPlistExecutable got=(%q,%v), want Antigravity", exeName, err)
	}
	if _, err := parseDarwinInfoPlistExecutable(strings.NewReader("bplist00\x01\x02")); err == nil {
		t.Fatalf("expected error for binary plist")
	}

	// 构造真实临时 .app Bundle 验证 resolveMacOSAppBundleExecutable
	tmp := t.TempDir()
	appRoot := filepath.Join(tmp, "Antigravity.app")
	macOSDir := filepath.Join(appRoot, "Contents", "MacOS")
	if err := os.MkdirAll(macOSDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appRoot, "Contents", "Info.plist"), []byte(xmlPlist), 0o600); err != nil {
		t.Fatal(err)
	}
	realBin := filepath.Join(macOSDir, "Antigravity")
	if err := os.WriteFile(realBin, []byte("macho-stub"), 0o755); err != nil {
		t.Fatal(err)
	}

	got, err := resolveMacOSAppBundleExecutable(appRoot)
	if err != nil || filepath.Clean(got) != filepath.Clean(realBin) {
		t.Fatalf("resolveMacOSAppBundleExecutable(.app) got=(%q,%v), want %q", got, err, realBin)
	}

	// 常规文件原样返回
	gotDirect, err := resolveMacOSAppBundleExecutable(realBin)
	if err != nil || filepath.Clean(gotDirect) != filepath.Clean(realBin) {
		t.Fatalf("resolveMacOSAppBundleExecutable(direct) got=(%q,%v)", gotDirect, err)
	}

	// 普通非 .app 目录必须报错
	if _, err := resolveMacOSAppBundleExecutable(tmp); err == nil {
		t.Fatalf("expected error when passing plain directory")
	}
}

func TestReadProcEnvironFromFS_LinuxAndDarwinPSEww(t *testing.T) {
	// 1. Linux /proc/<pid>/environ 纯 Go fs.FS 解析
	memFS := fstest.MapFS{
		"1234/environ": {Data: []byte("HOME=/home/example\x00https_proxy=http://127.0.0.1:17890\x00XDG_CONFIG_HOME=/tmp/cfg\x00")},
	}
	env, ok := readProcEnvironFromFS(memFS, 1234)
	if !ok {
		t.Fatalf("expected readProcEnvironFromFS ok=true")
	}
	want := map[string]string{
		"HOME":            "/home/example",
		"HTTPS_PROXY":     "http://127.0.0.1:17890",
		"XDG_CONFIG_HOME": "/tmp/cfg",
	}
	if !reflect.DeepEqual(env, want) {
		t.Fatalf("readProcEnvironFromFS got=%+v, want=%+v", env, want)
	}
	if _, ok := readProcEnvironFromFS(memFS, 9999); ok {
		t.Fatalf("expected missing pid to return ok=false")
	}

	// 2. macOS ps eww 解析（含空格路径、含命令行 --proxy-server= 不污染 env、SIP 空输出容错）
	psOut := "COMMAND\n/Applications/Antigravity.app/Contents/MacOS/Antigravity --proxy-server=http://127.0.0.1:17890 HOME=/Users/a b/c HTTP_PROXY=http://127.0.0.1:17890 AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1"
	psEnv, psOK := parseDarwinPSEwwEnv(psOut)
	if !psOK {
		t.Fatalf("expected parseDarwinPSEwwEnv ok=true")
	}
	if psEnv["HOME"] != "/Users/a b/c" || psEnv["HTTP_PROXY"] != "http://127.0.0.1:17890" || psEnv["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"] != "1" {
		t.Fatalf("unexpected parseDarwinPSEwwEnv map: %+v", psEnv)
	}
	if _, bad := psEnv["--PROXY-SERVER"]; bad {
		t.Fatalf("CLI flag misparsed as env var: %+v", psEnv)
	}

	if _, ok := parseDarwinPSEwwEnv("/Applications/Antigravity.app/Contents/MacOS/Antigravity --user-data-dir=/tmp/x"); ok {
		t.Fatalf("expected SIP-stripped ps output without env vars to return ok=false")
	}
}

func TestShellSingleQuote_AndPOSIXShimAndNoDYLD(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/usr/local/bin/agy", "'/usr/local/bin/agy'"},
		{"/Users/O'Brien/My App/agy", "'/Users/O'\\''Brien/My App/agy'"},
		{"$HOME/`id`&中文", "'$HOME/`id`&中文'"},
	}
	for _, tc := range cases {
		if got := shellSingleQuote(tc.in); got != tc.want {
			t.Fatalf("shellSingleQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	shim := buildPOSIXCLIShimContent("/opt/O'Brien Tool/bin/agy", "http://127.0.0.1:17890", "localhost,127.0.0.1,::1")
	if !strings.HasPrefix(shim, "#!/usr/bin/env sh\n") ||
		!strings.Contains(shim, "unset http_proxy https_proxy all_proxy no_proxy\n") ||
		!strings.Contains(shim, "export HTTP_PROXY='http://127.0.0.1:17890'\n") ||
		!strings.Contains(shim, "export NODE_USE_ENV_PROXY='1'\n") ||
		!strings.Contains(shim, `exec '/opt/O'\''Brien Tool/bin/agy' "$@"`) {
		t.Fatalf("unexpected POSIX shim content:\n%s", shim)
	}

	// 验证 buildIsolatedEnvBlock 注入 XDG_* 且绝不注入 DYLD_* 动态库劫持变量
	dirs := ProfileDirs{
		Root:        "/tmp/profiles/p1",
		Home:        "/tmp/profiles/p1/home",
		Roaming:     "/tmp/profiles/p1/roaming",
		Local:       "/tmp/profiles/p1/local",
		Config:      "/tmp/profiles/p1/config",
		Data:        "/tmp/profiles/p1/data",
		Cache:       "/tmp/profiles/p1/cache",
		IDEData:     "/tmp/profiles/p1/ide-data",
		DesktopData: "/tmp/profiles/p1/desktop-data",
	}
	envBlock, keys := buildIsolatedEnvBlock("http://127.0.0.1:17890", "localhost,127.0.0.1", "/home/host", &Profile{ID: "p1"}, dirs)
	envMap := make(map[string]string, len(envBlock))
	for _, kv := range envBlock {
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			k := kv[:eq]
			if strings.HasPrefix(strings.ToUpper(k), "DYLD_") {
				t.Fatalf("forbidden DYLD_* env var detected in isolated env block: %s", kv)
			}
			envMap[k] = kv[eq+1:]
		}
	}
	for _, reqKey := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "HOME"} {
		if envMap[reqKey] == "" {
			t.Fatalf("missing required profile env key %s", reqKey)
		}
		foundKey := false
		for _, k := range keys {
			if k == reqKey {
				foundKey = true
				break
			}
		}
		if !foundKey {
			t.Fatalf("missing %s in InjectedEnvKeys: %v", reqKey, keys)
		}
	}

	// 验证 copyFileAtomicWithSHA256 在保留文件复制语义的同时不丢失内容
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src_bin")
	dst := filepath.Join(tmp, "dst_bin")
	if err := os.WriteFile(src, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := copyFileAtomicWithSHA256(src, dst); err != nil {
		t.Fatalf("copyFileAtomicWithSHA256 failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(dst); err != nil || st.Mode()&0o111 == 0 {
			t.Fatalf("expected executable bit preserved on POSIX, mode=%v err=%v", st.Mode(), err)
		}
	}
}

func TestParseDarwinPSEwwEnvWithCmd_AndCLIProcessEscapedSIP(t *testing.T) {
	// 1. expectedCmd 剥离与防 ProxyCommand= 误切分
	if env, ok := parseDarwinPSEwwEnvWithCmd("/usr/local/bin/agy run MODE=prod --flag", "/usr/local/bin/agy run MODE=prod --flag"); ok || len(env) != 0 {
		t.Fatalf("expected ok=false when ps eww only echoes expectedCmd with KEY=VAL arg, got env=%+v ok=%v", env, ok)
	}

	env, ok := parseDarwinPSEwwEnvWithCmd(
		"/usr/local/bin/agy run MODE=prod --flag GIT_SSH_COMMAND=ssh -o ProxyCommand=nc -F /tmp/cfg https_proxy=http://127.0.0.1:17890",
		"/usr/local/bin/agy run MODE=prod --flag",
	)
	if !ok {
		t.Fatalf("expected ok=true when valid env follows expectedCmd")
	}
	if _, polluted := env["MODE"]; polluted {
		t.Fatalf("CLI flag MODE=prod leaked into env: %+v", env)
	}
	if _, split := env["PROXYCOMMAND"]; split {
		t.Fatalf("ProxyCommand split into separate key: %+v", env)
	}
	if env["GIT_SSH_COMMAND"] != "ssh -o ProxyCommand=nc -F /tmp/cfg" || env["HTTPS_PROXY"] != "http://127.0.0.1:17890" {
		t.Fatalf("unexpected env parsed: %+v", env)
	}

	// 2. FINDING-3A: VMReadDenied=true 时绝不误报 agy 逃逸；VMReadDenied=false 时维持原有判定
	sipProc := detector.ProcessInfo{
		PID:          -1,
		Role:         "main",
		CommandLine:  "/usr/local/bin/agy chat",
		VMReadDenied: true,
	}
	if isCLIProcessEscaped(sipProc, false) {
		t.Fatalf("isCLIProcessEscaped falsely reported SIP/EACCES restricted process as escaped")
	}

	unrestrictedProc := detector.ProcessInfo{
		PID:          -1,
		Role:         "main",
		CommandLine:  "/usr/local/bin/agy chat",
		VMReadDenied: false,
	}
	if !isCLIProcessEscaped(unrestrictedProc, false) {
		t.Fatalf("expected unrestricted main CLI process with unreadable env and no --proxy-server to remain escaped=true")
	}

	flaggedProc := detector.ProcessInfo{
		PID:          -1,
		Role:         "main",
		CommandLine:  "/usr/local/bin/agy --proxy-server=http://127.0.0.1:17890",
		VMReadDenied: false,
	}
	if isCLIProcessEscaped(flaggedProc, false) {
		t.Fatalf("CLI process with --proxy-server flag must not be marked escaped")
	}
}
