//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
)

// ============================================================================
// Tier 2 后半部分私有辅助（全部以 t2/T2 为前缀，禁止与 tier1_*.go 重名）
// ============================================================================

func t2StripJSONComments(src string) string {
	var out strings.Builder
	inString := false
	escaped := false
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if inString {
			out.WriteByte(ch)
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inString = false
			}
			continue
		}
		if ch == '"' {
			inString = true
			out.WriteByte(ch)
			continue
		}
		if ch == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				i += 2
				for i < len(src) && src[i] != '\n' {
					i++
				}
				if i < len(src) {
					out.WriteByte('\n')
				}
				continue
			}
			if src[i+1] == '*' {
				i += 2
				for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
					i++
				}
				i++
				continue
			}
		}
		out.WriteByte(ch)
	}
	return out.String()
}

func t2ContainsHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func t2CheckJSBalanced(src string) error {
	var stack []rune
	inSingle := false
	inDouble := false
	inTemplate := false
	inLineComment := false
	inBlockComment := false
	escaped := false

	runes := []rune(src)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if inLineComment {
			if r == '\n' {
				inLineComment = false
			}
			continue
		}
		if inBlockComment {
			if r == '*' && i+1 < len(runes) && runes[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if inSingle || inDouble || inTemplate {
			if escaped {
				escaped = false
				continue
			}
			if r == '\\' {
				escaped = true
				continue
			}
			if inSingle && r == '\'' {
				inSingle = false
			} else if inDouble && r == '"' {
				inDouble = false
			} else if inTemplate && r == '`' {
				inTemplate = false
			}
			continue
		}
		if r == '/' && i+1 < len(runes) {
			if runes[i+1] == '/' {
				inLineComment = true
				i++
				continue
			}
			if runes[i+1] == '*' {
				inBlockComment = true
				i++
				continue
			}
		}
		switch r {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inTemplate = true
		case '(', '[', '{':
			stack = append(stack, r)
		case ')', ']', '}':
			if len(stack) == 0 {
				return fmt.Errorf("unexpected closing %q", r)
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if (r == ')' && top != '(') || (r == ']' && top != '[') || (r == '}' && top != '{') {
				return fmt.Errorf("mismatched %q for %q", r, top)
			}
		}
	}
	if len(stack) != 0 {
		return fmt.Errorf("unclosed delimiters: %v", string(stack))
	}
	return nil
}

func t2IsTextFileExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".exe", ".dll", ".so", ".dylib", ".asar", ".vsix", ".zip", ".gz", ".png", ".jpg", ".jpeg", ".ico", ".gif", ".woff", ".woff2", ".ttf", ".bin", ".pdb", ".obj", ".a":
		return false
	}
	return true
}

// ============================================================================
// F8: 隔离启动器边界与异常 (T2-F08-01 .. T2-F08-05，严禁 t.Parallel())
// ============================================================================

func TestT2_F08_LauncherEdge(t *testing.T) {
	t.Run("T2-F08-01_LaunchMissingTarget", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second,
			"launch", "--target", "antigravity", "--proxy-addr", "127.0.0.1:18080", "--json")
		t2AssertNoPanic(t, res, "T2-F08-01")
		if res.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when launching missing target, got 0\nstdout:\n%s", res.Stdout)
		}
		if !t2ContainsAnyFold(res.Stdout+" "+res.Stderr, "not installed", "not found", "missing", "未安装", "未找到") {
			t.Fatalf("expected missing target error message, got stdout=%s stderr=%s", res.Stdout, res.Stderr)
		}
	})

	t.Run("T2-F08-02_LaunchInvalidProxyAddr", func(t *testing.T) {
		sb := NewFullSandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second,
			"launch", "--target", "agy", "--proxy-addr", "not_a_host_port", "--json")
		t2AssertNoPanic(t, res, "T2-F08-02")
		if res.ExitCode == 0 {
			t.Fatalf("expected non-zero exit for invalid --proxy-addr, got 0")
		}
	})

	t.Run("T2-F08-03_LaunchSpacePathAndQuotedArgs", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{
			WithDesktop:   true,
			DesktopRelDir: "My App Dir",
		})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
		t2SetupConfigWithUpstream(t, sb, "http", hp.Addr(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		repPath := filepath.Join(sb.Root, "sp_r.json")
		res := RunCLI(t, sb.Env(), 12*time.Second,
			"launch", "--target", "antigravity", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
			"--", "--report-file", repPath, "--tag", "a b")
		t2AssertNoPanic(t, res, "T2-F08-03")
		if res.ExitCode != 0 {
			t.Fatalf("launch with space path failed: %d\nstdout:\n%s\nstderr:\n%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		raw, err := os.ReadFile(repPath)
		if err != nil {
			t.Fatalf("read stub report %s: %v", repPath, err)
		}
		var rep t2StubReport
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatalf("unmarshal stub report: %v", err)
		}
		foundArg := false
		for _, a := range rep.Args {
			if a == "a b" {
				foundArg = true
				break
			}
		}
		if !foundArg {
			t.Fatalf("expected quoted arg \"a b\" preserved intact, got Args=%v", rep.Args)
		}
	})

	t.Run("T2-F08-04_NoProxyLoopbackPrevention", func(t *testing.T) {
		plainTarget := NewMockHTTPTarget(t, TargetOptions{PlainHTTP: true})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
		sb := NewSandbox(t, SandboxOptions{WithDesktop: true})
		t2SetupConfigWithUpstream(t, sb, "http", hp.Addr(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		_, gwBefore := sh.Client.ProxyStats(t)
		repPath := filepath.Join(sb.Root, "np.json")
		res := RunCLI(t, sb.Env(), 12*time.Second,
			"launch", "--target", "antigravity", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
			"--", "--report-file", repPath, "--http-get", plainTarget.URLDirect("/ping"))
		if res.ExitCode != 0 {
			t.Fatalf("launch failed: %d\nstdout:\n%s\nstderr:\n%s", res.ExitCode, res.Stdout, res.Stderr)
		}

		raw, err := os.ReadFile(repPath)
		if err != nil {
			t.Fatalf("read stub report: %v", err)
		}
		var rep t2StubReport
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatal(err)
		}
		noProxy := rep.Env["NO_PROXY"]
		if noProxy == "" {
			noProxy = rep.Env["no_proxy"]
		}
		for _, required := range []string{"127.0.0.1", "localhost", "::1"} {
			if !strings.Contains(strings.ToLower(noProxy), required) {
				t.Fatalf("expected NO_PROXY to contain %q, got %q", required, noProxy)
			}
		}
		if plainTarget.HitCount() != 1 {
			t.Fatalf("expected loopback request to reach local target directly once, hits=%d", plainTarget.HitCount())
		}
		_, gwAfter := sh.Client.ProxyStats(t)
		if gwAfter.TotalConns != gwBefore.TotalConns {
			t.Fatalf("loopback request unexpectedly entered gateway! before=%d after=%d", gwBefore.TotalConns, gwAfter.TotalConns)
		}
	})

	t.Run("T2-F08-05_TargetNonZeroExitCode42", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithCLI: true})
		res := RunCLI(t, sb.Env(), 10*time.Second,
			"launch", "--target", "agy", "--proxy-addr", "127.0.0.1:18080", "--wait",
			"--", "--exit-code", "42")
		t2AssertNoPanic(t, res, "T2-F08-05")
		if res.ExitCode == 0 {
			t.Fatalf("expected launcher --wait to propagate/report non-zero exit for exit code 42")
		}
		if res.Duration > 8*time.Second {
			t.Fatalf("launcher hung waiting for short exit-42 child: %s", res.Duration)
		}
		// 确认无句柄泄漏占锁，可在沙盒根目录创建并立即删除探针文件
		probe := filepath.Join(sb.Root, "lock_check.tmp")
		writeSandboxFile(t, probe, []byte("ok"))
		if err := os.Remove(probe); err != nil {
			t.Fatalf("unexpected file lock after launch wait exit: %v", err)
		}
	})
}

// ============================================================================
// F9: IDE 用户级代理协同边界与异常 (T2-F09-01 .. T2-F09-05)
// ============================================================================

func TestT2_F09_IDESyncProxyEdge(t *testing.T) {
	t.Run("T2-F09-01_CorruptSettingsProtected", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithIDE: true})
		corrupt := []byte("{broken json")
		writeSandboxFile(t, sb.IDESettingsPath(), corrupt)

		res := RunCLI(t, sb.Env(), 10*time.Second,
			"ide", "sync-proxy", "--enable", "--proxy-addr", "127.0.0.1:18080", "--json")
		t2AssertNoPanic(t, res, "T2-F09-01")
		if res.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when settings.json is corrupt")
		}
		after, err := os.ReadFile(sb.IDESettingsPath())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after, corrupt) {
			t.Fatalf("corrupt settings.json was overwritten! got %q", string(after))
		}
	})

	t.Run("T2-F09-02_JSONCCommentsAndTrailingCommas", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithIDE: true})
		jsonc := "// user comment\n{\n  \"editor.fontSize\": 14,\n}"
		writeSandboxFile(t, sb.IDESettingsPath(), []byte(jsonc))

		enRes := RunCLI(t, sb.Env(), 10*time.Second,
			"ide", "sync-proxy", "--enable", "--proxy-addr", "127.0.0.1:18080", "--json")
		if enRes.ExitCode != 0 {
			t.Fatalf("enable on JSONC settings failed: %d\nstdout:\n%s\nstderr:\n%s", enRes.ExitCode, enRes.Stdout, enRes.Stderr)
		}
		rawEn, err := os.ReadFile(sb.IDESettingsPath())
		if err != nil {
			t.Fatal(err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(rawEn, &parsed); err != nil {
			t.Fatalf("settings.json after enable not valid JSON: %v\n%s", err, string(rawEn))
		}
		if parsed["http.proxy"] != "http://127.0.0.1:18080" {
			t.Fatalf("expected http.proxy set, got %v", parsed)
		}
		if parsed["editor.fontSize"] != float64(14) {
			t.Fatalf("expected editor.fontSize=14 preserved, got %v", parsed)
		}

		disRes := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--disable", "--json")
		if disRes.ExitCode != 0 {
			t.Fatalf("disable after JSONC failed: %d %s", disRes.ExitCode, disRes.Stderr)
		}
		rawDis, err := os.ReadFile(sb.IDESettingsPath())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(rawDis), "editor.fontSize") || !strings.Contains(string(rawDis), "14") {
			t.Fatalf("expected editor.fontSize preserved after disable, got %s", string(rawDis))
		}
	})

	t.Run("T2-F09-03_IdempotentEnableAndDisable", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithIDE: true})
		writeSandboxFile(t, sb.IDESettingsPath(), []byte(`{"a":1}`))

		for i := 0; i < 2; i++ {
			r := RunCLI(t, sb.Env(), 10*time.Second,
				"ide", "sync-proxy", "--enable", "--proxy-addr", "127.0.0.1:18080", "--json")
			if r.ExitCode != 0 {
				t.Fatalf("enable #%d failed: %d %s", i+1, r.ExitCode, r.Stderr)
			}
		}

		d1 := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--disable", "--json")
		if d1.ExitCode != 0 {
			t.Fatalf("disable #1 failed: %d %s", d1.ExitCode, d1.Stderr)
		}
		raw1, err := os.ReadFile(sb.IDESettingsPath())
		if err != nil {
			t.Fatal(err)
		}
		var m1 map[string]any
		if err := json.Unmarshal(raw1, &m1); err != nil {
			t.Fatal(err)
		}
		if _, hasProxy := m1["http.proxy"]; hasProxy || m1["a"] != float64(1) {
			t.Fatalf("expected restored original {\"a\":1}, got %v", m1)
		}

		d2 := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--disable", "--json")
		t2AssertNoPanic(t, d2, "T2-F09-03-disable2")
		if d2.ExitCode != 0 {
			t.Fatalf("idempotent disable #2 failed: %d %s", d2.ExitCode, d2.Stderr)
		}
	})

	t.Run("T2-F09-04_RestoreProxySupportOff", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithIDE: true})
		writeSandboxJSON(t, sb.IDESettingsPath(), map[string]any{
			"http.proxySupport": "off",
		})

		en := RunCLI(t, sb.Env(), 10*time.Second,
			"ide", "sync-proxy", "--enable", "--proxy-addr", "127.0.0.1:18080", "--json")
		if en.ExitCode != 0 {
			t.Fatalf("enable failed: %d %s", en.ExitCode, en.Stderr)
		}
		rawEn, _ := os.ReadFile(sb.IDESettingsPath())
		var mEn map[string]any
		_ = json.Unmarshal(rawEn, &mEn)
		if mEn["http.proxySupport"] != "on" && mEn["http.proxySupport"] != "override" {
			t.Fatalf("expected http.proxySupport switched to on/override, got %v", mEn["http.proxySupport"])
		}

		dis := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--disable", "--json")
		if dis.ExitCode != 0 {
			t.Fatalf("disable failed: %d %s", dis.ExitCode, dis.Stderr)
		}
		rawDis, err := os.ReadFile(sb.IDESettingsPath())
		if err != nil {
			t.Fatal(err)
		}
		var mDis map[string]any
		if err := json.Unmarshal(rawDis, &mDis); err != nil {
			t.Fatal(err)
		}
		if val, exists := mDis["http.proxySupport"]; !exists || val != "off" {
			t.Fatalf("expected http.proxySupport accurately restored to \"off\", got %v (exists=%v)", val, exists)
		}
	})

	t.Run("T2-F09-05_DisableWithoutBackup", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		r1 := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--disable", "--json")
		t2AssertNoPanic(t, r1, "T2-F09-05-empty")
		if r1.ExitCode != 0 {
			t.Fatalf("expected exit 0 when disabling without backup/settings, got %d %s", r1.ExitCode, r1.Stderr)
		}

		writeSandboxJSON(t, sb.IDESettingsPath(), map[string]any{
			"http.proxy":     "http://127.0.0.1:18080",
			"editor.tabSize": 2,
		})
		r2 := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--disable", "--json")
		t2AssertNoPanic(t, r2, "T2-F09-05-manual")
		if r2.ExitCode != 0 {
			t.Fatalf("expected exit 0 when disabling manual settings without backup, got %d %s", r2.ExitCode, r2.Stderr)
		}
		raw, err := os.ReadFile(sb.IDESettingsPath())
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if m["editor.tabSize"] != float64(2) {
			t.Fatalf("expected editor.tabSize=2 preserved, got %v", m)
		}
	})
}

// ============================================================================
// F10: CLI Shim 边界与异常 (T2-F10-01 .. T2-F10-05，严禁 t.Parallel())
// ============================================================================

func TestT2_F10_CLIShimEdge(t *testing.T) {
	t.Run("T2-F10-01_MissingAgyRefusesInstall", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--install", "--shim-dir", sb.ShimDir, "--json")
		t2AssertNoPanic(t, res, "T2-F10-01")
		if res.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when installing shim without agy.exe")
		}
		if _, err := os.Stat(filepath.Join(sb.ShimDir, "agy.cmd")); err == nil {
			t.Fatalf("agy.cmd must not be created when agy.exe is missing")
		}
	})

	t.Run("T2-F10-02_SpaceAndChineseAgyPath", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		customAgy := filepath.Join(sb.Root, "工具 目录", "agy.exe")
		copyStubWithTag(t, customAgy, "cli-chinese-space")

		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json"); r.ExitCode != 0 {
			t.Fatalf("config init failed: %d %s", r.ExitCode, r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second,
			"config", "set", "--listen", "127.0.0.1:18080", "--target-override", "agy="+customAgy, "--json"); r.ExitCode != 0 {
			t.Fatalf("config set override failed: %d %s", r.ExitCode, r.Stderr)
		}

		res := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--install", "--shim-dir", sb.ShimDir, "--json")
		if res.ExitCode != 0 {
			t.Fatalf("shim install failed for space+unicode path: %d\nstdout:\n%s\nstderr:\n%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		shimPath := filepath.Join(sb.ShimDir, "agy.cmd")
		cmdBytes, err := os.ReadFile(shimPath)
		if err != nil {
			t.Fatalf("read agy.cmd: %v", err)
		}
		if !strings.Contains(string(cmdBytes), `"`+customAgy+`"`) {
			t.Fatalf("expected quoted target path %q in agy.cmd:\n%s", customAgy, string(cmdBytes))
		}

		cmdLine := fmt.Sprintf(`cmd.exe /s /c ""%s" --version"`, shimPath)
		execRes := RunBinaryWithCmdLine(t, "cmd.exe", sb.Env(), 10*time.Second, cmdLine)
		if execRes.ExitCode != 0 || !strings.Contains(execRes.Stdout, "agy-stub version") {
			t.Fatalf("executing agy.cmd with space+unicode path failed: code=%d stdout=%q stderr=%q",
				execRes.ExitCode, execRes.Stdout, execRes.Stderr)
		}
	})

	t.Run("T2-F10-03_IdempotentInstallAndRemove", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithCLI: true})
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json"); r.ExitCode != 0 {
			t.Fatal(r.Stderr)
		}
		for i := 0; i < 2; i++ {
			r := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--install", "--shim-dir", sb.ShimDir, "--json")
			if r.ExitCode != 0 {
				t.Fatalf("shim install #%d failed: %d %s", i+1, r.ExitCode, r.Stderr)
			}
		}
		for i := 0; i < 2; i++ {
			r := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--remove", "--shim-dir", sb.ShimDir, "--json")
			t2AssertNoPanic(t, r, fmt.Sprintf("T2-F10-03-remove-%d", i+1))
			if r.ExitCode != 0 {
				t.Fatalf("shim remove #%d failed: %d %s", i+1, r.ExitCode, r.Stderr)
			}
		}
		if _, err := os.Stat(filepath.Join(sb.ShimDir, "agy.cmd")); !os.IsNotExist(err) {
			t.Fatalf("expected agy.cmd removed cleanly, stat err=%v", err)
		}
	})

	t.Run("T2-F10-04_PreciseEscapeDetectionMixedProcesses", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithCLI: true})
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json"); r.ExitCode != 0 {
			t.Fatal(r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "set", "--listen", "127.0.0.1:18080", "--json"); r.ExitCode != 0 {
			t.Fatal(r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--install", "--shim-dir", sb.ShimDir, "--json"); r.ExitCode != 0 {
			t.Fatalf("shim install failed: %d %s", r.ExitCode, r.Stderr)
		}
		shimPath := filepath.Join(sb.ShimDir, "agy.cmd")

		rA := filepath.Join(sb.Root, "shim-proc.json")
		rB := filepath.Join(sb.Root, "escaped-proc.json")

		cmdLineA := fmt.Sprintf(`cmd.exe /s /c ""%s" --ready-file "%s" --sleep 15s"`, shimPath, rA)
		pA := StartManagedProcessWithCmdLine(t, "cmd.exe", sb.Env(), cmdLineA)
		pB := StartManagedProcess(t, sb.CLIExe, sb.Env(), "--ready-file", rB, "--sleep", "15s")
		defer pA.KillAndWait()
		defer pB.KillAndWait()

		rfA := t2WaitForReadyFile(t, rA, 6*time.Second)
		rfB := t2WaitForReadyFile(t, rB, 6*time.Second)

		res := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--check-escape", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("check-escape failed: %d %s", res.ExitCode, res.Stderr)
		}
		dto := MustUnmarshalJSON[CLIShimDTO](t, res.Stdout)
		var sawA, sawB bool
		for _, ep := range dto.EscapedProcesses {
			if ep.PID == rfA.PID {
				sawA = true
			}
			if ep.PID == rfB.PID {
				sawB = true
			}
		}
		if !sawB {
			t.Fatalf("expected unproxied agy.exe PID %d in EscapedProcesses, got %+v", rfB.PID, dto.EscapedProcesses)
		}
		if sawA {
			t.Fatalf("proxied shim agy.exe PID %d must NOT be reported as escaped, got %+v", rfA.PID, dto.EscapedProcesses)
		}
	})

	t.Run("T2-F10-05_UnwritableShimDirFails", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithCLI: true})
		notADir := filepath.Join(sb.Root, "not_a_dir")
		writeSandboxFile(t, notADir, []byte("file-blocker"))

		res := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--install", "--shim-dir", notADir, "--json")
		t2AssertNoPanic(t, res, "T2-F10-05")
		if res.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when --shim-dir is a regular file")
		}
	})
}

// ============================================================================
// F11: 桌面端 CDP 汉化边界与异常 (T2-F11-01 .. T2-F11-05)
// ============================================================================

func TestT2_F11_DesktopCDPI18nEdge(t *testing.T) {
	t.Run("T2-F11-01_MissingDevToolsActivePort", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithDesktop: true})
		res := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity", "--json")
		t2AssertNoPanic(t, res, "T2-F11-01")
		if res.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when DevToolsActivePort is missing, stdout=%s", res.Stdout)
		}
		if !t2ContainsAnyFold(res.Stdout+" "+res.Stderr, "devtools", "port", "调试端口", "未启用", "启动") {
			t.Fatalf("expected helpful debug port hint, got stdout=%s stderr=%s", res.Stdout, res.Stderr)
		}
	})

	t.Run("T2-F11-02_CorruptOrUnreachableActivePort", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithDesktop: true})
		writeSandboxFile(t, sb.DesktopActivePortPath(), []byte("not_a_port\n/devtools/browser/x\n"))
		r1 := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity", "--json")
		t2AssertNoPanic(t, r1, "T2-F11-02-corrupt")
		if r1.ExitCode == 0 {
			t.Fatalf("expected non-zero exit for non-numeric DevToolsActivePort")
		}

		deadAddr := t2ReserveDeadAddr(t)
		_, deadPort := t2SplitHostPortInt(t, deadAddr)
		writeSandboxFile(t, sb.DesktopActivePortPath(), []byte(fmt.Sprintf("%d\n/devtools/browser/x\n", deadPort)))
		r2 := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity", "--json")
		t2AssertNoPanic(t, r2, "T2-F11-02-unreachable")
		if r2.ExitCode == 0 {
			t.Fatalf("expected non-zero exit for unreachable DevToolsActivePort %d", deadPort)
		}
	})

	t.Run("T2-F11-03_NoPageTargetsInCDP", func(t *testing.T) {
		cdp := NewMockCDPServer(t, CDPTarget{
			ID:    "sw-only",
			Type:  "service_worker",
			Title: "Worker",
			URL:   "http://127.0.0.1/sw.js",
		})
		sb := NewSandbox(t, SandboxOptions{WithDesktop: true})

		res := RunCLI(t, sb.Env(), 10*time.Second,
			"i18n", "apply", "--target", "antigravity", "--cdp-port", strconv.Itoa(cdp.Port()), "--json")
		t2AssertNoPanic(t, res, "T2-F11-03")
		if res.ExitCode == 0 {
			dto := MustUnmarshalJSON[I18nActionDTO](t, res.Stdout)
			if dto.Applied {
				t.Fatalf("must not claim Applied=true when no page targets exist: %+v", dto)
			}
		}
		if len(cdp.RecordsForType("service_worker")) != 0 {
			t.Fatalf("must NEVER inject scripts into service_worker targets, got %d records", len(cdp.RecordsForType("service_worker")))
		}
	})

	t.Run("T2-F11-04_DOMPhysicalIsolationRules", func(t *testing.T) {
		cdp := NewMockCDPServer(t)
		sb := NewSandbox(t, SandboxOptions{WithDesktop: true})

		res := RunCLI(t, sb.Env(), 10*time.Second,
			"i18n", "apply", "--target", "antigravity", "--cdp-port", strconv.Itoa(cdp.Port()), "--json")
		if res.ExitCode != 0 {
			t.Fatalf("i18n apply failed: %d %s", res.ExitCode, res.Stderr)
		}
		scripts := cdp.Scripts()
		if len(scripts) == 0 {
			t.Fatalf("expected captured CDP scripts > 0")
		}
		joined := strings.Join(scripts, "\n")

		nodeBin, err := exec.LookPath("node")
		if err != nil {
			// 无 Node 时降级至严格静态结构断言（严禁 t.Skip）
			t.Log("node not found, fallback to static JS assertion")
			if err := t2CheckJSBalanced(joined); err != nil {
				t.Fatalf("injected JS delimiter check failed: %v", err)
			}
			if !t2ContainsHan(joined) {
				t.Fatalf("expected Chinese dictionary entries in injected JS")
			}
			for _, guard := range []string{"INPUT", "TEXTAREA", "CODE", "PRE", "data-markdown-root"} {
				if !strings.Contains(joined, guard) {
					t.Fatalf("missing physical isolation guard %q in injected JS", guard)
				}
			}
			return
		}

		// 若 Node 可用，构造轻量 DOM Mock Harness 验证普通文本汉化 + 受保护节点物理免疫
		harness := fmt.Sprintf(`
const vm = require('vm');
const injected = %s;

function makeNode(nodeType, tagName, value, attrs, parent) {
  const n = {
    nodeType,
    tagName: tagName || '',
    nodeName: tagName || '#text',
    nodeValue: value || '',
    textContent: value || '',
    parentElement: parent && parent.nodeType === 1 ? parent : null,
    parentNode: parent || null,
    childNodes: [],
    children: [],
    attributes: attrs || {},
    isConnected: true,
    isContentEditable: !!(attrs && attrs.contenteditable === 'true'),
    getAttribute(k) { return (this.attributes && Object.prototype.hasOwnProperty.call(this.attributes, k)) ? this.attributes[k] : null; },
    hasAttribute(k) { return !!(this.attributes && Object.prototype.hasOwnProperty.call(this.attributes, k)); },
    closest(sel) {
      let cur = this.nodeType === 1 ? this : this.parentElement;
      const parts = String(sel).split(',').map(s => s.trim()).filter(Boolean);
      while (cur) {
        for (const p of parts) {
          if (p.startsWith('[') && p.endsWith(']')) {
            const attr = p.slice(1, -1).split('=')[0].trim();
            if (cur.hasAttribute(attr)) return cur;
          } else if (p.startsWith('.')) {
            const cls = (cur.attributes.class || '').split(/\s+/);
            if (cls.includes(p.slice(1))) return cur;
          } else if (cur.tagName && cur.tagName.toUpperCase() === p.toUpperCase()) {
            return cur;
          }
        }
        cur = cur.parentElement;
      }
      return null;
    },
    matches(sel) { return this.closest(sel) === this; },
    appendChild(c) { c.parentNode = this; if (this.nodeType === 1) c.parentElement = this; this.childNodes.push(c); if (c.nodeType === 1) this.children.push(c); return c; },
    querySelectorAll() { return []; },
    querySelector() { return null; }
  };
  return n;
}

const root = makeNode(1, 'BODY', '', {}, null);
const normalWords = ['Settings', 'File', 'Edit', 'View', 'Search', 'Save', 'Cancel', 'Proxy', 'Language', 'Help', 'General'];
const normalTexts = [];
for (const w of normalWords) {
  const span = makeNode(1, 'SPAN', '', {}, root);
  const txt = makeNode(3, '', w, {}, span);
  span.appendChild(txt);
  root.appendChild(span);
  normalTexts.push({ orig: w, node: txt });
}

const protectedSpecs = [
  { tag: 'TEXTAREA', attrs: {} },
  { tag: 'CODE', attrs: {} },
  { tag: 'PRE', attrs: {} },
  { tag: 'DIV', attrs: { 'data-markdown-root': '1' } },
  { tag: 'DIV', attrs: { 'contenteditable': 'true' } },
  { tag: 'INPUT', attrs: { type: 'text', value: 'Settings' } }
];
const protectedNodes = [];
for (const spec of protectedSpecs) {
  const el = makeNode(1, spec.tag, '', spec.attrs, root);
  root.appendChild(el);
  for (const w of normalWords) {
    const txt = makeNode(3, '', w, {}, el);
    el.appendChild(txt);
    protectedNodes.push({ tag: spec.tag, orig: w, node: txt });
  }
}

function walkText(node, out) {
  if (node.nodeType === 3) out.push(node);
  for (const c of node.childNodes) walkText(c, out);
}

const sandbox = {
  window: null,
  globalThis: null,
  console,
  setTimeout: (fn) => { return 1; },
  clearTimeout: () => {},
  Node: { TEXT_NODE: 3, ELEMENT_NODE: 1 },
  NodeFilter: { SHOW_TEXT: 4, FILTER_ACCEPT: 1, FILTER_REJECT: 2, FILTER_SKIP: 3 },
  MutationObserver: class { observe() {} disconnect() {} },
  document: {
    body: root,
    documentElement: root,
    readyState: 'complete',
    addEventListener: () => {},
    removeEventListener: () => {},
    createTreeWalker(start, what, filter) {
      const list = [];
      walkText(start || root, list);
      let idx = -1;
      return {
        nextNode() {
          while (++idx < list.length) {
            const n = list[idx];
            if (filter && typeof filter.acceptNode === 'function') {
              if (filter.acceptNode(n) !== 1) continue;
            }
            return n;
          }
          return null;
        }
      };
    }
  }
};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
vm.runInNewContext(injected, sandbox);

const translated = normalTexts.filter(x => x.node.nodeValue !== x.orig && /[\u4e00-\u9fff]/.test(x.node.nodeValue));
if (translated.length === 0) {
  console.error('NO_NORMAL_NODE_TRANSLATED');
  process.exit(2);
}
for (const p of protectedNodes) {
  if (p.node.nodeValue !== p.orig) {
    console.error('PROTECTED_NODE_MUTATED:' + p.tag + ':' + p.orig + '->' + p.node.nodeValue);
    process.exit(3);
  }
}
console.log('DOM_ISOLATION_OK:' + translated.length);
`, t2MustJSONString(t, joined))

		harnessPath := filepath.Join(sb.Root, "dom_isolation_check.js")
		writeSandboxFile(t, harnessPath, []byte(harness))
		nodeRes := RunBinary(t, nodeBin, sb.Env(), 10*time.Second, harnessPath)
		if nodeRes.ExitCode != 0 {
			t.Fatalf("node DOM physical isolation harness failed (code=%d):\nstdout:\n%s\nstderr:\n%s",
				nodeRes.ExitCode, nodeRes.Stdout, nodeRes.Stderr)
		}
	})

	t.Run("T2-F11-05_CDPServerDisconnectedMidway", func(t *testing.T) {
		cdp := NewMockCDPServer(t)
		sb := NewSandbox(t, SandboxOptions{WithDesktop: true})
		portArg := strconv.Itoa(cdp.Port())

		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity", "--cdp-port", portArg, "--json"); r.ExitCode != 0 {
			t.Fatalf("initial i18n apply failed: %d %s", r.ExitCode, r.Stderr)
		}
		cdp.Close()

		stRes := RunCLI(t, sb.Env(), 5*time.Second, "i18n", "status", "--target", "antigravity", "--cdp-port", portArg, "--json")
		t2AssertNoPanic(t, stRes, "T2-F11-05-status")
		if stRes.Duration >= 4*time.Second {
			t.Fatalf("i18n status hung on closed CDP port: %s", stRes.Duration)
		}

		rvRes := RunCLI(t, sb.Env(), 5*time.Second, "i18n", "revert", "--target", "antigravity", "--cdp-port", portArg, "--json")
		t2AssertNoPanic(t, rvRes, "T2-F11-05-revert")
		if rvRes.Duration >= 4*time.Second {
			t.Fatalf("i18n revert hung on closed CDP port: %s", rvRes.Duration)
		}
	})
}

func t2MustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ============================================================================
// F12: IDE 汉化挂载边界与异常 (T2-F12-01 .. T2-F12-05)
// ============================================================================

func TestT2_F12_IDELocalizationEdge(t *testing.T) {
	t.Run("T2-F12-01_CorruptArgvJSONProtected", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithIDE: true})
		corrupt := []byte("{invalid")
		writeSandboxFile(t, sb.IDEArgvPath(), corrupt)

		res := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json")
		t2AssertNoPanic(t, res, "T2-F12-01")
		if res.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when argv.json is corrupt")
		}
		after, err := os.ReadFile(sb.IDEArgvPath())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after, corrupt) {
			t.Fatalf("corrupt argv.json overwritten! got %q", string(after))
		}
	})

	t.Run("T2-F12-02_PreserveArgvFieldsAndJSONC", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithIDE: true})
		writeSandboxFile(t, sb.IDEArgvPath(), []byte("// keep me\n{\"enable-crash-reporter\": true}"))

		ap := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json")
		if ap.ExitCode != 0 {
			t.Fatalf("apply failed: %d %s", ap.ExitCode, ap.Stderr)
		}
		rawAp, err := os.ReadFile(sb.IDEArgvPath())
		if err != nil {
			t.Fatal(err)
		}
		var mAp map[string]any
		if err := json.Unmarshal([]byte(t2StripJSONComments(string(rawAp))), &mAp); err != nil {
			t.Fatalf("argv.json after apply unmarshal: %v\nraw=%s", err, string(rawAp))
		}
		if mAp["enable-crash-reporter"] != true || mAp["locale"] != "zh-cn" {
			t.Fatalf("expected enable-crash-reporter=true and locale=zh-cn, got %v", mAp)
		}

		rv := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "revert", "--target", "antigravity_ide", "--json")
		if rv.ExitCode != 0 {
			t.Fatalf("revert failed: %d %s", rv.ExitCode, rv.Stderr)
		}
		rawRv, err := os.ReadFile(sb.IDEArgvPath())
		if err != nil {
			t.Fatal(err)
		}
		var mRv map[string]any
		if err := json.Unmarshal([]byte(t2StripJSONComments(string(rawRv))), &mRv); err != nil {
			t.Fatalf("argv.json after revert unmarshal: %v\nraw=%s", err, string(rawRv))
		}
		if mRv["enable-crash-reporter"] != true {
			t.Fatalf("expected enable-crash-reporter=true preserved after revert, got %v", mRv)
		}
		if mRv["locale"] == "zh-cn" {
			t.Fatalf("expected locale zh-cn reverted, got %v", mRv)
		}
	})

	t.Run("T2-F12-03_CoexistWithOfficialLanguagePack", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithIDE: true})
		officialPkg := filepath.Join(sb.IDEUserExtensionsDir(), "ms-ceintl.vscode-language-pack-zh-hans-1.90.0", "package.json")
		writeSandboxJSON(t, officialPkg, map[string]any{
			"name":     "vscode-language-pack-zh-hans",
			"version":  "1.90.0",
			"sentinel": "keep-intact",
		})
		beforeHash := FileSHA256(t, officialPkg)

		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
			t.Fatalf("apply failed: %d %s", r.ExitCode, r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "revert", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
			t.Fatalf("revert failed: %d %s", r.ExitCode, r.Stderr)
		}

		if FileSHA256(t, officialPkg) != beforeHash {
			t.Fatalf("official language pack modified or deleted during apply/revert")
		}
	})

	t.Run("T2-F12-04_EmptyAndMissingCustomDictPath", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithIDE: true})
		emptyDict := filepath.Join(sb.Root, "empty_dict.json")
		writeSandboxFile(t, emptyDict, []byte("{}"))

		t2WriteConfig(t, sb, map[string]any{
			"listen_addr": "127.0.0.1:0",
			"localization": map[string]any{
				"manage_ide_locale": true,
				"custom_dict_path":  emptyDict,
			},
		})
		r1 := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json")
		t2AssertNoPanic(t, r1, "T2-F12-04-empty-dict")
		if r1.ExitCode != 0 {
			t.Fatalf("expected apply with empty {} custom_dict_path to succeed, got %d %s", r1.ExitCode, r1.Stderr)
		}

		// 不存在路径测试容错（不得 panic，清晰返回错误或回退内置词典）
		t2WriteConfig(t, sb, map[string]any{
			"listen_addr": "127.0.0.1:0",
			"localization": map[string]any{
				"manage_ide_locale": true,
				"custom_dict_path":  filepath.Join(sb.Root, "missing_dict.json"),
			},
		})
		r2 := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json")
		t2AssertNoPanic(t, r2, "T2-F12-04-missing-dict")
		if r2.ExitCode != 0 && strings.TrimSpace(r2.Stdout+r2.Stderr) == "" {
			t.Fatalf("expected readable error if rejecting missing custom_dict_path")
		}
	})

	t.Run("T2-F12-05_IdempotentApplyAndRevert", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithIDE: true})
		for i := 0; i < 2; i++ {
			r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json")
			if r.ExitCode != 0 {
				t.Fatalf("apply #%d failed: %d %s", i+1, r.ExitCode, r.Stderr)
			}
		}
		for i := 0; i < 2; i++ {
			r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "revert", "--target", "antigravity_ide", "--json")
			t2AssertNoPanic(t, r, fmt.Sprintf("T2-F12-05-revert-%d", i+1))
			if r.ExitCode != 0 {
				t.Fatalf("revert #%d failed: %d %s", i+1, r.ExitCode, r.Stderr)
			}
		}

		ideDotDir := filepath.Join(sb.UserProfile, ".antigravity-ide")
		_ = filepath.WalkDir(ideDotDir, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".tmp") {
				t.Fatalf("leftover .tmp file found: %s", path)
			}
			return nil
		})
	})
}

// ============================================================================
// F13: CLI 中文交互与边界报告边界 (T2-F13-01 .. T2-F13-05)
// ============================================================================

func TestT2_F13_CLIRunAndBoundariesEdge(t *testing.T) {
	t.Run("T2-F13-01_RunMissingAgy", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "run", "--", "--version")
		t2AssertNoPanic(t, res, "T2-F13-01")
		if res.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when running without agy.exe")
		}
		combined := res.Stdout + "\n" + res.Stderr
		if !t2ContainsHan(combined) || !t2ContainsAnyFold(combined, "未找到", "未安装", "找不到", "agy") {
			t.Fatalf("expected Chinese error prompt for missing agy, got:\n%s", combined)
		}
	})

	t.Run("T2-F13-02_RunPassthroughUnknownFlagAndExitCode", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithCLI: true})
		t2WriteConfig(t, sb, map[string]any{
			"listen_addr": "127.0.0.1:18080",
			"upstream": map[string]any{
				"type": "http",
				"host": "127.0.0.1",
				"port": 18888,
			},
		})
		repPath := filepath.Join(sb.Root, "run_passthrough.json")
		res := RunCLI(t, sb.Env(), 10*time.Second,
			"run", "--", "--report-file", repPath, "--unknown-flag-xyz", "--exit-code", "7")
		t2AssertNoPanic(t, res, "T2-F13-02")
		if res.ExitCode != 7 {
			t.Fatalf("expected propagated exit code 7, got %d\nstdout:\n%s\nstderr:\n%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		raw, err := os.ReadFile(repPath)
		if err != nil {
			t.Fatalf("read stub report: %v", err)
		}
		var rep t2StubReport
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatal(err)
		}
		foundFlag := false
		for _, a := range rep.Args {
			if a == "--unknown-flag-xyz" {
				foundFlag = true
				break
			}
		}
		if !foundFlag {
			t.Fatalf("expected --unknown-flag-xyz passed through to agy.exe, got %v", rep.Args)
		}
	})

	t.Run("T2-F13-03_RunEmptyUpstreamWarning", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithCLI: true})
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json"); r.ExitCode != 0 {
			t.Fatal(r.Stderr)
		}
		res := RunCLI(t, sb.Env(), 10*time.Second, "run", "--", "--version")
		t2AssertNoPanic(t, res, "T2-F13-03")
		combined := res.Stdout + "\n" + res.Stderr
		if !t2ContainsAnyFold(combined, "未配置", "上游") {
			t.Fatalf("expected explicit Chinese warning for unconfigured upstream, got:\n%s", combined)
		}
	})

	t.Run("T2-F13-04_BoundariesOnEmptySandbox", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "boundaries", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("boundaries failed on empty sandbox: %d %s", res.ExitCode, res.Stderr)
		}
		dto := MustUnmarshalJSON[I18nBoundariesResponseDTO](t, res.Stdout)
		if len(dto.Targets) != 3 {
			t.Fatalf("expected 3 boundary reports even on empty sandbox, got %d", len(dto.Targets))
		}
	})

	t.Run("T2-F13-05_StatusUnknownTarget", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "status", "--target", "unknown_app", "--json")
		t2AssertNoPanic(t, res, "T2-F13-05")
		if res.ExitCode != 2 {
			t.Fatalf("expected exit code 2 for unknown --target, got %d\nstdout:\n%s\nstderr:\n%s",
				res.ExitCode, res.Stdout, res.Stderr)
		}
		combined := res.Stdout + " " + res.Stderr
		for _, valid := range []string{"antigravity", "antigravity_ide", "agy"} {
			if !strings.Contains(combined, valid) {
				t.Fatalf("expected error message to list valid target %q, got:\n%s", valid, combined)
			}
		}
	})
}

// ============================================================================
// F14: WebUI HTTP API 边界与异常 (T2-F14-01 .. T2-F14-05)
// ============================================================================

func TestT2_F14_WebUIAPISecurityEdge(t *testing.T) {
	t.Run("T2-F14-01_MissingOrWrongToken", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		c0, cfgBefore := sh.Client.GetConfig(t)
		if c0 != http.StatusOK {
			t.Fatalf("initial GetConfig failed: %d", c0)
		}

		payload := map[string]any{"listen_addr": "127.0.0.1:19999"}
		c1, _ := sh.Client.SetConfig(t, payload, WithToken(""))
		if c1 != http.StatusUnauthorized && c1 != http.StatusForbidden {
			t.Fatalf("expected 401/403 when token missing, got %d", c1)
		}

		c2, _ := sh.Client.SetConfig(t, payload, WithToken("wrong-token"))
		if c2 != http.StatusUnauthorized && c2 != http.StatusForbidden {
			t.Fatalf("expected 401/403 when POST token wrong, got %d", c2)
		}

		c3, _, _ := sh.Client.Do(t, http.MethodGet, "/api/v1/config", nil, WithToken("wrong-token"))
		if c3 != http.StatusUnauthorized && c3 != http.StatusForbidden {
			t.Fatalf("expected 401/403 when GET /api/v1/config token wrong, got %d", c3)
		}

		_, cfgAfter := sh.Client.GetConfig(t)
		if cfgAfter.ListenAddr != cfgBefore.ListenAddr {
			t.Fatalf("unauthorized request mutated config! before=%q after=%q", cfgBefore.ListenAddr, cfgAfter.ListenAddr)
		}
	})

	t.Run("T2-F14-02_CrossOriginCSRFBlocked", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		_, cfgBefore := sh.Client.GetConfig(t)

		origins := []string{
			"https://evil.example.com",
			"null",
			"http://127.0.0.1:9999",
		}
		writeEndpoints := []struct {
			path string
			body any
		}{
			{path: "/api/v1/config", body: map[string]any{"listen_addr": "127.0.0.1:19999"}},
			{path: "/api/v1/launch", body: map[string]any{"target_id": "antigravity"}},
			{path: "/api/v1/i18n/apply", body: map[string]any{"target_id": "antigravity_ide"}},
			{path: "/api/v1/shutdown", body: map[string]any{}},
		}

		for _, origin := range origins {
			for _, ep := range writeEndpoints {
				code, rawBody, _ := sh.Client.Do(t, http.MethodPost, ep.path, ep.body, WithOrigin(origin))
				if code != http.StatusForbidden {
					t.Fatalf("expected 403 Forbidden for POST %s with Origin=%q (even with valid token), got %d body=%s",
						ep.path, origin, code, string(rawBody))
				}
			}
		}

		_, cfgAfter := sh.Client.GetConfig(t)
		if cfgAfter.ListenAddr != cfgBefore.ListenAddr {
			t.Fatalf("CSRF request mutated config! before=%q after=%q", cfgBefore.ListenAddr, cfgAfter.ListenAddr)
		}
		if _, err := os.Stat(sb.IDEArgvPath()); !os.IsNotExist(err) {
			t.Fatalf("CSRF /api/v1/i18n/apply unexpectedly wrote argv.json: stat err=%v", err)
		}
		hCode, _ := sh.Client.Health(t)
		if hCode != http.StatusOK {
			t.Fatalf("CSRF /api/v1/shutdown unexpectedly killed or degraded server, health=%d", hCode)
		}
	})

	t.Run("T2-F14-03_InvalidJSONAndOversizedPayload", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		c1, _ := sh.Client.SetConfig(t, nil, WithRawBody([]byte("{bad json")))
		if c1 != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid JSON body, got %d", c1)
		}

		bigBody := bytes.Repeat([]byte("x"), 2<<20)
		c2, _ := sh.Client.SetConfig(t, nil, WithRawBody(bigBody))
		if c2 != http.StatusRequestEntityTooLarge && c2 != http.StatusBadRequest {
			t.Fatalf("expected 413/400 for 2MB oversized body, got %d", c2)
		}

		hCode, _ := sh.Client.Health(t)
		if hCode != http.StatusOK {
			t.Fatalf("expected health endpoint 200 after bad payloads, got %d", hCode)
		}
	})

	t.Run("T2-F14-04_UnknownRouteAndMethodNotAllowed", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		c1, b1, _ := sh.Client.Do(t, http.MethodGet, "/api/v1/not_exist", nil)
		if c1 != http.StatusNotFound {
			t.Fatalf("expected 404 for unknown route, got %d", c1)
		}
		if strings.Contains(string(b1), "goroutine ") || strings.Contains(string(b1), "panic:") {
			t.Fatalf("stack trace leaked in 404 body: %s", string(b1))
		}

		c2, b2, _ := sh.Client.Do(t, http.MethodDelete, "/api/v1/health", nil)
		if c2 != http.StatusMethodNotAllowed && c2 != http.StatusNotFound {
			t.Fatalf("expected 405/404 for DELETE /api/v1/health, got %d", c2)
		}
		if strings.Contains(string(b2), "goroutine ") || strings.Contains(string(b2), "panic:") {
			t.Fatalf("stack trace leaked in 405 body: %s", string(b2))
		}
	})

	t.Run("T2-F14-05_ConcurrentReadsDuringShutdown", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		stopSignal := make(chan struct{})
		errCh := make(chan error, 10)
		var wg sync.WaitGroup

		for i := 0; i < 10; i++ {
			idx := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := NewWebUIClient(sh.Ready.WebUIAddr, sh.Ready.Token)
				for {
					select {
					case <-stopSignal:
						return
					default:
					}
					path := "/api/v1/targets"
					if idx%2 == 1 {
						path = "/api/v1/proxy/stats"
					}
					req, _ := http.NewRequest(http.MethodGet, c.BaseURL+path, nil)
					req.Header.Set("X-AGY-Token", c.Token)
					resp, err := c.HTTP.Do(req)
					if err != nil {
						// shutdown 期间连接干净断开属正常现象
						return
					}
					resp.Body.Close()
					if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusServiceUnavailable {
						errCh <- fmt.Errorf("unexpected status %d during shutdown", resp.StatusCode)
						return
					}
				}
			}()
		}

		time.Sleep(50 * time.Millisecond)
		exitCode := sh.Stop(t)
		close(stopSignal)
		wg.Wait()
		close(errCh)

		for err := range errCh {
			t.Fatal(err)
		}
		if exitCode != 0 {
			t.Fatalf("expected clean exit 0 on shutdown under concurrent load, got %d", exitCode)
		}
		stderrText := strings.ToLower(sh.Stderr.String())
		if strings.Contains(stderrText, "panic:") || strings.Contains(stderrText, "fatal error:") {
			t.Fatalf("server panicked during concurrent shutdown:\n%s", sh.Stderr.String())
		}
	})
}

// ============================================================================
// F15: 构建与发布合规边界与异常 (T2-F15-01 .. T2-F15-05)
// ============================================================================

func TestT2_F15_ComplianceAndASTEdge(t *testing.T) {
	t.Run("T2-F15-01_NoPersonalUsernameOrHomePath", func(t *testing.T) {
		curProfile := strings.TrimSpace(os.Getenv("USERPROFILE"))
		curUser := strings.TrimSpace(os.Getenv("USERNAME"))

		placeholderUsers := map[string]bool{
			"yourname":      true,
			"your-user":     true,
			"yourusername":  true,
			"username":      true,
			"user":          true,
			"example":       true,
			"administrator": true,
			"public":        true,
			"default":       true,
			"runneradmin":   true,
			"admin":         true,
			"test":          true,
			"demo":          true,
		}
		// 支持匹配含空格/点号的英文用户名目录段与非空白用户名，同时排除紧邻中英文标点/括号及空格后的非 ASCII 汉字文本，
		// 并对尾部英文句点做裁剪后严格比对白名单（防止首词碰撞绕过及文档句末误报）
		winUserRe := regexp.MustCompile("(?i)[a-z]:[\\\\/]+" + "users[\\\\/]+([^\\s\\\\/\"'\\x60<>()（）\\[\\]{},，。;；:：!！?？]+(?: +[a-z0-9._-]+)*)")

		err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if !t2IsTextFileExt(path) {
				return nil
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil || bytes.IndexByte(raw, 0) >= 0 {
				return nil
			}
			text := string(raw)
			lowText := strings.ToLower(text)

			if curProfile != "" && len(curProfile) > 3 && strings.Contains(lowText, strings.ToLower(curProfile)) {
				t.Errorf("personal USERPROFILE path leaked in %s", path)
			}
			if curUser != "" && len(curUser) >= 2 {
				uLow := strings.ToLower(curUser)
				if strings.Contains(lowText, `\users\`+uLow) || strings.Contains(lowText, `/users/`+uLow) {
					t.Errorf("personal username path leaked in %s", path)
				}
			}
			for _, m := range winUserRe.FindAllStringSubmatch(text, -1) {
				if len(m) == 2 {
					fullUserSeg := strings.ToLower(strings.TrimRight(strings.TrimSpace(m[1]), "."))
					if !placeholderUsers[fullUserSeg] {
						t.Errorf("non-placeholder Windows user home path %q found in %s", m[0], path)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk repoRoot failed: %v", err)
		}
	})

	t.Run("T2-F15-02_NoHardcodedPrivateProxyPorts", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("config init failed: %d %s", res.ExitCode, res.Stderr)
		}
		dto := MustUnmarshalJSON[ConfigDTO](t, res.Stdout)
		if dto.Upstream.Host != "" || dto.Upstream.Port != 0 || dto.Upstream.Type != "" {
			t.Fatalf("default config must leave upstream empty, got %+v", dto.Upstream)
		}

		// 扫描 internal/config 与 cmd/ 非测试源代码，确保不硬编码私人代理端口（保留对 internal/diag 只读候选表的豁免）
		// 使用算术拼接避免在测试文件自身触发字面量误报
		forbiddenPorts := map[int]bool{
			7000 + 890:  true,
			7000 + 891:  true,
			7000 + 897:  true,
			10000 + 808: true,
			10000 + 809: true,
			10000 + 81:  true,
			20000 + 171: true,
		}
		portStrMatchers := make(map[int]*regexp.Regexp, len(forbiddenPorts))
		for p := range forbiddenPorts {
			pStr := strconv.Itoa(p)
			// 匹配独立端口字符串、":port" 或非数字分隔的端口字符串（避免误伤 17890 等超集数字）
			portStrMatchers[p] = regexp.MustCompile(`(?:^|[^0-9])` + regexp.QuoteMeta(pStr) + `(?:$|[^0-9])`)
		}
		scanDirs := []string{
			filepath.Join(repoRoot, "internal", "config"),
			filepath.Join(repoRoot, "cmd"),
		}
		fset := token.NewFileSet()
		for _, dir := range scanDirs {
			if _, err := os.Stat(dir); os.IsNotExist(err) {
				continue
			}
			err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
					return nil
				}
				af, parseErr := parser.ParseFile(fset, path, nil, 0)
				if parseErr != nil {
					return parseErr
				}
				ast.Inspect(af, func(n ast.Node) bool {
					lit, ok := n.(*ast.BasicLit)
					if !ok {
						return true
					}
					switch lit.Kind {
					case token.INT:
						if v, convErr := strconv.Atoi(lit.Value); convErr == nil && forbiddenPorts[v] {
							t.Errorf("forbidden private proxy port integer literal %d in %s", v, path)
						}
					case token.STRING:
						if unq, uErr := strconv.Unquote(lit.Value); uErr == nil {
							for p, re := range portStrMatchers {
								if re.MatchString(unq) {
									t.Errorf("forbidden private proxy port string %q (matched port %d) in %s", unq, p, path)
								}
							}
						}
					}
					return true
				})
				return nil
			})
			if err != nil {
				t.Fatalf("AST port scan %s: %v", dir, err)
			}
		}
	})

	t.Run("T2-F15-03_NoLeakedSecretsOrPrivateKeys", func(t *testing.T) {
		patterns := []*regexp.Regexp{
			regexp.MustCompile("ghp" + "_[A-Za-z0-9]{20,}"),
			regexp.MustCompile("github_" + "pat_[A-Za-z0-9_]{20,}"),
			regexp.MustCompile("\\bsk" + "-(?:proj-)?[A-Za-z0-9_-]{20,}"),
			regexp.MustCompile("AK" + "IA[0-9A-Z]{16}"),
			regexp.MustCompile("AI" + "za[0-9A-Za-z\\-_]{20,}"),
			regexp.MustCompile("-----BEGIN " + "[A-Z ]*PRIVATE KEY-----"),
		}
		err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Name() == "go.sum" || !t2IsTextFileExt(path) {
				return nil
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil || bytes.IndexByte(raw, 0) >= 0 {
				return nil
			}
			text := string(raw)
			for _, re := range patterns {
				if loc := re.FindString(text); loc != "" {
					t.Errorf("potential secret/private key matched (%s) in %s", re.String(), path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk repoRoot failed: %v", err)
		}
	})

	t.Run("T2-F15-04_GitignoreExcludesRuntimeArtifacts", func(t *testing.T) {
		giPath := filepath.Join(repoRoot, ".gitignore")
		raw, err := os.ReadFile(giPath)
		if err != nil {
			t.Fatalf("read .gitignore: %v", err)
		}
		content := strings.ToLower(string(raw))
		for _, rule := range []string{"*.exe", "*.log", "config.json", "devtoolsactiveport"} {
			if !strings.Contains(content, rule) {
				t.Fatalf("expected .gitignore to exclude %q, got:\n%s", rule, string(raw))
			}
		}
	})

	t.Run("T2-F15-05_E2EASTNoInternalImports", func(t *testing.T) {
		fset := token.NewFileSet()
		var checkedFiles int
		err := filepath.WalkDir(e2eDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".go") {
				return err
			}
			checkedFiles++
			af, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if parseErr != nil {
				return fmt.Errorf("parse %s: %w", path, parseErr)
			}
			for _, imp := range af.Imports {
				impPath, uErr := strconv.Unquote(imp.Path.Value)
				if uErr != nil {
					continue
				}
				low := strings.ToLower(impPath)
				if strings.Contains(low, "/internal/") || strings.HasSuffix(low, "/internal") {
					t.Errorf("opaque-box violation: %s imports internal package %q", path, impPath)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("AST scan tests/e2e failed: %v", err)
		}
		if checkedFiles == 0 {
			t.Fatalf("expected at least 1 Go file in %s", e2eDir)
		}
	})
}
