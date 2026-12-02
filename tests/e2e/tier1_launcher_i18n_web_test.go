//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
)

func t1HasHanRune(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func t1StripJSComments(src string) string {
	var out strings.Builder
	out.Grow(len(src))
	inSingle, inDouble, inTick := false, false, false
	inLineComment, inBlockComment := false, false
	escaped := false

	for i := 0; i < len(src); i++ {
		c := src[i]
		if inLineComment {
			if c == '\n' {
				inLineComment = false
				out.WriteByte(c)
			}
			continue
		}
		if inBlockComment {
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if inSingle || inDouble || inTick {
			out.WriteByte(c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if inSingle && c == '\'' {
				inSingle = false
			} else if inDouble && c == '"' {
				inDouble = false
			} else if inTick && c == '`' {
				inTick = false
			}
			continue
		}
		if c == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				inLineComment = true
				i++
				continue
			}
			if src[i+1] == '*' {
				inBlockComment = true
				i++
				continue
			}
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inTick = true
		}
		out.WriteByte(c)
	}
	return out.String()
}

func t1IsValidCDPRevertRecord(rec CDPRecord) bool {
	if rec.Method == "Page.removeScriptToEvaluateOnNewDocument" {
		return true
	}
	if rec.Method != "Runtime.evaluate" {
		return false
	}
	code := strings.ToLower(strings.TrimSpace(t1StripJSComments(rec.ScriptText)))
	if code == "" {
		return false
	}
	for _, kw := range []string{
		"disconnect",
		"restore",
		"revert",
		"cleanup",
		"clean",
		"disable",
		"destroy",
		"remove",
		"reset",
		"undo",
		"unmount",
		"stop",
		"nodevalue",
		"textcontent",
		"delete ",
		"false",
	} {
		if strings.Contains(code, kw) {
			return true
		}
	}
	return false
}

func t1ReadJSONMap(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read json map %s: %v", path, err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal %s: %v\nraw=%s", path, err, string(raw))
	}
	return m
}

func t1FindBoundary(t *testing.T, resp I18nBoundariesResponseDTO, id string) BoundaryReportDTO {
	t.Helper()
	for _, b := range resp.Targets {
		if b.TargetID == id {
			return b
		}
	}
	t.Fatalf("boundary report for %q not found: %+v", id, resp.Targets)
	return BoundaryReportDTO{}
}

// ============================================================================
// F9: IDE 用户级代理协同与备份还原 (T1-F09-01 .. T1-F09-05)
// ============================================================================

func TestT1_F09_IDEProxySync(t *testing.T) {
	t.Run("T1-F09-01_EnableOnEmptyUserDir", func(t *testing.T) {
		sb := NewFullSandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--enable", "--proxy-addr", "127.0.0.1:18081", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("ide sync-proxy --enable failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		dto := MustUnmarshalJSON[IDESyncProxyDTO](t, res.Stdout)
		if dto.HTTPProxy != "http://127.0.0.1:18081" {
			t.Fatalf("unexpected dto.HTTPProxy=%q", dto.HTTPProxy)
		}

		settings := t1ReadJSONMap(t, sb.IDESettingsPath())
		if settings["http.proxy"] != "http://127.0.0.1:18081" {
			t.Fatalf("settings.json http.proxy=%v, want http://127.0.0.1:18081", settings["http.proxy"])
		}
		support, _ := settings["http.proxySupport"].(string)
		if support != "on" && support != "override" {
			t.Fatalf("settings.json http.proxySupport=%q, want on or override", support)
		}
	})

	t.Run("T1-F09-02_PreserveExistingKeysAndBackup", func(t *testing.T) {
		sb := NewFullSandbox(t)
		orig := map[string]any{
			"editor.fontSize":      float64(16),
			"workbench.colorTheme": "Default Dark+",
		}
		writeSandboxJSON(t, sb.IDESettingsPath(), orig)
		origBytes, err := os.ReadFile(sb.IDESettingsPath())
		if err != nil {
			t.Fatal(err)
		}

		res := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--enable", "--proxy-addr", "127.0.0.1:18081", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("ide sync-proxy --enable failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		dto := MustUnmarshalJSON[IDESyncProxyDTO](t, res.Stdout)
		if dto.BackupPath == "" {
			t.Fatalf("expected non-empty BackupPath: %+v", dto)
		}
		backupBytes, err := os.ReadFile(dto.BackupPath)
		if err != nil {
			t.Fatalf("read backup file %s: %v", dto.BackupPath, err)
		}
		if string(backupBytes) != string(origBytes) {
			t.Fatalf("backup content mismatch:\ngot:  %s\nwant: %s", string(backupBytes), string(origBytes))
		}

		updated := t1ReadJSONMap(t, sb.IDESettingsPath())
		if updated["editor.fontSize"] != float64(16) || updated["workbench.colorTheme"] != "Default Dark+" {
			t.Fatalf("existing user settings lost: %+v", updated)
		}
		if updated["http.proxy"] != "http://127.0.0.1:18081" {
			t.Fatalf("http.proxy not written: %+v", updated)
		}
	})

	t.Run("T1-F09-03_DisableAndRestoreOriginalSettings", func(t *testing.T) {
		sb := NewFullSandbox(t)
		writeSandboxJSON(t, sb.IDESettingsPath(), map[string]any{
			"editor.fontSize":      16,
			"workbench.colorTheme": "Default Dark+",
		})

		if r := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--enable", "--proxy-addr", "127.0.0.1:18081", "--json"); r.ExitCode != 0 {
			t.Fatalf("enable failed: %d %s", r.ExitCode, r.Stderr)
		}
		res := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--disable", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("disable failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		dto := MustUnmarshalJSON[IDESyncProxyDTO](t, res.Stdout)
		if !dto.Restored {
			t.Fatalf("expected Restored=true, got %+v", dto)
		}

		restored := t1ReadJSONMap(t, sb.IDESettingsPath())
		if restored["editor.fontSize"] != float64(16) || restored["workbench.colorTheme"] != "Default Dark+" {
			t.Fatalf("original keys lost after restore: %+v", restored)
		}
		if _, hasProxy := restored["http.proxy"]; hasProxy {
			t.Fatalf("http.proxy still present after restore: %+v", restored)
		}
	})

	t.Run("T1-F09-04_InstallDirZeroTouch", func(t *testing.T) {
		sb := NewFullSandbox(t)
		basePath := filepath.Join(sb.Root, "ide_sync_base.json")
		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--target", "antigravity_ide", "--out", basePath, "--json"); r.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--enable", "--proxy-addr", "127.0.0.1:18081", "--json"); r.ExitCode != 0 {
			t.Fatalf("enable failed: %d %s", r.ExitCode, r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--disable", "--json"); r.ExitCode != 0 {
			t.Fatalf("disable failed: %d %s", r.ExitCode, r.Stderr)
		}
		ver := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--target", "antigravity_ide", "--baseline", basePath, "--json")
		if ver.ExitCode != 0 {
			t.Fatalf("verify failed: %d stdout=%s stderr=%s", ver.ExitCode, ver.Stdout, ver.Stderr)
		}
		vr := MustUnmarshalJSON[VerifyResponseDTO](t, ver.Stdout)
		if !vr.AllIntact {
			t.Fatalf("IDE install dir modified by ide sync-proxy: %+v", vr)
		}
	})

	t.Run("T1-F09-05_CooperateWithLaunchPreventEnvStrip", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		if r := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--enable", "--proxy-addr", sh.Ready.ListenAddr, "--json"); r.ExitCode != 0 {
			t.Fatalf("ide sync-proxy --enable failed: %d %s", r.ExitCode, r.Stderr)
		}

		childRep := filepath.Join(sb.Root, "ide_child_agy.json")
		childArgs := fmt.Sprintf("--report-file %q --http-get %s --ca-file %q", childRep, target.URLForProxy("/ping?via=ide_coop"), caFile)
		res := RunCLI(t, sb.Env(), 15*time.Second,
			"launch", "--target", "antigravity_ide", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
			"--", "--read-settings", sb.IDESettingsPath(), "--spawn", sb.CLIExe, "--child-args", childArgs,
		)
		if res.ExitCode != 0 {
			t.Fatalf("launch antigravity_ide failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}

		rep := t1ReadStubReportFile(t, childRep)
		wantProxy := "http://" + sh.Ready.ListenAddr
		if t1GetEnvCI(rep.Env, "HTTPS_PROXY") != wantProxy {
			t.Fatalf("IDE child HTTPS_PROXY=%q (possibly stripped), want %q", t1GetEnvCI(rep.Env, "HTTPS_PROXY"), wantProxy)
		}
		if len(rep.HTTPResults) != 1 || rep.HTTPResults[0].StatusCode != http.StatusOK {
			t.Fatalf("IDE child HTTP failed: %+v", rep.HTTPResults)
		}
		if hp.HitCount() != 1 {
			t.Fatalf("expected hp HitCount==1, got %d", hp.HitCount())
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
	})
}

// ============================================================================
// F10: CLI 隔离 Shim 与逃逸告警 (T1-F10-01 .. T1-F10-05，F10-05 严禁 t.Parallel())
// ============================================================================

func TestT1_F10_CLIShimAndEscape(t *testing.T) {
	t.Run("T1-F10-01_InstallCLIShim", func(t *testing.T) {
		sb := NewFullSandbox(t)
		t1WriteGatewayConfig(t, sb, "127.0.0.1:18082", "", "", 0, "", "")

		res := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--install", "--shim-dir", sb.ShimDir, "--json")
		if res.ExitCode != 0 {
			t.Fatalf("cli shim --install failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		dto := MustUnmarshalJSON[CLIShimDTO](t, res.Stdout)
		shimPath := filepath.Join(sb.ShimDir, "agy.cmd")
		if dto.ShimPath != "" && !strings.EqualFold(dto.ShimPath, shimPath) {
			shimPath = dto.ShimPath
		}
		raw, err := os.ReadFile(shimPath)
		if err != nil {
			t.Fatalf("read generated agy.cmd (%s): %v", shimPath, err)
		}
		content := string(raw)
		for _, must := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", sb.CLIExe} {
			if !strings.Contains(strings.ToUpper(content), strings.ToUpper(must)) {
				t.Fatalf("agy.cmd missing %q:\n%s", must, content)
			}
		}
	})

	t.Run("T1-F10-02_ExecuteShimRoutesViaGateway", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		t1WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", hp.Host(), hp.Port(), "", "")

		beforeSHA := FileSHA256(t, sb.CLIExe)
		if r := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--install", "--shim-dir", sb.ShimDir, "--json"); r.ExitCode != 0 {
			t.Fatalf("cli shim --install failed: %d %s", r.ExitCode, r.Stderr)
		}
		shimPath := filepath.Join(sb.ShimDir, "agy.cmd")

		repFile := filepath.Join(sb.Root, "shim_run.json")
		cleanEnv := sb.Env("!HTTP_PROXY", "!HTTPS_PROXY", "!ALL_PROXY", "!http_proxy", "!https_proxy", "!all_proxy")
		cmdLine := fmt.Sprintf(`cmd.exe /s /c ""%s" --report-file "%s" --http-get "%s" --ca-file "%s""`,
			shimPath, repFile, target.URLForProxy("/ping?via=shim"), caFile)
		cmdRes := RunBinaryWithCmdLine(t, "cmd.exe", cleanEnv, 15*time.Second, cmdLine)
		if cmdRes.ExitCode != 0 {
			t.Fatalf("executing agy.cmd failed: %d stdout=%s stderr=%s", cmdRes.ExitCode, cmdRes.Stdout, cmdRes.Stderr)
		}
		rep := t1ReadStubReportFile(t, repFile)
		if len(rep.HTTPResults) != 1 || rep.HTTPResults[0].StatusCode != http.StatusOK {
			t.Fatalf("shim HTTP request failed: %+v", rep.HTTPResults)
		}
		if hp.HitCount() != 1 {
			t.Fatalf("expected hp HitCount==1, got %d", hp.HitCount())
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
		if afterSHA := FileSHA256(t, sb.CLIExe); afterSHA != beforeSHA {
			t.Fatalf("agy.exe SHA-256 mutated: before=%s after=%s", beforeSHA, afterSHA)
		}
	})

	t.Run("T1-F10-03_ShimPreservesQuotedArgsWithSpaces", func(t *testing.T) {
		sb := NewFullSandbox(t)
		t1WriteGatewayConfig(t, sb, "127.0.0.1:18083", "", "", 0, "", "")
		if r := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--install", "--shim-dir", sb.ShimDir, "--json"); r.ExitCode != 0 {
			t.Fatalf("install shim failed: %d %s", r.ExitCode, r.Stderr)
		}
		shimPath := filepath.Join(sb.ShimDir, "agy.cmd")
		repFile := filepath.Join(sb.Root, "shim_args.json")

		cmdLine := fmt.Sprintf(`cmd.exe /s /c ""%s" --report-file "%s" --echo "hello world" "a&b""`, shimPath, repFile)
		cmdRes := RunBinaryWithCmdLine(t, "cmd.exe", sb.Env(), 10*time.Second, cmdLine)
		if cmdRes.ExitCode != 0 {
			t.Fatalf("shim quoted args failed: %d stdout=%s stderr=%s", cmdRes.ExitCode, cmdRes.Stdout, cmdRes.Stderr)
		}
		rep := t1ReadStubReportFile(t, repFile)
		if !t1ContainsString(rep.Args, "hello world") {
			t.Fatalf("quoted arg with space truncated/lost: %v", rep.Args)
		}
		if !t1ContainsString(rep.Args, "a&b") {
			t.Fatalf("arg with & lost: %v", rep.Args)
		}
	})

	t.Run("T1-F10-04_RemoveCLIShim", func(t *testing.T) {
		sb := NewFullSandbox(t)
		t1WriteGatewayConfig(t, sb, "127.0.0.1:18084", "", "", 0, "", "")
		if r := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--install", "--shim-dir", sb.ShimDir, "--json"); r.ExitCode != 0 {
			t.Fatalf("install shim failed: %d %s", r.ExitCode, r.Stderr)
		}
		shimPath := filepath.Join(sb.ShimDir, "agy.cmd")
		if _, err := os.Stat(shimPath); err != nil {
			t.Fatalf("expected shim %s to exist before remove: %v", shimPath, err)
		}

		beforeCLI := FileSHA256(t, sb.CLIExe)
		beforeVer := FileSHA256(t, sb.CLIVersionLog)

		remRes := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--remove", "--shim-dir", sb.ShimDir, "--json")
		if remRes.ExitCode != 0 {
			t.Fatalf("cli shim --remove failed: %d stdout=%s stderr=%s", remRes.ExitCode, remRes.Stdout, remRes.Stderr)
		}
		if _, err := os.Stat(shimPath); !os.IsNotExist(err) {
			t.Fatalf("expected agy.cmd removed, stat err=%v", err)
		}
		if FileSHA256(t, sb.CLIExe) != beforeCLI || FileSHA256(t, sb.CLIVersionLog) != beforeVer {
			t.Fatalf("agy.exe or agy.version.json modified by shim removal")
		}
	})

	// 严禁 t.Parallel()：扫描系统进程判断逃逸 PID
	t.Run("T1-F10-05_DetectEscapedCLIProcess", func(t *testing.T) {
		sb := NewFullSandbox(t)
		readyFile := filepath.Join(sb.Root, "escaped-agy-ready.json")
		cleanEnv := sb.Env("!HTTP_PROXY", "!HTTPS_PROXY", "!ALL_PROXY", "!http_proxy", "!https_proxy", "!all_proxy")
		proc := StartManagedProcess(t, sb.CLIExe, cleanEnv, "--ready-file", readyFile, "--sleep", "15s")
		defer proc.KillAndWait()

		ready := t1WaitStubReady(t, readyFile, 8*time.Second)

		escRes := RunCLI(t, sb.Env(), 10*time.Second, "cli", "shim", "--check-escape", "--json")
		if escRes.ExitCode != 0 {
			t.Fatalf("cli shim --check-escape failed: %d stdout=%s stderr=%s", escRes.ExitCode, escRes.Stdout, escRes.Stderr)
		}
		dto := MustUnmarshalJSON[CLIShimDTO](t, escRes.Stdout)
		var sawPID bool
		for _, p := range dto.EscapedProcesses {
			if p.PID == ready.PID {
				sawPID = true
				break
			}
		}
		if !sawPID {
			t.Fatalf("expected EscapedProcesses to contain bare agy PID %d, got %+v", ready.PID, dto.EscapedProcesses)
		}

		detRes := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "agy", "--json")
		if detRes.ExitCode != 0 {
			t.Fatalf("detect --target agy failed: %d", detRes.ExitCode)
		}
		det := MustUnmarshalJSON[DetectResponseDTO](t, detRes.Stdout)
		cli := t1FindTarget(t, det, "agy")
		if !cli.Running || cli.ProxyEnvActive {
			t.Fatalf("expected agy running=true and proxy_env_active=false, got %+v", cli)
		}
	})
}

// ============================================================================
// F11: 桌面端 CDP 免改盘实时汉化注入 (T1-F11-01 .. T1-F11-05)
// ============================================================================

func TestT1_F11_DesktopCDPLocalization(t *testing.T) {
	t.Run("T1-F11-01_DiscoverViaDevToolsActivePort", func(t *testing.T) {
		sb := NewFullSandbox(t)
		cdp := NewMockCDPServer(t)
		if err := cdp.WriteActivePortFile(sb.DesktopActivePortPath()); err != nil {
			t.Fatal(err)
		}

		res := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("i18n apply failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		act := MustUnmarshalJSON[I18nActionDTO](t, res.Stdout)
		if !act.Applied || act.Mode != "cdp_runtime" || !act.InstallDirUntouched {
			t.Fatalf("unexpected i18n apply result: %+v", act)
		}
		if cdp.ClientConnectCount() < 1 {
			t.Fatalf("expected MockCDPServer ClientConnectCount >= 1, got 0")
		}
	})

	t.Run("T1-F11-02_InjectOnlyPageTargets", func(t *testing.T) {
		sb := NewFullSandbox(t)
		cdp := NewMockCDPServer(t,
			CDPTarget{ID: "sw-1", Type: "service_worker", Title: "SW", URL: "http://127.0.0.1/sw.js"},
			CDPTarget{ID: "bg-1", Type: "background_page", Title: "BG", URL: "http://127.0.0.1/bg.html"},
			CDPTarget{ID: "page-1", Type: "page", Title: "Antigravity", URL: "http://127.0.0.1/index.html"},
		)

		res := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity", "--cdp-port", fmt.Sprintf("%d", cdp.Port()), "--json")
		if res.ExitCode != 0 {
			t.Fatalf("i18n apply failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}

		pageRecs := cdp.RecordsForType("page")
		if len(pageRecs) == 0 {
			t.Fatalf("expected CDP records on page target, got 0")
		}
		var sawAdd, sawEval bool
		for _, r := range pageRecs {
			if r.Method == "Page.addScriptToEvaluateOnNewDocument" {
				sawAdd = true
			}
			if r.Method == "Runtime.evaluate" {
				sawEval = true
			}
		}
		if !sawAdd && !sawEval {
			t.Fatalf("expected Page.addScriptToEvaluateOnNewDocument or Runtime.evaluate on page target, got %+v", pageRecs)
		}
		if len(cdp.RecordsForType("service_worker")) != 0 || len(cdp.RecordsForType("background_page")) != 0 {
			t.Fatalf("must NOT inject into non-page targets! sw=%d bg=%d",
				len(cdp.RecordsForType("service_worker")), len(cdp.RecordsForType("background_page")))
		}
	})

	t.Run("T1-F11-03_InjectedScriptHasChineseAndIsolationRules", func(t *testing.T) {
		sb := NewFullSandbox(t)
		cdp := NewMockCDPServer(t)

		res := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity", "--cdp-port", fmt.Sprintf("%d", cdp.Port()), "--json")
		if res.ExitCode != 0 {
			t.Fatalf("i18n apply failed: %d %s", res.ExitCode, res.Stderr)
		}
		scripts := cdp.Scripts()
		if len(scripts) == 0 {
			t.Fatalf("no scripts captured by MockCDPServer")
		}
		joined := strings.Join(scripts, "\n")
		if !t1HasHanRune(joined) {
			t.Fatalf("injected script contains no Chinese characters")
		}
		for _, rule := range []string{"INPUT", "TEXTAREA", "CODE", "PRE", "data-markdown-root"} {
			if !strings.Contains(joined, rule) {
				t.Fatalf("injected script missing DOM physical isolation rule %q", rule)
			}
		}
	})

	t.Run("T1-F11-04_ExplicitCDPPortOverridesFile", func(t *testing.T) {
		sb := NewFullSandbox(t)
		// 故意不创建 DevToolsActivePort 文件
		cdp := NewMockCDPServer(t)

		res := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity", "--cdp-port", fmt.Sprintf("%d", cdp.Port()), "--json")
		if res.ExitCode != 0 {
			t.Fatalf("i18n apply with explicit --cdp-port failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		act := MustUnmarshalJSON[I18nActionDTO](t, res.Stdout)
		if !act.Applied || len(cdp.Scripts()) == 0 {
			t.Fatalf("expected applied=true and scripts>0, got %+v scripts=%d", act, len(cdp.Scripts()))
		}
	})

	t.Run("T1-F11-05_RevertAndVerifyInstallIntegrity", func(t *testing.T) {
		sb := NewFullSandbox(t)
		cdp := NewMockCDPServer(t,
			CDPTarget{ID: "sw-1", Type: "service_worker", Title: "SW", URL: "http://127.0.0.1/sw.js"},
			CDPTarget{ID: "bg-1", Type: "background_page", Title: "BG", URL: "http://127.0.0.1/bg.html"},
			CDPTarget{ID: "page-1", Type: "page", Title: "Antigravity", URL: "http://127.0.0.1/index.html"},
		)
		basePath := filepath.Join(sb.Root, "desk_base.json")

		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--target", "antigravity", "--out", basePath, "--json"); r.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}
		portArg := fmt.Sprintf("%d", cdp.Port())
		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity", "--cdp-port", portArg, "--json"); r.ExitCode != 0 {
			t.Fatalf("apply failed: %d %s", r.ExitCode, r.Stderr)
		}
		beforeRevertCount := len(cdp.Records())
		beforePageCount := len(cdp.RecordsForType("page"))
		beforeSWCount := len(cdp.RecordsForType("service_worker"))
		beforeBGCount := len(cdp.RecordsForType("background_page"))

		revRes := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "revert", "--target", "antigravity", "--cdp-port", portArg, "--json")
		if revRes.ExitCode != 0 {
			t.Fatalf("i18n revert failed: %d stdout=%s stderr=%s", revRes.ExitCode, revRes.Stdout, revRes.Stderr)
		}
		afterRecs := cdp.Records()
		if len(afterRecs) <= beforeRevertCount {
			t.Fatalf("expected MockCDPServer to receive revert RPC call, before=%d after=%d", beforeRevertCount, len(afterRecs))
		}
		afterSWCount := len(cdp.RecordsForType("service_worker"))
		afterBGCount := len(cdp.RecordsForType("background_page"))
		if afterSWCount != beforeSWCount || afterBGCount != beforeBGCount {
			t.Fatalf("i18n revert must NOT send any RPC to non-page targets! swDelta=%d bgDelta=%d",
				afterSWCount-beforeSWCount, afterBGCount-beforeBGCount)
		}
		for _, rec := range afterRecs[beforeRevertCount:] {
			if rec.TargetType != "page" {
				t.Fatalf("i18n revert sent RPC to non-page target %q: %+v", rec.TargetType, rec)
			}
		}

		afterPageRecs := cdp.RecordsForType("page")
		pageDelta := afterPageRecs[beforePageCount:]
		if len(pageDelta) == 0 {
			t.Fatalf("expected revert RPC call on page target, got 0 new records")
		}
		var sawValidRevert bool
		for _, rec := range pageDelta {
			if t1IsValidCDPRevertRecord(rec) {
				sawValidRevert = true
				break
			}
		}
		if !sawValidRevert {
			t.Fatalf("expected page revert RPC with identifiable cleanup/revert logic (or Page.removeScriptToEvaluateOnNewDocument), got %+v", pageDelta)
		}

		verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--target", "antigravity", "--baseline", basePath, "--json")
		if verRes.ExitCode != 0 {
			t.Fatalf("verify failed: %d %s", verRes.ExitCode, verRes.Stderr)
		}
		vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout)
		if !vr.AllIntact {
			t.Fatalf("desktop install dir modified after CDP localization: %+v", vr)
		}
	})
}

// ============================================================================
// F12: IDE 用户级汉化挂载 (T1-F12-01 .. T1-F12-05)
// ============================================================================

func TestT1_F12_IDELocalizationMount(t *testing.T) {
	t.Run("T1-F12-01_WriteArgvLocaleZhCN", func(t *testing.T) {
		sb := NewFullSandbox(t)
		writeSandboxJSON(t, sb.IDEArgvPath(), map[string]any{})

		res := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("i18n apply antigravity_ide failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		act := MustUnmarshalJSON[I18nActionDTO](t, res.Stdout)
		if !act.Applied || act.Mode != "user_langpack" || !act.InstallDirUntouched {
			t.Fatalf("unexpected IDE i18n apply result: %+v", act)
		}

		argv := t1ReadJSONMap(t, sb.IDEArgvPath())
		if argv["locale"] != "zh-cn" {
			t.Fatalf("argv.json locale=%v, want zh-cn", argv["locale"])
		}
	})

	t.Run("T1-F12-02_DeploySupplementalLanguagePackExtension", func(t *testing.T) {
		sb := NewFullSandbox(t)
		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
			t.Fatalf("apply failed: %d %s", r.ExitCode, r.Stderr)
		}

		extRoot := sb.IDEUserExtensionsDir()
		entries, err := os.ReadDir(extRoot)
		if err != nil {
			t.Fatalf("read extensions dir %s: %v", extRoot, err)
		}
		var validLangPack bool
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			pkgPath := filepath.Join(extRoot, e.Name(), "package.json")
			if _, statErr := os.Stat(pkgPath); statErr != nil {
				continue
			}
			pkg := t1ReadJSONMap(t, pkgPath)
			contributes, _ := pkg["contributes"].(map[string]any)
			locs, _ := contributes["localizations"].([]any)
			for _, item := range locs {
				locMap, _ := item.(map[string]any)
				if locMap["languageId"] == "zh-cn" {
					if transList, ok := locMap["translations"].([]any); ok && len(transList) > 0 {
						firstTrans, _ := transList[0].(map[string]any)
						relPath, _ := firstTrans["path"].(string)
						if relPath != "" {
							fullTransPath := filepath.Join(extRoot, e.Name(), filepath.FromSlash(relPath))
							if st, err := os.Stat(fullTransPath); err == nil && st.Size() > 0 {
								validLangPack = true
							}
						}
					}
				}
			}
		}
		if !validLangPack {
			t.Fatalf("no valid zh-cn supplemental language pack extension found under %s", extRoot)
		}
	})

	t.Run("T1-F12-03_SupplementalExtensionCoversCustomNLSKeys", func(t *testing.T) {
		sb := NewFullSandbox(t)
		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
			t.Fatalf("apply failed: %d %s", r.ExitCode, r.Stderr)
		}

		var foundAntigravityChinese bool
		err := filepath.WalkDir(sb.IDEUserExtensionsDir(), func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
				return walkErr
			}
			if strings.EqualFold(d.Name(), "package.json") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var anyJSON any
			if json.Unmarshal(raw, &anyJSON) != nil {
				return nil
			}
			var scan func(kHint string, v any)
			scan = func(kHint string, v any) {
				switch val := v.(type) {
				case map[string]any:
					for k, child := range val {
						scan(kHint+"."+k, child)
					}
				case string:
					lk := strings.ToLower(kHint)
					if (strings.Contains(lk, "antigravity") || strings.Contains(lk, "agy")) && t1HasHanRune(val) {
						foundAntigravityChinese = true
					}
				}
			}
			scan("", anyJSON)
			return nil
		})
		if err != nil {
			t.Fatalf("walk extensions dir: %v", err)
		}
		if !foundAntigravityChinese {
			t.Fatalf("no Antigravity/AGY proprietary NLS Chinese entries found in supplemental extension under %s", sb.IDEUserExtensionsDir())
		}
	})

	t.Run("T1-F12-04_RevertIDELocalization", func(t *testing.T) {
		sb := NewFullSandbox(t)
		writeSandboxJSON(t, sb.IDEArgvPath(), map[string]any{})
		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
			t.Fatalf("apply failed: %d %s", r.ExitCode, r.Stderr)
		}

		revRes := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "revert", "--target", "antigravity_ide", "--json")
		if revRes.ExitCode != 0 {
			t.Fatalf("revert failed: %d stdout=%s stderr=%s", revRes.ExitCode, revRes.Stdout, revRes.Stderr)
		}
		act := MustUnmarshalJSON[I18nActionDTO](t, revRes.Stdout)
		if act.Applied {
			t.Fatalf("expected Applied=false after revert, got %+v", act)
		}

		if raw, err := os.ReadFile(sb.IDEArgvPath()); err == nil {
			var m map[string]any
			if json.Unmarshal(raw, &m) == nil {
				if loc, ok := m["locale"].(string); ok && strings.EqualFold(loc, "zh-cn") {
					t.Fatalf("argv.json still contains locale=zh-cn after revert: %s", string(raw))
				}
			}
		}

		if entries, err := os.ReadDir(sb.IDEUserExtensionsDir()); err == nil {
			for _, e := range entries {
				if e.IsDir() && strings.Contains(strings.ToLower(e.Name()), "agy-proxy") {
					t.Fatalf("managed supplemental extension %s still exists after revert", e.Name())
				}
			}
		}
	})

	t.Run("T1-F12-05_InstallDirAndBuiltInExtensionUntouched", func(t *testing.T) {
		sb := NewFullSandbox(t)
		basePath := filepath.Join(sb.Root, "ide_i18n_base.json")
		builtInPkg := filepath.Join(sb.IDEBuiltInExt, "package.json")
		beforeBuiltIn := FileSHA256(t, builtInPkg)

		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--target", "antigravity_ide", "--out", basePath, "--json"); r.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
			t.Fatalf("apply failed: %d %s", r.ExitCode, r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "revert", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
			t.Fatalf("revert failed: %d %s", r.ExitCode, r.Stderr)
		}
		ver := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--target", "antigravity_ide", "--baseline", basePath, "--json")
		if ver.ExitCode != 0 {
			t.Fatalf("verify failed: %d %s", ver.ExitCode, ver.Stderr)
		}
		vr := MustUnmarshalJSON[VerifyResponseDTO](t, ver.Stdout)
		if !vr.AllIntact {
			t.Fatalf("IDE install dir modified: %+v", vr)
		}
		if FileSHA256(t, builtInPkg) != beforeBuiltIn {
			t.Fatalf("built-in extension package.json SHA-256 mutated")
		}
	})
}

// ============================================================================
// F13: CLI 中文交互封装与三端边界报告 (T1-F13-01 .. T1-F13-05)
// ============================================================================

func TestT1_F13_CLILocalizationWrapperAndBoundaries(t *testing.T) {
	t.Run("T1-F13-01_ChineseHelpOutput", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		for _, flag := range []string{"help", "--help"} {
			res := RunCLI(t, sb.Env(), 10*time.Second, flag)
			if res.ExitCode != 0 {
				t.Fatalf("agy-proxy %s failed: exit=%d stderr=%s", flag, res.ExitCode, res.Stderr)
			}
			if !t1HasHanRune(res.Stdout) {
				t.Fatalf("agy-proxy %s output has no Chinese text:\n%s", flag, res.Stdout)
			}
			for _, kw := range []string{"配置", "探测", "代理", "诊断", "汉化"} {
				if !strings.Contains(res.Stdout, kw) {
					t.Fatalf("agy-proxy %s missing Chinese keyword %q:\n%s", flag, kw, res.Stdout)
				}
			}
		}
	})

	t.Run("T1-F13-02_RunWrapperLaunchesCLIWithChineseBanner", func(t *testing.T) {
		sb := NewFullSandbox(t)
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		t1WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", hp.Host(), hp.Port(), "", "")

		repFile := filepath.Join(sb.Root, "run_wrapper.json")
		res := RunCLI(t, sb.Env(), 15*time.Second, "run", "--", "--report-file", repFile, "--version")
		if res.ExitCode != 0 {
			t.Fatalf("agy-proxy run failed: exit=%d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		combined := res.Stdout + "\n" + res.Stderr
		if !t1HasHanRune(combined) {
			t.Fatalf("expected Chinese wrapper guidance in run output, got:\n%s", combined)
		}
		if !strings.Contains(res.Stdout, "agy-stub version 1.0.0") {
			t.Fatalf("expected stub version output passed through stdout, got:\n%s", res.Stdout)
		}

		rep := t1ReadStubReportFile(t, repFile)
		if !t1ContainsString(rep.Args, "--version") {
			t.Fatalf("stub did not receive --version: %v", rep.Args)
		}
		wantProxy := "http://" + sh.Ready.ListenAddr
		if t1GetEnvCI(rep.Env, "HTTPS_PROXY") != wantProxy {
			t.Fatalf("run wrapper did not inject HTTPS_PROXY=%q, got %q", wantProxy, t1GetEnvCI(rep.Env, "HTTPS_PROXY"))
		}
	})

	t.Run("T1-F13-03_BoundariesCoversAllThreeTargets", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "boundaries", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("i18n boundaries failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		resp := MustUnmarshalJSON[I18nBoundariesResponseDTO](t, res.Stdout)
		if len(resp.Targets) != 3 {
			t.Fatalf("expected 3 boundary targets, got %d", len(resp.Targets))
		}
		for _, id := range []string{"antigravity", "antigravity_ide", "agy"} {
			b := t1FindBoundary(t, resp, id)
			if b.Mechanism == "" || b.TechnicalBasis == "" || len(b.SupportedScope) < 1 || len(b.UnsupportedScope) < 1 {
				t.Fatalf("incomplete boundary report for %s: %+v", id, b)
			}
		}
	})

	t.Run("T1-F13-04_DesktopBoundaryAccuracy", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "boundaries", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("i18n boundaries failed: %d", res.ExitCode)
		}
		resp := MustUnmarshalJSON[I18nBoundariesResponseDTO](t, res.Stdout)
		desk := t1FindBoundary(t, resp, "antigravity")
		if desk.ModificationLevel != "zero_install_mod" {
			t.Fatalf("desktop ModificationLevel=%q, want zero_install_mod", desk.ModificationLevel)
		}
		supJoined := strings.ToUpper(desk.Mechanism + " " + strings.Join(desk.SupportedScope, " "))
		if !strings.Contains(supJoined, "CDP") && !strings.Contains(supJoined, "DOM") {
			t.Fatalf("desktop boundary missing CDP/DOM mechanism: %+v", desk)
		}
		unsupJoined := strings.ToLower(strings.Join(desk.UnsupportedScope, " ") + " " + desk.TechnicalBasis)
		if !strings.Contains(unsupJoined, "app.asar") && !strings.Contains(unsupJoined, "electron") && !strings.Contains(unsupJoined, "托盘") && !strings.Contains(unsupJoined, "菜单") {
			t.Fatalf("desktop boundary missing app.asar/Electron main-process menu/tray limitation: %+v", desk)
		}
	})

	t.Run("T1-F13-05_IDEAndCLIBoundaryAccuracy", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "boundaries", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("i18n boundaries failed: %d", res.ExitCode)
		}
		resp := MustUnmarshalJSON[I18nBoundariesResponseDTO](t, res.Stdout)

		ide := t1FindBoundary(t, resp, "antigravity_ide")
		ideSup := strings.ToLower(ide.Mechanism + " " + strings.Join(ide.SupportedScope, " "))
		if !strings.Contains(ideSup, "argv.json") && !strings.Contains(ideSup, "语言包") {
			t.Fatalf("IDE boundary missing argv.json/langpack mechanism: %+v", ide)
		}
		ideUnsup := strings.ToLower(strings.Join(ide.UnsupportedScope, " ") + " " + ide.TechnicalBasis)
		if !strings.Contains(ideUnsup, "google.google-antigravity") && !strings.Contains(ideUnsup, "内置") && !strings.Contains(ideUnsup, "硬编码") {
			t.Fatalf("IDE boundary missing built-in extension hardcoded English limitation: %+v", ide)
		}

		cli := t1FindBoundary(t, resp, "agy")
		if cli.ModificationLevel != "wrapper_only" && cli.ModificationLevel != "zero_install_mod" {
			t.Fatalf("CLI ModificationLevel=%q, want wrapper_only or zero_install_mod", cli.ModificationLevel)
		}
		cliBasis := strings.ToLower(cli.Mechanism + " " + cli.TechnicalBasis + " " + strings.Join(cli.SupportedScope, " "))
		if !strings.Contains(cliBasis, "go") && !strings.Contains(cliBasis, "包装") && !strings.Contains(cliBasis, "二进制") {
			t.Fatalf("CLI boundary missing Go binary / wrapper technical basis: %+v", cli)
		}
	})
}

// ============================================================================
// F14: WebUI HTTP API 与安全防护 (T1-F14-01 .. T1-F14-05)
// ============================================================================

func TestT1_F14_WebUIHTTPAPI(t *testing.T) {
	t.Run("T1-F14-01_ServeChineseHTML", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
		resp, err := hc.Get(sh.Client.BaseURL + "/")
		if err != nil {
			t.Fatalf("GET / failed: %v", err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if !strings.Contains(ct, "text/html") {
			t.Fatalf("expected text/html Content-Type, got %q", ct)
		}
		bodyStr := string(bodyBytes)
		if !strings.Contains(strings.ToLower(bodyStr), "<!doctype html") {
			t.Fatalf("WebUI root missing <!DOCTYPE html")
		}
		for _, kw := range []string{"代理", "诊断", "汉化", "校验"} {
			if !strings.Contains(bodyStr, kw) {
				t.Fatalf("WebUI HTML missing Chinese keyword %q", kw)
			}
		}
	})

	t.Run("T1-F14-02_HealthAndTargetsWithValidToken", func(t *testing.T) {
		sb := NewFullSandbox(t)
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		hCode, hBody := sh.Client.Health(t)
		if hCode != http.StatusOK || len(hBody) == 0 {
			t.Fatalf("GET /api/v1/health failed: code=%d body=%s", hCode, string(hBody))
		}

		tCode, apiTargets := sh.Client.Targets(t)
		if tCode != http.StatusOK || len(apiTargets.Targets) != 3 {
			t.Fatalf("GET /api/v1/targets failed: code=%d targets=%+v", tCode, apiTargets)
		}

		cliRes := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
		if cliRes.ExitCode != 0 {
			t.Fatalf("cli detect failed: %d", cliRes.ExitCode)
		}
		cliTargets := MustUnmarshalJSON[DetectResponseDTO](t, cliRes.Stdout)
		for _, ct := range cliTargets.Targets {
			at := t1FindTarget(t, apiTargets, ct.ID)
			if at.Installed != ct.Installed || at.ExecutablePath != ct.ExecutablePath {
				t.Fatalf("WebUI targets mismatch with CLI for %s: api=%+v cli=%+v", ct.ID, at, ct)
			}
		}
	})

	t.Run("T1-F14-03_HotUpdateUpstreamConfigViaAPI", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hpA := NewMockHTTPProxy(t, HTTPProxyOptions{})
		hpB := NewMockHTTPProxy(t, HTTPProxyOptions{})

		t1WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hpA.Host(), hpA.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		setCode, setBody := sh.Client.SetConfig(t, map[string]any{
			"listen_addr": sh.Ready.ListenAddr,
			"upstream": map[string]any{
				"type": "http",
				"host": hpB.Host(),
				"port": hpB.Port(),
			},
		})
		if setCode != http.StatusOK {
			t.Fatalf("POST /api/v1/config failed: code=%d body=%s", setCode, string(setBody))
		}

		client := t1NewProxyHTTPClient(t, sh.Ready.ListenAddr, pki)
		resp, err := client.Get(target.URLForProxy("/ping?hot=B"))
		if err != nil {
			t.Fatalf("request after hot config update failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if hpA.HitCount() != 0 || hpB.HitCount() != 1 {
			t.Fatalf("expected hpA==0 and hpB==1 after hot update, got A=%d B=%d", hpA.HitCount(), hpB.HitCount())
		}
		target.AssertAllHitsViaEgress(t, hpB.EgressAddrs())
	})

	t.Run("T1-F14-04_SnapshotAndVerifyIntegrityViaAPI", func(t *testing.T) {
		sb := NewFullSandbox(t)
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		sCode, snapResp, sRaw := sh.Client.SnapshotIntegrity(t, map[string]any{})
		if sCode != http.StatusOK || len(snapResp.Snapshots) != 3 {
			t.Fatalf("POST /api/v1/integrity/snapshot failed: code=%d raw=%s", sCode, string(sRaw))
		}

		vCode, verResp, vRaw := sh.Client.VerifyIntegrity(t, map[string]any{})
		if vCode != http.StatusOK || !verResp.AllIntact || len(verResp.Reports) != 3 {
			t.Fatalf("POST /api/v1/integrity/verify failed: code=%d raw=%s", vCode, string(vRaw))
		}
	})

	t.Run("T1-F14-05_I18nBoundariesAndApplyViaAPI", func(t *testing.T) {
		sb := NewFullSandbox(t)
		cdp := NewMockCDPServer(t)
		_ = cdp.WriteActivePortFile(sb.DesktopActivePortPath())
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		bCode, boundaries := sh.Client.I18nBoundaries(t)
		if bCode != http.StatusOK || len(boundaries.Targets) != 3 {
			t.Fatalf("GET /api/v1/i18n/boundaries failed: code=%d targets=%d", bCode, len(boundaries.Targets))
		}

		aCode, act, aRaw := sh.Client.I18nApply(t, map[string]any{"target_id": "antigravity_ide"})
		if aCode != http.StatusOK || !act.Applied {
			t.Fatalf("POST /api/v1/i18n/apply failed: code=%d raw=%s", aCode, string(aRaw))
		}
		argv := t1ReadJSONMap(t, sb.IDEArgvPath())
		if argv["locale"] != "zh-cn" {
			t.Fatalf("expected argv.json locale=zh-cn via API apply, got %+v", argv)
		}
	})
}

// ============================================================================
// F15: 纯 Go 无 CGO 构建与 GitHub 发布隐私合规 (T1-F15-01 .. T1-F15-05)
// ============================================================================

func TestT1_F15_BuildAndReleaseCompliance(t *testing.T) {
	t.Run("T1-F15-01_ZeroCGOBinaryBuild", func(t *testing.T) {
		outExe := filepath.Join(t.TempDir(), "test_build_agy.exe")
		cmd := exec.Command("go", "build", "-o", outExe, "./cmd/agy-proxy")
		cmd.Dir = repoRoot
		cmd.Env = setOrReplaceEnv(os.Environ(), "CGO_ENABLED", "0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("CGO_ENABLED=0 go build ./cmd/agy-proxy failed: %v\n%s", err, string(out))
		}
		st, err := os.Stat(outExe)
		if err != nil || st.Size() == 0 {
			t.Fatalf("built binary invalid (%s): err=%v", outExe, err)
		}

		sb := NewEmptySandbox(t)
		helpRes := RunBinary(t, outExe, sb.Env(), 10*time.Second, "help")
		if helpRes.ExitCode != 0 {
			t.Fatalf("built binary help failed: exit=%d stderr=%s", helpRes.ExitCode, helpRes.Stderr)
		}
	})

	t.Run("T1-F15-02_ZeroCGOUnitTests", func(t *testing.T) {
		cmd := exec.Command("go", "test", "./...")
		cmd.Dir = repoRoot
		cmd.Env = setOrReplaceEnv(os.Environ(), "CGO_ENABLED", "0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("CGO_ENABLED=0 go test ./... failed: %v\n%s", err, string(out))
		}
	})

	t.Run("T1-F15-03_RepoOpenSourceFilesExist", func(t *testing.T) {
		required := []string{
			"README.md",
			"LICENSE",
			"THIRD_PARTY_NOTICES.md",
			".gitignore",
			filepath.Join(".github", "workflows", "ci.yml"),
		}
		for _, rel := range required {
			full := filepath.Join(repoRoot, rel)
			st, err := os.Stat(full)
			if err != nil || st.Size() == 0 {
				t.Fatalf("required repo file %s missing or empty: err=%v", rel, err)
			}
		}

		licBytes, err := os.ReadFile(filepath.Join(repoRoot, "LICENSE"))
		if err != nil || !strings.Contains(string(licBytes), "MIT") {
			t.Fatalf("LICENSE must declare MIT license")
		}
		noticeBytes, err := os.ReadFile(filepath.Join(repoRoot, "THIRD_PARTY_NOTICES.md"))
		if err != nil {
			t.Fatal(err)
		}
		noticeLow := strings.ToLower(string(noticeBytes))
		if !strings.Contains(noticeLow, "mit") && !strings.Contains(noticeLow, "antigravity") {
			t.Fatalf("THIRD_PARTY_NOTICES.md missing open-source attribution details")
		}
	})

	t.Run("T1-F15-04_READMEContentCompleteness", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "README.md"))
		if err != nil {
			t.Fatalf("read README.md: %v", err)
		}
		text := string(raw)
		for _, kw := range []string{"CGO_ENABLED=0", "Antigravity", "Antigravity IDE", "agy"} {
			if !strings.Contains(text, kw) {
				t.Fatalf("README.md missing keyword %q", kw)
			}
		}
		if !strings.Contains(text, "免修改") && !strings.Contains(text, "边界") {
			t.Fatalf("README.md missing zero-modification / boundary explanation")
		}
		if !strings.Contains(text, "go build") {
			t.Fatalf("README.md missing build/usage instructions")
		}
	})

	t.Run("T1-F15-05_CIWorkflowConfiguration", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
		if err != nil {
			t.Fatalf("read ci.yml: %v", err)
		}
		low := strings.ToLower(string(raw))
		for _, kw := range []string{"windows", "cgo_enabled", "0", "go test", "go build"} {
			if !strings.Contains(low, kw) {
				t.Fatalf(".github/workflows/ci.yml missing %q", kw)
			}
		}
	})
}
