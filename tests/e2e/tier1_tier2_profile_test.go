//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ============================================================================
// F16 专属私有辅助类型与函数（统一 f16 / F16 前缀，严禁跨文件符号碰撞）
// ============================================================================

type f16StubReport struct {
	PID          int                  `json:"pid"`
	PPID         int                  `json:"ppid"`
	Executable   string               `json:"executable"`
	BaseName     string               `json:"base_name"`
	Args         []string             `json:"args"`
	Env          map[string]string    `json:"env"`
	ProxyUsed    string               `json:"proxy_used"`
	LocalAddrs   []string             `json:"local_addrs"`
	HTTPResults  []f16StubHTTPResult  `json:"http_results"`
	ChildPIDs    []int                `json:"child_pids"`
	CDPAddr      string               `json:"cdp_addr"`
	SettingsRead map[string]any       `json:"settings_read"`
	ProfileCheck *f16StubProfileCheck `json:"profile_check"`
	Error        string               `json:"error"`
}

type f16StubProfileCheck struct {
	ForceFileTokenStorage bool   `json:"force_file_token_storage"`
	UserHomeDir           string `json:"user_home_dir"`
	UserDataDir           string `json:"user_data_dir"`
	ExtensionsDir         string `json:"extensions_dir"`
	TokenFilePath         string `json:"token_file_path"`
	TokenFileExists       bool   `json:"token_file_exists"`
	TokenFileContent      string `json:"token_file_content"`
	TokenFileWritten      bool   `json:"token_file_written"`
	PrelinkedCLIPath      string `json:"prelinked_cli_path"`
	PrelinkedCLIExists    bool   `json:"prelinked_cli_exists"`
	PrelinkedCLISHA256    string `json:"prelinked_cli_sha256"`
	IDEArgvPath           string `json:"ide_argv_path"`
	IDEArgvContent        string `json:"ide_argv_content"`
}

type f16StubHTTPResult struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Body       string `json:"body"`
	LocalAddr  string `json:"local_addr"`
	ProxyUsed  string `json:"proxy_used"`
	Error      string `json:"error"`
}

type f16StubReady struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	CDPAddr string `json:"cdp_addr"`
}

func f16AssertNoPanic(t *testing.T, res CLIResult, label string) {
	t.Helper()
	combined := res.Stdout + "\n" + res.Stderr
	for _, needle := range []string{"panic:", "runtime error:", "fatal error:"} {
		if strings.Contains(strings.ToLower(combined), needle) {
			t.Fatalf("%s unexpectedly panicked (%q):\nstdout:\n%s\nstderr:\n%s", label, needle, res.Stdout, res.Stderr)
		}
	}
}

func f16WaitStubReady(t *testing.T, readyPath string, timeout time.Duration) f16StubReady {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(readyPath)
		if err == nil && len(bytes.TrimSpace(data)) > 0 {
			var r f16StubReady
			if json.Unmarshal(data, &r) == nil && r.PID > 0 {
				return r
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for stub ready file: %s", readyPath)
	return f16StubReady{}
}

func f16ReadStubReport(t *testing.T, path string) f16StubReport {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil && len(bytes.TrimSpace(raw)) > 0 {
			var rep f16StubReport
			if uErr := json.Unmarshal(raw, &rep); uErr == nil && rep.PID > 0 {
				return rep
			} else {
				lastErr = uErr
			}
		} else {
			lastErr = err
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("read stub report %s failed: %v", path, lastErr)
	return f16StubReport{}
}

func f16WriteGatewayConfig(t *testing.T, sb *Sandbox, listenAddr, upType, upHost string, upPort int, upUser, upPass string) {
	t.Helper()
	if listenAddr == "" {
		listenAddr = "127.0.0.1:17890"
	}
	writeSandboxJSON(t, filepath.Join(sb.ConfigDir, "config.json"), map[string]any{
		"listen_addr": listenAddr,
		"upstream": map[string]any{
			"type":     upType,
			"host":     upHost,
			"port":     upPort,
			"username": upUser,
			"password": upPass,
		},
		"bypass_hosts": []string{"localhost", "127.0.0.1", "::1"},
	})
}

func f16GetEnvCI(env map[string]string, key string) string {
	for k, v := range env {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

func f16ContainsFold(slice []string, substr string) bool {
	low := strings.ToLower(substr)
	for _, s := range slice {
		if strings.Contains(strings.ToLower(s), low) {
			return true
		}
	}
	return false
}

func f16ContainsInt(slice []int, want int) bool {
	for _, v := range slice {
		if v == want {
			return true
		}
	}
	return false
}

func f16FindTarget(t *testing.T, resp DetectResponseDTO, id string) TargetStatusDTO {
	t.Helper()
	for _, tgt := range resp.Targets {
		if tgt.ID == id {
			return tgt
		}
	}
	t.Fatalf("target %q not found in detect response: %+v", id, resp.Targets)
	return TargetStatusDTO{}
}

func f16ReserveDeadAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve dead addr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func f16ParseProfileList(t *testing.T, raw string) []ProfileDTO {
	t.Helper()
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "[") {
		var list []ProfileDTO
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
			t.Fatalf("unmarshal profile array: %v\nraw: %s", err, trimmed)
		}
		return list
	}
	var wrapper ProfileListDTO
	if err := json.Unmarshal([]byte(trimmed), &wrapper); err != nil {
		t.Fatalf("unmarshal profile list wrapper: %v\nraw: %s", err, trimmed)
	}
	return wrapper.Profiles
}

func f16ParseProfileShow(t *testing.T, raw string) ProfileDTO {
	t.Helper()
	trimmed := strings.TrimSpace(raw)
	var dto ProfileDTO
	if err := json.Unmarshal([]byte(trimmed), &dto); err == nil && dto.ID != "" {
		return dto
	}
	var wrapper struct {
		Profile ProfileDTO `json:"profile"`
	}
	if err := json.Unmarshal([]byte(trimmed), &wrapper); err == nil && wrapper.Profile.ID != "" {
		return wrapper.Profile
	}
	t.Fatalf("unmarshal profile show failed:\nraw: %s", trimmed)
	return ProfileDTO{}
}

func f16SnapshotHostAgyProxyDir() (bool, int) {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		return false, 0
	}
	p := filepath.Join(appData, "agy-proxy")
	entries, err := os.ReadDir(p)
	if err != nil {
		return false, 0
	}
	return true, len(entries)
}

// ============================================================================
// Tier 1 — F16: 应用多开与一实例一账号 Profile 隔离 (T1-F16-01 .. T1-F16-05)
// 严禁调用 t.Parallel()：涉及 detect 进程快照与多实例并发进程树
// ============================================================================

func TestT1_F16_ProfileIsolation(t *testing.T) {
	t.Run("T1-F16-01_ProfileCRUDSandboxLifecycle", func(t *testing.T) {
		hostExistedBefore, hostEntriesBefore := f16SnapshotHostAgyProxyDir()
		sb := NewEmptySandbox(t)

		// 1. 创建 global 模式 Profile
		res1 := RunCLI(t, sb.Env(), 10*time.Second,
			"profile", "create",
			"--id", "work-acc",
			"--name", "工作账号",
			"--note", "test-note",
			"--upstream-mode", "global",
			"--localization",
			"--json",
		)
		if res1.ExitCode != 0 {
			t.Fatalf("profile create work-acc failed: exit=%d stdout=%s stderr=%s", res1.ExitCode, res1.Stdout, res1.Stderr)
		}

		// 2. 创建 custom 模式 Profile
		res2 := RunCLI(t, sb.Env(), 10*time.Second,
			"profile", "create",
			"--id", "custom-acc",
			"--name", "自定义账号",
			"--upstream-mode", "custom",
			"--upstream-type", "socks5",
			"--upstream-host", "127.0.0.1",
			"--upstream-port", "19001",
			"--inherit-git-ssh",
			"--json",
		)
		if res2.ExitCode != 0 {
			t.Fatalf("profile create custom-acc failed: exit=%d stdout=%s stderr=%s", res2.ExitCode, res2.Stdout, res2.Stderr)
		}

		// 验证 profiles.json 与 5 个隔离目录完整创建
		profilesFile := filepath.Join(sb.ConfigDir, "profiles.json")
		if _, err := os.Stat(profilesFile); err != nil {
			t.Fatalf("expected %s to exist: %v", profilesFile, err)
		}
		for _, subDir := range []string{
			sb.ProfileHomeDir("work-acc"),
			sb.ProfileRoamingDir("work-acc"),
			sb.ProfileLocalDir("work-acc"),
			sb.ProfileIDEDataDir("work-acc"),
			sb.ProfileDesktopDataDir("work-acc"),
		} {
			info, err := os.Stat(subDir)
			if err != nil || !info.IsDir() {
				t.Fatalf("expected profile subdir %s to exist: err=%v", subDir, err)
			}
		}

		// 3. list 与 show
		listRes := RunCLI(t, sb.Env(), 10*time.Second, "profile", "list", "--json")
		if listRes.ExitCode != 0 {
			t.Fatalf("profile list failed: exit=%d stderr=%s", listRes.ExitCode, listRes.Stderr)
		}
		list := f16ParseProfileList(t, listRes.Stdout)
		if len(list) != 2 {
			t.Fatalf("expected 2 profiles, got %d: %+v", len(list), list)
		}

		showRes := RunCLI(t, sb.Env(), 10*time.Second, "profile", "show", "--id", "custom-acc", "--json")
		if showRes.ExitCode != 0 {
			t.Fatalf("profile show failed: exit=%d stderr=%s", showRes.ExitCode, showRes.Stderr)
		}
		shown := f16ParseProfileShow(t, showRes.Stdout)
		if shown.ID != "custom-acc" || shown.UpstreamMode != "custom" || shown.CustomUpstream == nil ||
			shown.CustomUpstream.Port != 19001 || shown.CustomUpstream.Type != "socks5" || !shown.InheritGitSSH {
			t.Fatalf("profile show mismatch: %+v", shown)
		}

		// 4. delete 并复查 list 与宿主机目录
		delRes := RunCLI(t, sb.Env(), 10*time.Second, "profile", "delete", "--id", "work-acc", "--json")
		if delRes.ExitCode != 0 {
			t.Fatalf("profile delete failed: exit=%d stdout=%s stderr=%s", delRes.ExitCode, delRes.Stdout, delRes.Stderr)
		}
		if _, err := os.Stat(sb.ProfileDir("work-acc")); !os.IsNotExist(err) {
			t.Fatalf("expected profile dir %s removed after delete, stat err=%v", sb.ProfileDir("work-acc"), err)
		}

		listAfterRes := RunCLI(t, sb.Env(), 10*time.Second, "profile", "list", "--json")
		if listAfterRes.ExitCode != 0 {
			t.Fatalf("profile list after delete failed: %d %s", listAfterRes.ExitCode, listAfterRes.Stderr)
		}
		listAfter := f16ParseProfileList(t, listAfterRes.Stdout)
		if len(listAfter) != 1 || listAfter[0].ID != "custom-acc" {
			t.Fatalf("expected only custom-acc after delete, got %+v", listAfter)
		}

		hostExistedAfter, hostEntriesAfter := f16SnapshotHostAgyProxyDir()
		if hostExistedBefore != hostExistedAfter || hostEntriesBefore != hostEntriesAfter {
			t.Fatalf("host %%APPDATA%%\\agy-proxy mutated! before=(%v,%d) after=(%v,%d)",
				hostExistedBefore, hostEntriesBefore, hostExistedAfter, hostEntriesAfter)
		}
	})

	t.Run("T1-F16-02_DesktopDualProfileConcurrentAndTokenIsolation", func(t *testing.T) {
		sb := NewFullSandbox(t)
		const hostSentinel = "test-dummy-host-token"
		writeSandboxFile(t, sb.HostTokenPath(), []byte(hostSentinel))

		for _, id := range []string{"prof-d1", "prof-d2"} {
			if r := RunCLI(t, sb.Env(), 10*time.Second, "profile", "create", "--id", id, "--name", id, "--json"); r.ExitCode != 0 {
				t.Fatalf("create profile %s failed: %d %s", id, r.ExitCode, r.Stderr)
			}
		}

		basePath := filepath.Join(sb.Root, "desktop_multi_base.json")
		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--target", "antigravity", "--out", basePath, "--json"); r.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}

		r1 := filepath.Join(sb.Root, "d1_ready.json")
		r2 := filepath.Join(sb.Root, "d2_ready.json")
		rep1Path := filepath.Join(sb.Root, "d1_report.json")
		rep2Path := filepath.Join(sb.Root, "d2_report.json")

		bin := ensureProxyBin(t)
		p1 := StartManagedProcess(t, bin, sb.Env(),
			"launch", "--target", "antigravity", "--profile", "prof-d1", "--wait",
			"--",
			"--ready-file", r1,
			"--report-file", rep1Path,
			"--profile-token-check",
			"--profile-token-write", "test-dummy-desktop-1",
			"--sleep", "12s",
		)
		defer p1.KillAndWait()
		p2 := StartManagedProcess(t, bin, sb.Env(),
			"launch", "--target", "antigravity", "--profile", "prof-d2", "--wait",
			"--",
			"--ready-file", r2,
			"--report-file", rep2Path,
			"--profile-token-check",
			"--profile-token-write", "test-dummy-desktop-2",
			"--sleep", "12s",
		)
		defer p2.KillAndWait()

		rd1 := f16WaitStubReady(t, r1, 8*time.Second)
		rd2 := f16WaitStubReady(t, r2, 8*time.Second)

		detRes := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity", "--json")
		if detRes.ExitCode != 0 {
			t.Fatalf("detect failed: %d %s", detRes.ExitCode, detRes.Stderr)
		}
		det := MustUnmarshalJSON[DetectResponseDTO](t, detRes.Stdout)
		desk := f16FindTarget(t, det, "antigravity")
		if !desk.Running || len(desk.MainPIDs) != 2 || !f16ContainsInt(desk.MainPIDs, rd1.PID) || !f16ContainsInt(desk.MainPIDs, rd2.PID) {
			t.Fatalf("expected 2 concurrent desktop MainPIDs (%d, %d), got %+v", rd1.PID, rd2.PID, desk)
		}

		rep1 := f16ReadStubReport(t, rep1Path)
		rep2 := f16ReadStubReport(t, rep2Path)
		for _, tc := range []struct {
			id    string
			rep   f16StubReport
			token string
		}{
			{"prof-d1", rep1, "test-dummy-desktop-1"},
			{"prof-d2", rep2, "test-dummy-desktop-2"},
		} {
			if tc.rep.Error != "" {
				t.Fatalf("%s stub error: %s", tc.id, tc.rep.Error)
			}
			wantUserData := "--user-data-dir=" + sb.ProfileDesktopDataDir(tc.id)
			if !f16ContainsFold(tc.rep.Args, wantUserData) {
				t.Fatalf("%s args missing %q: %v", tc.id, wantUserData, tc.rep.Args)
			}
			if f16GetEnvCI(tc.rep.Env, "AGY_CLI_FORCE_FILE_TOKEN_STORAGE") != "1" {
				t.Fatalf("%s missing AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1", tc.id)
			}
			if !strings.EqualFold(f16GetEnvCI(tc.rep.Env, "USERPROFILE"), sb.ProfileHomeDir(tc.id)) ||
				!strings.EqualFold(f16GetEnvCI(tc.rep.Env, "HOME"), sb.ProfileHomeDir(tc.id)) ||
				!strings.EqualFold(f16GetEnvCI(tc.rep.Env, "APPDATA"), sb.ProfileRoamingDir(tc.id)) ||
				!strings.EqualFold(f16GetEnvCI(tc.rep.Env, "LOCALAPPDATA"), sb.ProfileLocalDir(tc.id)) {
				t.Fatalf("%s isolated env mismatch: USERPROFILE=%q APPDATA=%q LOCALAPPDATA=%q",
					tc.id, f16GetEnvCI(tc.rep.Env, "USERPROFILE"), f16GetEnvCI(tc.rep.Env, "APPDATA"), f16GetEnvCI(tc.rep.Env, "LOCALAPPDATA"))
			}
			if tc.rep.ProfileCheck == nil || !tc.rep.ProfileCheck.ForceFileTokenStorage || !tc.rep.ProfileCheck.TokenFileWritten {
				t.Fatalf("%s unexpected ProfileCheck: %+v", tc.id, tc.rep.ProfileCheck)
			}
			diskTok, err := os.ReadFile(sb.ProfileTokenPath(tc.id))
			if err != nil || string(diskTok) != tc.token {
				t.Fatalf("%s token file content=%q err=%v, want %q", tc.id, string(diskTok), err, tc.token)
			}
		}

		hostTok, err := os.ReadFile(sb.HostTokenPath())
		if err != nil || string(hostTok) != hostSentinel {
			t.Fatalf("host sentinel token mutated: got %q err=%v", string(hostTok), err)
		}

		p1.KillAndWait()
		p2.KillAndWait()

		verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--target", "antigravity", "--baseline", basePath, "--json")
		if verRes.ExitCode != 0 {
			t.Fatalf("integrity verify failed: %d %s", verRes.ExitCode, verRes.Stderr)
		}
		vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout)
		if !vr.AllIntact {
			t.Fatalf("desktop install dir modified during multi-profile launch: %+v", vr)
		}
	})

	t.Run("T1-F16-03_IDEDualProfileConcurrentPrelinkAndLocalization", func(t *testing.T) {
		sb := NewFullSandbox(t)
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})
		f16WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		if r := RunCLI(t, sb.Env(), 10*time.Second, "i18n", "apply", "--target", "antigravity_ide", "--json"); r.ExitCode != 0 {
			t.Fatalf("host i18n apply failed: %d %s", r.ExitCode, r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second, "ide", "sync-proxy", "--enable", "--proxy-addr", sh.Ready.ListenAddr, "--json"); r.ExitCode != 0 {
			t.Fatalf("host ide sync-proxy failed: %d %s", r.ExitCode, r.Stderr)
		}
		sb.EnsureHostIDEExtensionSentinel(t, "test-ext-1.0.0", "sentinel.txt", "host-ext-ok")

		for _, id := range []string{"prof-i1", "prof-i2"} {
			if r := RunCLI(t, sb.Env(), 10*time.Second, "profile", "create", "--id", id, "--name", id, "--localization", "--json"); r.ExitCode != 0 {
				t.Fatalf("create profile %s failed: %d %s", id, r.ExitCode, r.Stderr)
			}
		}

		basePath := filepath.Join(sb.Root, "ide_multi_base.json")
		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--target", "antigravity_ide", "--out", basePath, "--json"); r.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}

		r1 := filepath.Join(sb.Root, "i1_ready.json")
		r2 := filepath.Join(sb.Root, "i2_ready.json")
		rep1Path := filepath.Join(sb.Root, "i1_report.json")
		rep2Path := filepath.Join(sb.Root, "i2_report.json")

		bin := ensureProxyBin(t)
		p1 := StartManagedProcess(t, bin, sb.Env(),
			"launch", "--target", "antigravity_ide", "--profile", "prof-i1", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
			"--",
			"--ready-file", r1,
			"--report-file", rep1Path,
			"--profile-token-check",
			"--profile-token-write", "test-dummy-ide-1",
			"--read-settings", sb.ProfileIDESettingsPath("prof-i1"),
			"--sleep", "12s",
		)
		defer p1.KillAndWait()
		p2 := StartManagedProcess(t, bin, sb.Env(),
			"launch", "--target", "antigravity_ide", "--profile", "prof-i2", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
			"--",
			"--ready-file", r2,
			"--report-file", rep2Path,
			"--profile-token-check",
			"--profile-token-write", "test-dummy-ide-2",
			"--read-settings", sb.ProfileIDESettingsPath("prof-i2"),
			"--sleep", "12s",
		)
		defer p2.KillAndWait()

		rd1 := f16WaitStubReady(t, r1, 8*time.Second)
		rd2 := f16WaitStubReady(t, r2, 8*time.Second)

		detRes := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity_ide", "--json")
		if detRes.ExitCode != 0 {
			t.Fatalf("detect IDE failed: %d %s", detRes.ExitCode, detRes.Stderr)
		}
		det := MustUnmarshalJSON[DetectResponseDTO](t, detRes.Stdout)
		ide := f16FindTarget(t, det, "antigravity_ide")
		if !ide.Running || len(ide.MainPIDs) != 2 || !f16ContainsInt(ide.MainPIDs, rd1.PID) || !f16ContainsInt(ide.MainPIDs, rd2.PID) {
			t.Fatalf("expected 2 IDE MainPIDs (%d, %d), got %+v", rd1.PID, rd2.PID, ide)
		}

		wantCLISHA := FileSHA256(t, sb.CLIExe)
		wantProxyURL := "http://" + sh.Ready.ListenAddr
		rep1 := f16ReadStubReport(t, rep1Path)
		rep2 := f16ReadStubReport(t, rep2Path)
		for _, tc := range []struct {
			id    string
			rep   f16StubReport
			token string
		}{
			{"prof-i1", rep1, "test-dummy-ide-1"},
			{"prof-i2", rep2, "test-dummy-ide-2"},
		} {
			if tc.rep.Error != "" {
				t.Fatalf("%s stub error: %s", tc.id, tc.rep.Error)
			}
			if !f16ContainsFold(tc.rep.Args, "--user-data-dir="+sb.ProfileIDEDataDir(tc.id)) {
				t.Fatalf("%s missing independent --user-data-dir: %v", tc.id, tc.rep.Args)
			}
			if !f16ContainsFold(tc.rep.Args, "--extensions-dir="+sb.IDEUserExtensionsDir()) {
				t.Fatalf("%s missing shared --extensions-dir: %v", tc.id, tc.rep.Args)
			}
			if tc.rep.ProfileCheck == nil || !tc.rep.ProfileCheck.ForceFileTokenStorage ||
				!tc.rep.ProfileCheck.PrelinkedCLIExists || tc.rep.ProfileCheck.PrelinkedCLISHA256 != wantCLISHA {
				t.Fatalf("%s prelinked CLI or token storage check failed: %+v (want sha=%s)", tc.id, tc.rep.ProfileCheck, wantCLISHA)
			}
			if !strings.Contains(strings.ToLower(tc.rep.ProfileCheck.IDEArgvContent), "zh-cn") {
				t.Fatalf("%s argv.json missing locale zh-cn: %q", tc.id, tc.rep.ProfileCheck.IDEArgvContent)
			}
			if gotProxy, _ := tc.rep.SettingsRead["http.proxy"].(string); gotProxy != wantProxyURL {
				t.Fatalf("%s settings.json http.proxy=%q, want %q (all=%+v)", tc.id, gotProxy, wantProxyURL, tc.rep.SettingsRead)
			}
			if tc.rep.ProfileCheck.TokenFileContent != tc.token {
				t.Fatalf("%s token content=%q, want %q", tc.id, tc.rep.ProfileCheck.TokenFileContent, tc.token)
			}
		}

		p1.KillAndWait()
		p2.KillAndWait()

		verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--target", "antigravity_ide", "--baseline", basePath, "--json")
		if verRes.ExitCode != 0 {
			t.Fatalf("verify failed: %d %s", verRes.ExitCode, verRes.Stderr)
		}
		vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout)
		if !vr.AllIntact {
			t.Fatalf("IDE install dir modified: %+v", vr)
		}
	})

	t.Run("T1-F16-04_CLIDualProfileConcurrentProxyTraffic", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		f16WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", hp.Host(), hp.Port(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		f16WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", hp.Host(), hp.Port(), "", "")

		for _, id := range []string{"prof-c1", "prof-c2"} {
			if r := RunCLI(t, sb.Env(), 10*time.Second, "profile", "create", "--id", id, "--name", id, "--json"); r.ExitCode != 0 {
				t.Fatalf("create profile %s failed: %d %s", id, r.ExitCode, r.Stderr)
			}
		}

		rep1Path := filepath.Join(sb.Root, "c1_report.json")
		rep2Path := filepath.Join(sb.Root, "c2_report.json")

		var wg sync.WaitGroup
		errCh := make(chan error, 2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			res := RunCLI(t, sb.Env(), 15*time.Second,
				"launch", "--target", "agy", "--profile", "prof-c1", "--proxy-addr", sh.Ready.ListenAddr, "--wait",
				"--",
				"--report-file", rep1Path,
				"--profile-token-check",
				"--profile-token-write", "test-dummy-cli-1",
				"--http-get", target.URLForProxy("/echo?p=c1"),
				"--ca-file", caFile,
			)
			if res.ExitCode != 0 {
				errCh <- fmt.Errorf("launch prof-c1 failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
			}
		}()
		go func() {
			defer wg.Done()
			res := RunCLI(t, sb.Env(), 15*time.Second,
				"run", "--profile", "prof-c2",
				"--",
				"--report-file", rep2Path,
				"--profile-token-check",
				"--profile-token-write", "test-dummy-cli-2",
				"--http-get", target.URLForProxy("/echo?p=c2"),
				"--ca-file", caFile,
			)
			if res.ExitCode != 0 {
				errCh <- fmt.Errorf("run prof-c2 failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
			}
		}()
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}

		rep1 := f16ReadStubReport(t, rep1Path)
		rep2 := f16ReadStubReport(t, rep2Path)
		if rep1.ProfileCheck == nil || !rep1.ProfileCheck.ForceFileTokenStorage ||
			!strings.EqualFold(f16GetEnvCI(rep1.Env, "USERPROFILE"), sb.ProfileHomeDir("prof-c1")) {
			t.Fatalf("prof-c1 isolation mismatch: %+v", rep1.ProfileCheck)
		}
		if rep2.ProfileCheck == nil || !rep2.ProfileCheck.ForceFileTokenStorage ||
			!strings.EqualFold(f16GetEnvCI(rep2.Env, "USERPROFILE"), sb.ProfileHomeDir("prof-c2")) {
			t.Fatalf("prof-c2 isolation mismatch: %+v", rep2.ProfileCheck)
		}

		tok1, err := os.ReadFile(sb.ProfileTokenPath("prof-c1"))
		if err != nil || string(tok1) != "test-dummy-cli-1" {
			t.Fatalf("prof-c1 token mismatch: %q err=%v", string(tok1), err)
		}
		tok2, err := os.ReadFile(sb.ProfileTokenPath("prof-c2"))
		if err != nil || string(tok2) != "test-dummy-cli-2" {
			t.Fatalf("prof-c2 token mismatch: %q err=%v", string(tok2), err)
		}
		if _, err := os.Stat(sb.HostTokenPath()); !os.IsNotExist(err) {
			t.Fatalf("host token path unexpectedly created: %s", sb.HostTokenPath())
		}

		if target.HitCount() != 2 {
			t.Fatalf("expected 2 target hits, got %d", target.HitCount())
		}
		target.AssertAllHitsViaEgress(t, hp.EgressAddrs())
	})

	t.Run("T1-F16-05_ProfileCustomUpstreamRoutingSplit", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})

		upGlobal := NewMockHTTPProxy(t, HTTPProxyOptions{})
		upCustom := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{
			RequireAuth: true,
			Username:    "test-user-s5",
			Password:    "test-pass-s5",
		})

		f16WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", upGlobal.Host(), upGlobal.Port(), "", "")

		if r := RunCLI(t, sb.Env(), 10*time.Second,
			"profile", "create", "--id", "p-global", "--name", "全局出口", "--upstream-mode", "global", "--json",
		); r.ExitCode != 0 {
			t.Fatalf("create p-global failed: %d %s", r.ExitCode, r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second,
			"profile", "create",
			"--id", "p-custom",
			"--name", "专属出口",
			"--upstream-mode", "custom",
			"--upstream-type", "socks5",
			"--upstream-host", upCustom.Host(),
			"--upstream-port", fmt.Sprintf("%d", upCustom.Port()),
			"--upstream-user", "test-user-s5",
			"--upstream-pass", "test-pass-s5",
			"--json",
		); r.ExitCode != 0 {
			t.Fatalf("create p-custom failed: %d %s", r.ExitCode, r.Stderr)
		}

		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		f16WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", upGlobal.Host(), upGlobal.Port(), "", "")

		// 阶段 1：global profile 走 upGlobal
		repG := filepath.Join(sb.Root, "pg_rep.json")
		rG := RunCLI(t, sb.Env(), 15*time.Second,
			"launch", "--target", "agy", "--profile", "p-global", "--wait",
			"--", "--report-file", repG, "--http-get", target.URLForProxy("/echo?m=g"), "--ca-file", caFile,
		)
		if rG.ExitCode != 0 {
			t.Fatalf("launch p-global failed: %d stdout=%s stderr=%s", rG.ExitCode, rG.Stdout, rG.Stderr)
		}
		if upGlobal.HitCount() != 1 || upCustom.HitCount() != 0 {
			t.Fatalf("p-global routing mismatch: upGlobal=%d upCustom=%d", upGlobal.HitCount(), upCustom.HitCount())
		}
		target.AssertAllHitsViaEgress(t, upGlobal.EgressAddrs())

		// 重置计数，进入阶段 2：custom profile 走 upCustom
		target.ResetHits()
		upGlobal.ResetRecords()
		upCustom.ResetRecords()

		repC := filepath.Join(sb.Root, "pc_rep.json")
		rC := RunCLI(t, sb.Env(), 15*time.Second,
			"launch", "--target", "agy", "--profile", "p-custom", "--wait",
			"--", "--report-file", repC, "--http-get", target.URLForProxy("/echo?m=c"), "--ca-file", caFile,
		)
		if rC.ExitCode != 0 {
			t.Fatalf("launch p-custom failed: %d stdout=%s stderr=%s", rC.ExitCode, rC.Stdout, rC.Stderr)
		}
		if upCustom.HitCount() < 1 || upCustom.AuthSuccessCount() < 1 || upGlobal.HitCount() != 0 {
			t.Fatalf("p-custom routing mismatch: upCustomHits=%d authOK=%d upGlobalHits=%d",
				upCustom.HitCount(), upCustom.AuthSuccessCount(), upGlobal.HitCount())
		}
		target.AssertAllHitsViaEgress(t, upCustom.EgressAddrs())
		_ = sh
	})
}

// ============================================================================
// Tier 2 — F16: Profile 隔离边界与异常 (T2-F16-01 .. T2-F16-05)
// 严禁调用 t.Parallel()
// ============================================================================

func TestT2_F16_ProfileIsolationEdge(t *testing.T) {
	t.Run("T2-F16-01_InvalidProfileIDAnd64CharBoundary", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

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
		for _, badID := range invalidIDs {
			res := RunCLI(t, sb.Env(), 10*time.Second,
				"profile", "create", "--id", badID, "--name", "bad", "--json",
			)
			f16AssertNoPanic(t, res, "T2-F16-01-cli-"+badID)
			if res.ExitCode == 0 {
				t.Fatalf("CLI unexpectedly accepted invalid profile ID %q", badID)
			}

			code, _, raw := sh.Client.CreateProfile(t, map[string]any{
				"id":   badID,
				"name": "bad",
			})
			if code != http.StatusBadRequest && code != http.StatusUnprocessableEntity {
				t.Fatalf("WebUI expected 400/422 for invalid profile ID %q, got %d body=%s", badID, code, string(raw))
			}
		}

		// 确认沙盒根下不存在越权 escape 目录
		if _, err := os.Stat(filepath.Join(sb.ConfigDir, "escape")); !os.IsNotExist(err) {
			t.Fatalf("path traversal escape directory created!")
		}
		if _, err := os.Stat(filepath.Join(sb.Root, "escape")); !os.IsNotExist(err) {
			t.Fatalf("path traversal escape directory created under sandbox root!")
		}

		// 64 字符合法边界（含 - 和 _）
		valid64 := "a_b-1" + strings.Repeat("a", 64-len("a_b-1"))
		if len(valid64) != 64 {
			t.Fatalf("internal test bug: valid64 len=%d", len(valid64))
		}
		okCreate := RunCLI(t, sb.Env(), 10*time.Second,
			"profile", "create", "--id", valid64, "--name", "boundary-64", "--json",
		)
		if okCreate.ExitCode != 0 {
			t.Fatalf("expected 64-char valid profile ID to succeed, got %d stdout=%s stderr=%s", okCreate.ExitCode, okCreate.Stdout, okCreate.Stderr)
		}
		okDel := RunCLI(t, sb.Env(), 10*time.Second,
			"profile", "delete", "--id", valid64, "--json",
		)
		if okDel.ExitCode != 0 {
			t.Fatalf("expected 64-char profile delete to succeed, got %d stderr=%s", okDel.ExitCode, okDel.Stderr)
		}
	})

	t.Run("T2-F16-02_DuplicateAndNonExistentProfileErrors", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		if r := RunCLI(t, sb.Env(), 10*time.Second,
			"profile", "create", "--id", "dup-id", "--name", "原账号", "--note", "keep-me", "--json",
		); r.ExitCode != 0 {
			t.Fatalf("initial create dup-id failed: %d %s", r.ExitCode, r.Stderr)
		}

		// 重复创建（CLI + WebUI）
		dupCLI := RunCLI(t, sb.Env(), 10*time.Second,
			"profile", "create", "--id", "dup-id", "--name", "覆盖账号", "--json",
		)
		f16AssertNoPanic(t, dupCLI, "T2-F16-02-dup-cli")
		if dupCLI.ExitCode == 0 {
			t.Fatalf("expected non-zero exit on duplicate profile create")
		}
		dupCode, _, dupBody := sh.Client.CreateProfile(t, map[string]any{
			"id":   "dup-id",
			"name": "覆盖账号",
		})
		if dupCode != http.StatusConflict && dupCode != http.StatusBadRequest {
			t.Fatalf("expected 409/400 on duplicate WebUI CreateProfile, got %d body=%s", dupCode, string(dupBody))
		}

		// 验证原 dup-id 未被覆盖
		showRes := RunCLI(t, sb.Env(), 10*time.Second, "profile", "show", "--id", "dup-id", "--json")
		if showRes.ExitCode != 0 {
			t.Fatalf("show dup-id failed: %d", showRes.ExitCode)
		}
		orig := f16ParseProfileShow(t, showRes.Stdout)
		if orig.Name != "原账号" || orig.Note != "keep-me" {
			t.Fatalf("original dup-id overwritten! got %+v", orig)
		}

		// 不存在 ID 的操作
		for _, tc := range []struct {
			label string
			args  []string
		}{
			{"show-missing", []string{"profile", "show", "--id", "non-existent", "--json"}},
			{"delete-missing", []string{"profile", "delete", "--id", "non-existent", "--json"}},
			{"launch-missing", []string{"launch", "--target", "agy", "--profile", "non-existent", "--json"}},
			{"run-missing", []string{"run", "--profile", "non-existent", "--", "--version"}},
		} {
			r := RunCLI(t, sb.Env(), 10*time.Second, tc.args...)
			f16AssertNoPanic(t, r, "T2-F16-02-"+tc.label)
			if r.ExitCode == 0 {
				t.Fatalf("%s unexpectedly succeeded for non-existent profile", tc.label)
			}
			if strings.TrimSpace(r.Stdout+r.Stderr) == "" {
				t.Fatalf("%s returned empty error output", tc.label)
			}
		}

		delCode, delBody := sh.Client.DeleteProfile(t, "non-existent")
		if delCode != http.StatusNotFound && delCode != http.StatusBadRequest {
			t.Fatalf("expected 404/400 for DELETE /api/v1/profiles/non-existent, got %d body=%s", delCode, string(delBody))
		}
	})

	t.Run("T2-F16-03_MissingHostCLIOrExtensionsGracefulError", func(t *testing.T) {
		// 仅安装 IDE，故意不安装 agy.exe 与宿主扩展目录
		sb := NewSandbox(t, SandboxOptions{WithIDE: true})
		if r := RunCLI(t, sb.Env(), 10*time.Second, "profile", "create", "--id", "p-missing", "--name", "缺失依赖", "--json"); r.ExitCode != 0 {
			t.Fatalf("create p-missing failed: %d %s", r.ExitCode, r.Stderr)
		}

		// 1. launch agy 必报错
		cliRes := RunCLI(t, sb.Env(), 10*time.Second, "launch", "--target", "agy", "--profile", "p-missing", "--json")
		f16AssertNoPanic(t, cliRes, "T2-F16-03-agy")
		if cliRes.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when launching missing agy.exe")
		}

		// 2. launch IDE：无论是返回明确错误还是安全降级启动，都绝不能 panic 或写出 0 字节残缺 agy.exe
		ideRes := RunCLI(t, sb.Env(), 10*time.Second,
			"launch", "--target", "antigravity_ide", "--profile", "p-missing", "--wait", "--", "--version",
		)
		f16AssertNoPanic(t, ideRes, "T2-F16-03-ide")
		if info, err := os.Stat(sb.ProfilePrelinkedCLIPath("p-missing")); err == nil && info.Size() == 0 {
			t.Fatalf("created corrupt 0-byte prelinked agy.exe at %s", sb.ProfilePrelinkedCLIPath("p-missing"))
		}
		if ideRes.ExitCode == 0 {
			combined := strings.ToLower(ideRes.Stdout + "\n" + ideRes.Stderr)
			if !strings.Contains(combined, "agy") {
				t.Fatalf("expected missing agy hint if IDE launch degraded gracefully, got:\n%s", combined)
			}
		}
	})

	t.Run("T2-F16-04_DeleteProfileIsolationAndIntegrity", func(t *testing.T) {
		sb := NewFullSandbox(t)
		const hostSentinel = "test-dummy-host-keep"
		writeSandboxFile(t, sb.HostTokenPath(), []byte(hostSentinel))

		basePath := filepath.Join(sb.Root, "del_base.json")
		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json"); r.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}
		if r := RunCLI(t, sb.Env(), 10*time.Second, "profile", "create", "--id", "p-del", "--name", "待删除", "--json"); r.ExitCode != 0 {
			t.Fatalf("create p-del failed: %d %s", r.ExitCode, r.Stderr)
		}

		readyPath := filepath.Join(sb.Root, "pdel_ready.json")
		repPath := filepath.Join(sb.Root, "pdel_rep.json")
		bin := ensureProxyBin(t)
		proc := StartManagedProcess(t, bin, sb.Env(),
			"launch", "--target", "antigravity", "--profile", "p-del", "--wait",
			"--", "--ready-file", readyPath, "--report-file", repPath, "--profile-token-write", "test-dummy-pdel", "--sleep", "12s",
		)
		defer proc.KillAndWait()
		rd := f16WaitStubReady(t, readyPath, 8*time.Second)

		// 运行中尝试删除（允许被安全拒绝或清理，但绝不能 panic）
		midDel := RunCLI(t, sb.Env(), 10*time.Second, "profile", "delete", "--id", "p-del", "--json")
		f16AssertNoPanic(t, midDel, "T2-F16-04-while-running")

		// 终止进程后再次确保彻底删除
		proc.KillAndWait()
		killProcessTree(rd.PID)
		if _, err := os.Stat(sb.ProfileDir("p-del")); err == nil {
			finDel := RunCLI(t, sb.Env(), 10*time.Second, "profile", "delete", "--id", "p-del", "--json")
			f16AssertNoPanic(t, finDel, "T2-F16-04-after-stop")
			if finDel.ExitCode != 0 {
				t.Fatalf("delete p-del after stop failed: exit=%d stdout=%s stderr=%s", finDel.ExitCode, finDel.Stdout, finDel.Stderr)
			}
		}
		if _, err := os.Stat(sb.ProfileDir("p-del")); !os.IsNotExist(err) {
			t.Fatalf("expected p-del directory removed, stat err=%v", err)
		}

		hostAfter, err := os.ReadFile(sb.HostTokenPath())
		if err != nil || string(hostAfter) != hostSentinel {
			t.Fatalf("host token sentinel modified: %q err=%v", string(hostAfter), err)
		}
		verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
		if verRes.ExitCode != 0 {
			t.Fatalf("integrity verify failed: %d %s", verRes.ExitCode, verRes.Stderr)
		}
		vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout)
		if !vr.AllIntact {
			t.Fatalf("install dir modified after profile deletion: %+v", vr)
		}
	})

	t.Run("T2-F16-05_CustomUnreachableUpstreamNoFallback", func(t *testing.T) {
		sb := NewFullSandbox(t)
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})

		upGlobal := NewMockHTTPProxy(t, HTTPProxyOptions{})
		deadAddr := f16ReserveDeadAddr(t)
		deadHost, deadPortStr, _ := net.SplitHostPort(deadAddr)

		f16WriteGatewayConfig(t, sb, "127.0.0.1:0", "http", upGlobal.Host(), upGlobal.Port(), "", "")
		if r := RunCLI(t, sb.Env(), 10*time.Second,
			"profile", "create",
			"--id", "p-broken-up",
			"--name", "死端口专属",
			"--upstream-mode", "custom",
			"--upstream-type", "http",
			"--upstream-host", deadHost,
			"--upstream-port", deadPortStr,
			"--json",
		); r.ExitCode != 0 {
			t.Fatalf("create p-broken-up failed: %d %s", r.ExitCode, r.Stderr)
		}

		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})
		f16WriteGatewayConfig(t, sb, sh.Ready.ListenAddr, "http", upGlobal.Host(), upGlobal.Port(), "", "")
		upGlobal.ResetRecords()
		target.ResetHits()

		repPath := filepath.Join(sb.Root, "broken_up.json")
		res := RunCLI(t, sb.Env("AGY_STUB_DIRECT_RESOLVE=1"), 15*time.Second,
			"launch", "--target", "agy", "--profile", "p-broken-up", "--wait",
			"--",
			"--report-file", repPath,
			"--fail-on-http-error",
			"--http-get", target.URLForProxy("/echo?m=broken"),
			"--ca-file", caFile,
		)
		f16AssertNoPanic(t, res, "T2-F16-05")
		if res.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when custom upstream is unreachable")
		}

		if raw, err := os.ReadFile(repPath); err == nil {
			var rep f16StubReport
			if json.Unmarshal(raw, &rep) == nil && len(rep.HTTPResults) > 0 {
				hr := rep.HTTPResults[0]
				if hr.Error == "" && hr.StatusCode < 500 {
					t.Fatalf("expected HTTP failure (>=500 or error) for broken custom upstream, got %+v", hr)
				}
			}
		}

		// 防假阳性双零断言：绝不退回全局上游，也绝不静默直连靶标
		if upGlobal.HitCount() != 0 {
			t.Fatalf("FALLBACK LEAK DETECTED: custom broken upstream fell back to global upstream! upGlobal.HitCount=%d", upGlobal.HitCount())
		}
		if target.HitCount() != 0 || len(target.NewConnAddrs()) != 0 {
			t.Fatalf("SILENT DIRECT LEAK DETECTED: target.HitCount=%d newConns=%v", target.HitCount(), target.NewConnAddrs())
		}
		_ = sh
	})
}
