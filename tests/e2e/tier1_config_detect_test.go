//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ============================================================================
// Tier 1 专属本地辅助函数（严格加 t1 前缀以防与同包 tier2_* 命名冲突）
// ============================================================================

type t1StubReport struct {
	PID          int               `json:"pid"`
	PPID         int               `json:"ppid"`
	Executable   string            `json:"executable"`
	BaseName     string            `json:"base_name"`
	Args         []string          `json:"args"`
	Env          map[string]string `json:"env"`
	ProxyUsed    string            `json:"proxy_used"`
	LocalAddrs   []string          `json:"local_addrs"`
	HTTPResults  []t1StubHTTPRes   `json:"http_results"`
	ChildPIDs    []int             `json:"child_pids"`
	CDPAddr      string            `json:"cdp_addr"`
	SettingsRead map[string]any    `json:"settings_read"`
	Error        string            `json:"error"`
}

type t1StubHTTPRes struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Body       string `json:"body"`
	LocalAddr  string `json:"local_addr"`
	ProxyUsed  string `json:"proxy_used"`
	Error      string `json:"error"`
}

type t1StubReady struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	CDPAddr string `json:"cdp_addr"`
}

func t1ReserveUnusedLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func t1FindTarget(t *testing.T, resp DetectResponseDTO, id string) TargetStatusDTO {
	t.Helper()
	for _, tgt := range resp.Targets {
		if tgt.ID == id {
			return tgt
		}
	}
	t.Fatalf("target %q not found in detect response: %+v", id, resp.Targets)
	return TargetStatusDTO{}
}

func t1ContainsString(slice []string, want string) bool {
	for _, s := range slice {
		if s == want {
			return true
		}
	}
	return false
}

func t1ContainsFoldSubstr(slice []string, substr string) bool {
	for _, s := range slice {
		if strings.Contains(strings.ToLower(s), strings.ToLower(substr)) {
			return true
		}
	}
	return false
}

func t1ContainsInt(slice []int, want int) bool {
	for _, v := range slice {
		if v == want {
			return true
		}
	}
	return false
}

func t1WaitStubReady(t *testing.T, readyPath string, timeout time.Duration) t1StubReady {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(readyPath)
		if err == nil && len(bytes.TrimSpace(data)) > 0 {
			var r t1StubReady
			if json.Unmarshal(data, &r) == nil && r.PID > 0 {
				return r
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for stub ready file: %s", readyPath)
	return t1StubReady{}
}

func t1WaitStubReports(t *testing.T, dir string, expectedCount int, timeout time.Duration) []t1StubReport {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		entries, err := os.ReadDir(dir)
		if err == nil && len(entries) >= expectedCount {
			var reports []t1StubReport
			allValid := true
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
					continue
				}
				raw, readErr := os.ReadFile(filepath.Join(dir, e.Name()))
				if readErr != nil {
					allValid = false
					break
				}
				var rep t1StubReport
				if json.Unmarshal(raw, &rep) != nil || rep.PID <= 0 {
					allValid = false
					break
				}
				reports = append(reports, rep)
			}
			if allValid && len(reports) >= expectedCount {
				return reports
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	entries, _ := os.ReadDir(dir)
	t.Fatalf("timeout waiting for %d stub reports in %s (got %d)", expectedCount, dir, len(entries))
	return nil
}

func t1IsLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ============================================================================
// F1: 配置中心与零硬编码敏感脱敏 (T1-F01-01 .. T1-F01-05)
// ============================================================================

func TestT1_F01_ConfigLifecycle(t *testing.T) {
	t.Run("T1-F01-01_InitSanitizedDefaults", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("config init failed: exit=%d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}

		cfgPath := filepath.Join(sb.ConfigDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read generated config.json: %v", err)
		}
		if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
			t.Fatalf("config.json unexpectedly contains UTF-8 BOM")
		}

		diskCfg := MustUnmarshalJSON[ConfigDTO](t, string(raw))
		cliCfg := MustUnmarshalJSON[ConfigDTO](t, res.Stdout)

		for label, cfg := range map[string]ConfigDTO{"disk": diskCfg, "cli": cliCfg} {
			if !strings.HasPrefix(cfg.ListenAddr, "127.0.0.1:") {
				t.Fatalf("%s listen_addr expected 127.0.0.1:*, got %q", label, cfg.ListenAddr)
			}
			if cfg.Upstream.Type != "" || cfg.Upstream.Host != "" || cfg.Upstream.Port != 0 {
				t.Fatalf("%s upstream expected empty defaults, got %+v", label, cfg.Upstream)
			}
			if cfg.Upstream.Password != "" || cfg.Upstream.PasswordSet {
				t.Fatalf("%s upstream password expected unset, got %+v", label, cfg.Upstream)
			}
			if !t1ContainsString(cfg.BypassHosts, "localhost") || !t1ContainsString(cfg.BypassHosts, "127.0.0.1") {
				t.Fatalf("%s bypass_hosts missing loopback entries: %v", label, cfg.BypassHosts)
			}
		}
	})

	t.Run("T1-F01-02_ShowConfigAndMaskPassword", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		cfgPath := filepath.Join(sb.ConfigDir, "config.json")
		const secret = "test-dummy-secret"
		writeSandboxJSON(t, cfgPath, map[string]any{
			"listen_addr": "127.0.0.1:17890",
			"upstream": map[string]any{
				"type":     "socks5",
				"host":     "127.0.0.1",
				"port":     18888,
				"username": "u1",
				"password": secret,
			},
			"bypass_hosts": []string{"localhost", "127.0.0.1"},
		})

		res := RunCLI(t, sb.Env(), 10*time.Second, "config", "show", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("config show failed: exit=%d stderr=%s", res.ExitCode, res.Stderr)
		}
		if strings.Contains(res.Stdout, secret) || strings.Contains(res.Stderr, secret) {
			t.Fatalf("config show leaked plaintext password in output!\nstdout=%s", res.Stdout)
		}

		cfg := MustUnmarshalJSON[ConfigDTO](t, res.Stdout)
		if cfg.Upstream.Type != "socks5" || cfg.Upstream.Host != "127.0.0.1" || cfg.Upstream.Port != 18888 {
			t.Fatalf("unexpected upstream: %+v", cfg.Upstream)
		}
		if cfg.Upstream.Username != "u1" || !cfg.Upstream.PasswordSet || cfg.Upstream.Password != "" {
			t.Fatalf("unexpected auth masking fields: %+v", cfg.Upstream)
		}
	})

	t.Run("T1-F01-03_SetConfigAndPersistPreserveBypass", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		if res := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json"); res.ExitCode != 0 {
			t.Fatalf("config init failed: %d %s", res.ExitCode, res.Stderr)
		}

		cfgPath := filepath.Join(sb.ConfigDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read init config: %v", err)
		}
		initCfg := MustUnmarshalJSON[ConfigDTO](t, string(raw))
		initCfg.BypassHosts = append(initCfg.BypassHosts, "custom.bypass.local")
		writeSandboxJSON(t, cfgPath, initCfg)

		newListen := t1ReserveUnusedLoopbackAddr(t)
		resSet := RunCLI(t, sb.Env(), 10*time.Second,
			"config", "set",
			"--listen", newListen,
			"--upstream-type", "socks5",
			"--upstream-host", "127.0.0.1",
			"--upstream-port", "19999",
			"--json",
		)
		if resSet.ExitCode != 0 {
			t.Fatalf("config set failed: exit=%d stdout=%s stderr=%s", resSet.ExitCode, resSet.Stdout, resSet.Stderr)
		}

		resShow := RunCLI(t, sb.Env(), 10*time.Second, "config", "show", "--json")
		if resShow.ExitCode != 0 {
			t.Fatalf("second config show failed: %d %s", resShow.ExitCode, resShow.Stderr)
		}
		cfg := MustUnmarshalJSON[ConfigDTO](t, resShow.Stdout)
		if cfg.ListenAddr != newListen {
			t.Fatalf("listen_addr mismatch: got %q, want %q", cfg.ListenAddr, newListen)
		}
		if cfg.Upstream.Type != "socks5" || cfg.Upstream.Host != "127.0.0.1" || cfg.Upstream.Port != 19999 {
			t.Fatalf("upstream not persisted: %+v", cfg.Upstream)
		}
		if !t1ContainsString(cfg.BypassHosts, "custom.bypass.local") || !t1ContainsString(cfg.BypassHosts, "localhost") {
			t.Fatalf("bypass_hosts lost after config set: %v", cfg.BypassHosts)
		}
	})

	t.Run("T1-F01-04_MultiConfigDirIsolation", func(t *testing.T) {
		realAppData := os.Getenv("APPDATA")
		var realCfgPath string
		var existedBefore bool
		var contentBefore []byte
		var modTimeBefore time.Time
		if realAppData != "" {
			realCfgPath = filepath.Join(realAppData, "agy-proxy", "config.json")
			if st, err := os.Stat(realCfgPath); err == nil {
				existedBefore = true
				modTimeBefore = st.ModTime()
				contentBefore, _ = os.ReadFile(realCfgPath)
			}
		}

		sbA := NewEmptySandbox(t)
		sbB := NewEmptySandbox(t)

		if r := RunCLI(t, sbA.Env(), 10*time.Second, "config", "set", "--upstream-type", "http", "--upstream-host", "127.0.0.1", "--upstream-port", "11111", "--json"); r.ExitCode != 0 {
			t.Fatalf("sbA config set failed: %d %s", r.ExitCode, r.Stderr)
		}
		if r := RunCLI(t, sbB.Env(), 10*time.Second, "config", "set", "--upstream-type", "http", "--upstream-host", "127.0.0.1", "--upstream-port", "22222", "--json"); r.ExitCode != 0 {
			t.Fatalf("sbB config set failed: %d %s", r.ExitCode, r.Stderr)
		}

		showA := RunCLI(t, sbA.Env(), 10*time.Second, "config", "show", "--json")
		showB := RunCLI(t, sbB.Env(), 10*time.Second, "config", "show", "--json")
		if showA.ExitCode != 0 || showB.ExitCode != 0 {
			t.Fatalf("config show failed: A=%d B=%d", showA.ExitCode, showB.ExitCode)
		}
		cfgA := MustUnmarshalJSON[ConfigDTO](t, showA.Stdout)
		cfgB := MustUnmarshalJSON[ConfigDTO](t, showB.Stdout)
		if cfgA.Upstream.Port != 11111 || cfgB.Upstream.Port != 22222 {
			t.Fatalf("config isolation broken: portA=%d portB=%d", cfgA.Upstream.Port, cfgB.Upstream.Port)
		}

		if realCfgPath != "" {
			stAfter, errAfter := os.Stat(realCfgPath)
			if !existedBefore {
				if errAfter == nil {
					t.Fatalf("host real config %s was unexpectedly created!", realCfgPath)
				}
			} else {
				if errAfter != nil {
					t.Fatalf("host real config %s disappeared: %v", realCfgPath, errAfter)
				}
				contentAfter, _ := os.ReadFile(realCfgPath)
				if !bytes.Equal(contentBefore, contentAfter) || !stAfter.ModTime().Equal(modTimeBefore) {
					t.Fatalf("host real config %s was mutated!", realCfgPath)
				}
			}
		}
	})

	t.Run("T1-F01-05_TargetOverridesPersistence", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json"); r.ExitCode != 0 {
			t.Fatalf("config init failed: %d %s", r.ExitCode, r.Stderr)
		}
		customAgy := filepath.Join(sb.Root, "custom", "agy.exe")
		resSet := RunCLI(t, sb.Env(), 10*time.Second, "config", "set", "--target-override", "agy="+customAgy, "--json")
		if resSet.ExitCode != 0 {
			t.Fatalf("config set --target-override failed: %d stdout=%s stderr=%s", resSet.ExitCode, resSet.Stdout, resSet.Stderr)
		}

		resShow := RunCLI(t, sb.Env(), 10*time.Second, "config", "show", "--json")
		if resShow.ExitCode != 0 {
			t.Fatalf("config show failed: %d %s", resShow.ExitCode, resShow.Stderr)
		}
		cfgShow := MustUnmarshalJSON[ConfigDTO](t, resShow.Stdout)
		if cfgShow.TargetOverrides["agy"] != customAgy {
			t.Fatalf("TargetOverrides[agy] = %q, want %q", cfgShow.TargetOverrides["agy"], customAgy)
		}

		raw, err := os.ReadFile(filepath.Join(sb.ConfigDir, "config.json"))
		if err != nil {
			t.Fatalf("read config.json: %v", err)
		}
		cfgDisk := MustUnmarshalJSON[ConfigDTO](t, string(raw))
		if cfgDisk.TargetOverrides["agy"] != customAgy {
			t.Fatalf("disk TargetOverrides[agy] = %q, want %q", cfgDisk.TargetOverrides["agy"], customAgy)
		}
	})
}

// ============================================================================
// F2: 三目标程序自动安装探测 (T1-F02-01 .. T1-F02-05)
// ============================================================================

func TestT1_F02_TargetDetection(t *testing.T) {
	t.Run("T1-F02-01_StandardSandboxAllThreeTargets", func(t *testing.T) {
		sb := NewFullSandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		resp := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		if len(resp.Targets) != 3 {
			t.Fatalf("expected 3 targets, got %d: %+v", len(resp.Targets), resp.Targets)
		}
		for _, id := range []string{"antigravity", "antigravity_ide", "agy"} {
			tgt := t1FindTarget(t, resp, id)
			if !tgt.Installed {
				t.Fatalf("expected target %s installed=true, got %+v", id, tgt)
			}
			if !strings.HasPrefix(strings.ToLower(tgt.InstallDir), strings.ToLower(sb.Root)) ||
				!strings.HasPrefix(strings.ToLower(tgt.ExecutablePath), strings.ToLower(sb.Root)) {
				t.Fatalf("target %s escaped sandbox root %s: dir=%s exe=%s", id, sb.Root, tgt.InstallDir, tgt.ExecutablePath)
			}
		}
	})

	t.Run("T1-F02-02_ParseCLIVersionJSON", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithCLI: true, CLIVersion: "1.5.20"})
		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "agy", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect --target agy failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		resp := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		tgt := t1FindTarget(t, resp, "agy")
		if !tgt.Installed || tgt.Version != "1.5.20" {
			t.Fatalf("expected agy installed with version 1.5.20, got %+v", tgt)
		}
	})

	t.Run("T1-F02-03_DiscoverViaPATH", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		portableIDEDir := filepath.Join(sb.Root, "portable_ide")
		portableIDEExe := filepath.Join(portableIDEDir, "Antigravity IDE.exe")
		portableIDECmdDir := filepath.Join(portableIDEDir, "bin")
		portableIDECmd := filepath.Join(portableIDECmdDir, "antigravity-ide.cmd")
		copyStubWithTag(t, portableIDEExe, "portable-ide")
		writeSandboxFile(t, portableIDECmd, []byte("@echo off\r\n\"%~dp0..\\Antigravity IDE.exe\" %*\r\n"))
		writeSandboxJSON(t, filepath.Join(portableIDEDir, "resources", "app", "product.json"), map[string]any{
			"nameShort": "Antigravity IDE",
			"version":   "2.7.0",
		})

		portableCLIDir := filepath.Join(sb.Root, "portable_cli")
		portableCLIExe := filepath.Join(portableCLIDir, "agy.exe")
		copyStubWithTag(t, portableCLIExe, "portable-cli")
		writeSandboxJSON(t, filepath.Join(portableCLIDir, "agy.version.json"), map[string]any{
			"version": "1.6.0",
		})

		sb.ExtraPathDirs = append(sb.ExtraPathDirs, portableIDECmdDir, portableIDEDir, portableCLIDir)
		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect via PATH failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		resp := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)

		ide := t1FindTarget(t, resp, "antigravity_ide")
		cli := t1FindTarget(t, resp, "agy")
		if !ide.Installed || !strings.EqualFold(ide.ExecutablePath, portableIDEExe) {
			t.Fatalf("antigravity_ide not discovered via PATH: %+v", ide)
		}
		if !cli.Installed || !strings.EqualFold(cli.ExecutablePath, portableCLIExe) {
			t.Fatalf("agy not discovered via PATH: %+v", cli)
		}
	})

	t.Run("T1-F02-04_TargetOverridesPriority", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithIDE: true, IDEVersion: "1.0.0"})
		overrideDir := filepath.Join(sb.Root, "override_ide")
		overrideExe := filepath.Join(overrideDir, "Antigravity IDE.exe")
		copyStubWithTag(t, overrideExe, "override-ide-2.9.1")
		writeSandboxJSON(t, filepath.Join(overrideDir, "resources", "app", "product.json"), map[string]any{
			"nameShort": "Antigravity IDE",
			"version":   "2.9.1",
		})
		writeSandboxJSON(t, filepath.Join(sb.ConfigDir, "config.json"), map[string]any{
			"listen_addr": "127.0.0.1:17890",
			"target_overrides": map[string]string{
				"antigravity_ide": overrideExe,
			},
		})

		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect with override failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		resp := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		ide := t1FindTarget(t, resp, "antigravity_ide")
		if !ide.Installed || !strings.EqualFold(ide.ExecutablePath, overrideExe) || ide.Version != "2.9.1" {
			t.Fatalf("expected override IDE exe=%s ver=2.9.1, got %+v", overrideExe, ide)
		}
	})

	t.Run("T1-F02-05_ThirdPartyArtifactsReadOnly", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{
			WithDesktop:             true,
			WithIDE:                 true,
			WithThirdPartyArtifacts: true,
		})
		deskDLL := filepath.Join(sb.DesktopDir, "version.dll")
		deskCfg := filepath.Join(sb.DesktopDir, "config.json")
		ideDLL := filepath.Join(sb.IDEDir, "version.dll")
		ideCfg := filepath.Join(sb.IDEDir, "config.json")
		ideVsix := filepath.Join(sb.IDEDir, "antigravity-proxy.vsix")

		beforeHashes := map[string]string{
			deskDLL: FileSHA256(t, deskDLL),
			deskCfg: FileSHA256(t, deskCfg),
			ideDLL:  FileSHA256(t, ideDLL),
			ideCfg:  FileSHA256(t, ideCfg),
			ideVsix: FileSHA256(t, ideVsix),
		}

		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		resp := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		desk := t1FindTarget(t, resp, "antigravity")
		ide := t1FindTarget(t, resp, "antigravity_ide")

		if !t1ContainsFoldSubstr(desk.ThirdPartyArtifacts, "version.dll") || !t1ContainsFoldSubstr(desk.ThirdPartyArtifacts, "config.json") {
			t.Fatalf("desktop third_party_artifacts missing expected items: %v", desk.ThirdPartyArtifacts)
		}
		if !t1ContainsFoldSubstr(ide.ThirdPartyArtifacts, "version.dll") || !t1ContainsFoldSubstr(ide.ThirdPartyArtifacts, "config.json") {
			t.Fatalf("ide third_party_artifacts missing expected items: %v", ide.ThirdPartyArtifacts)
		}

		for path, wantHash := range beforeHashes {
			if got := FileSHA256(t, path); got != wantHash {
				t.Fatalf("third-party artifact %s modified during detect: before=%s after=%s", path, wantHash, got)
			}
		}
	})
}

// ============================================================================
// F3: 进程树与主/子进程角色识别 (T1-F03-01 .. T1-F03-05，严禁 t.Parallel())
// ============================================================================

func TestT1_F03_ProcessTreeRecognition(t *testing.T) {
	t.Run("T1-F03-01_AllTargetsStopped", func(t *testing.T) {
		sb := NewFullSandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		resp := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		for _, id := range []string{"antigravity", "antigravity_ide", "agy"} {
			tgt := t1FindTarget(t, resp, id)
			if !tgt.Installed {
				t.Fatalf("target %s expected installed", id)
			}
			if tgt.Running || len(tgt.MainPIDs) != 0 || len(tgt.Processes) != 0 {
				t.Fatalf("target %s expected stopped, got %+v", id, tgt)
			}
		}
	})

	t.Run("T1-F03-02_DesktopMainAndLanguageServerTree", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithDesktop: true})
		reportDir := filepath.Join(sb.Root, "reports")
		if err := os.MkdirAll(reportDir, 0755); err != nil {
			t.Fatal(err)
		}
		spawnJSON, err := json.Marshal([]map[string]any{
			{
				"exe_path": sb.LangSrvExe,
				"args":     []string{"--sleep", "15s"},
				"wait":     false,
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		env := sb.Env(
			"AGY_STUB_REPORT_DIR="+reportDir,
			"AGY_STUB_SPAWN_JSON="+string(spawnJSON),
		)
		proc := StartManagedProcess(t, sb.DesktopExe, env, "--sleep", "15s")
		defer proc.KillAndWait()

		reports := t1WaitStubReports(t, reportDir, 2, 8*time.Second)
		var deskPID, lsPID int
		for _, r := range reports {
			switch r.BaseName {
			case "Antigravity.exe":
				deskPID = r.PID
			case "language_server.exe":
				lsPID = r.PID
			}
		}
		if deskPID == 0 || lsPID == 0 {
			t.Fatalf("missing PIDs from reports: %+v", reports)
		}

		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		resp := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		desk := t1FindTarget(t, resp, "antigravity")
		if !desk.Running {
			t.Fatalf("expected desktop running=true")
		}
		if len(desk.MainPIDs) != 1 || desk.MainPIDs[0] != deskPID {
			t.Fatalf("expected MainPIDs=[%d], got %v", deskPID, desk.MainPIDs)
		}

		var foundMain, foundLS bool
		for _, p := range desk.Processes {
			if p.PID == deskPID && p.Role == "main" {
				foundMain = true
			}
			if p.PID == lsPID && p.PPID == deskPID && p.Role == "language_server" {
				foundLS = true
			}
		}
		if !foundMain || !foundLS {
			t.Fatalf("expected main(%d) and language_server(%d, ppid=%d) in Processes: %+v", deskPID, lsPID, deskPID, desk.Processes)
		}
	})

	t.Run("T1-F03-03_IDEFiltersHelperTypeAndIdentifiesHub", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithIDE: true, WithCLI: true})
		reportDir := filepath.Join(sb.Root, "reports")
		if err := os.MkdirAll(reportDir, 0755); err != nil {
			t.Fatal(err)
		}
		spawnJSON, err := json.Marshal([]map[string]any{
			{"exe_path": sb.IDEExe, "args": []string{"--type=renderer", "--sleep", "15s"}, "wait": false},
			{"exe_path": sb.IDEExe, "args": []string{"--type=utility", "--sleep", "15s"}, "wait": false},
			{"exe_path": sb.CLIExe, "args": []string{"--hub", "--sleep", "15s"}, "wait": false},
		})
		if err != nil {
			t.Fatal(err)
		}

		env := sb.Env(
			"AGY_STUB_REPORT_DIR="+reportDir,
			"AGY_STUB_SPAWN_JSON="+string(spawnJSON),
		)
		proc := StartManagedProcess(t, sb.IDEExe, env, "--sleep", "15s")
		defer proc.KillAndWait()

		reports := t1WaitStubReports(t, reportDir, 4, 8*time.Second)
		var idePID, hubPID int
		var helperPIDs []int
		for _, r := range reports {
			if r.BaseName == "agy.exe" {
				hubPID = r.PID
			} else if r.BaseName == "Antigravity IDE.exe" {
				if t1ContainsFoldSubstr(r.Args, "--type=") {
					helperPIDs = append(helperPIDs, r.PID)
				} else {
					idePID = r.PID
				}
			}
		}
		if idePID == 0 || hubPID == 0 || len(helperPIDs) != 2 {
			t.Fatalf("unexpected stub reports: ide=%d hub=%d helpers=%v", idePID, hubPID, helperPIDs)
		}

		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		resp := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		ide := t1FindTarget(t, resp, "antigravity_ide")
		cli := t1FindTarget(t, resp, "agy")

		if !ide.Running {
			t.Fatalf("expected antigravity_ide running=true")
		}
		if len(ide.MainPIDs) != 1 || ide.MainPIDs[0] != idePID {
			t.Fatalf("expected antigravity_ide MainPIDs=[%d] (excluding helpers/hub), got %v", idePID, ide.MainPIDs)
		}
		if t1ContainsInt(cli.MainPIDs, hubPID) {
			t.Fatalf("agy MainPIDs must NOT include --hub child %d, got %v", hubPID, cli.MainPIDs)
		}

		var sawHelperRole, sawHubRole bool
		for _, p := range ide.Processes {
			if t1ContainsInt(helperPIDs, p.PID) && (p.Role == "renderer" || p.Role == "helper") {
				sawHelperRole = true
			}
			if p.PID == hubPID && p.Role == "hub" {
				sawHubRole = true
			}
		}
		if !sawHelperRole || !sawHubRole {
			t.Fatalf("expected helper(renderer/helper) and hub(%d) in IDE Processes: %+v", hubPID, ide.Processes)
		}
	})

	t.Run("T1-F03-04_StandaloneCLIProcess", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithCLI: true})
		readyFile := filepath.Join(sb.Root, "agy-ready.json")
		proc := StartManagedProcess(t, sb.CLIExe, sb.Env(), "--ready-file", readyFile, "--sleep", "15s")
		defer proc.KillAndWait()

		ready := t1WaitStubReady(t, readyFile, 8*time.Second)
		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "agy", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect agy failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		resp := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		cli := t1FindTarget(t, resp, "agy")
		if !cli.Running || !t1ContainsInt(cli.MainPIDs, ready.PID) {
			t.Fatalf("expected agy running with MainPIDs containing %d, got %+v", ready.PID, cli)
		}
	})

	t.Run("T1-F03-05_GrandchildNodeAttribution", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithDesktop: true, WithNodeInDesktop: true})
		reportDir := filepath.Join(sb.Root, "reports")
		if err := os.MkdirAll(reportDir, 0755); err != nil {
			t.Fatal(err)
		}
		spawnJSON, err := json.Marshal([]map[string]any{
			{
				"exe_path": sb.LangSrvExe,
				"args":     []string{"--sleep", "15s"},
				"wait":     false,
				"children": []map[string]any{
					{
						"exe_path": sb.NodeExe,
						"args":     []string{"--sleep", "15s"},
						"wait":     false,
					},
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		env := sb.Env(
			"AGY_STUB_REPORT_DIR="+reportDir,
			"AGY_STUB_SPAWN_JSON="+string(spawnJSON),
		)
		proc := StartManagedProcess(t, sb.DesktopExe, env, "--sleep", "15s")
		defer proc.KillAndWait()

		reports := t1WaitStubReports(t, reportDir, 3, 8*time.Second)
		var deskPID, lsPID, nodePID int
		for _, r := range reports {
			switch r.BaseName {
			case "Antigravity.exe":
				deskPID = r.PID
			case "language_server.exe":
				lsPID = r.PID
			case "node.exe":
				nodePID = r.PID
			}
		}
		if deskPID == 0 || lsPID == 0 || nodePID == 0 {
			t.Fatalf("missing 3-tier PIDs: desk=%d ls=%d node=%d", deskPID, lsPID, nodePID)
		}

		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		resp := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		desk := t1FindTarget(t, resp, "antigravity")

		var foundDesk, foundLS, foundNode bool
		for _, p := range desk.Processes {
			if p.PID == deskPID && p.Role == "main" {
				foundDesk = true
			}
			if p.PID == lsPID && p.PPID == deskPID && p.Role == "language_server" {
				foundLS = true
			}
			if p.PID == nodePID && p.PPID == lsPID && p.Role == "node" {
				foundNode = true
			}
		}
		if !foundDesk || !foundLS || !foundNode {
			t.Fatalf("3-tier process tree incomplete (desk=%v ls=%v node=%v): %+v", foundDesk, foundLS, foundNode, desk.Processes)
		}
	})
}

// ============================================================================
// F4: 软件本体 SHA-256 零修改校验 (T1-F04-01 .. T1-F04-05)
// ============================================================================

func TestT1_F04_IntegrityVerification(t *testing.T) {
	t.Run("T1-F04-01_CaptureBaselineThreeTargets", func(t *testing.T) {
		sb := NewFullSandbox(t)
		basePath := filepath.Join(sb.Root, "baseline.json")
		res := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json")
		if res.ExitCode != 0 {
			t.Fatalf("integrity snapshot failed: %d stderr=%s", res.ExitCode, res.Stderr)
		}
		snapResp := MustUnmarshalJSON[SnapshotResponseDTO](t, res.Stdout)
		if len(snapResp.Snapshots) != 3 {
			t.Fatalf("expected 3 snapshots, got %d", len(snapResp.Snapshots))
		}
		for _, s := range snapResp.Snapshots {
			if s.FileCount < 1 || s.CoreBinaryCount < 1 {
				t.Fatalf("expected FileCount>=1 && CoreBinaryCount>=1 for %s, got %+v", s.TargetID, s)
			}
		}

		wantCoreHashes := map[string]struct {
			targetID string
			sha256   string
		}{
			"antigravity.exe":     {targetID: "antigravity", sha256: FileSHA256(t, sb.DesktopExe)},
			"antigravity ide.exe": {targetID: "antigravity_ide", sha256: FileSHA256(t, sb.IDEExe)},
			"agy.exe":             {targetID: "agy", sha256: FileSHA256(t, sb.CLIExe)},
		}
		matchedCore := make(map[string]bool, len(wantCoreHashes))
		zeroSHA := strings.Repeat("0", 64)

		raw, err := os.ReadFile(basePath)
		if err != nil {
			t.Fatalf("read baseline file: %v", err)
		}
		// 兼容单个包装对象或数组形式，校验所有 sha256 为非全零 64 位小写 hex，且核心二进制 sha256 等于实际沙盒文件真值
		var generic any
		if err := json.Unmarshal(raw, &generic); err != nil {
			t.Fatalf("baseline.json invalid JSON: %v", err)
		}
		var hexCount int
		var walk func(v any, curTargetID string)
		walk = func(v any, curTargetID string) {
			switch val := v.(type) {
			case map[string]any:
				if tid, ok := val["target_id"].(string); ok && tid != "" {
					curTargetID = tid
				}
				if h, ok := val["sha256"].(string); ok {
					if !t1IsLowerHex64(h) || h == zeroSHA {
						t.Fatalf("invalid or all-zero sha256 format %q in baseline.json", h)
					}
					hexCount++

					var relPath string
					for _, key := range []string{"rel_path", "path", "name"} {
						if rp, ok := val[key].(string); ok && rp != "" {
							relPath = rp
							break
						}
					}
					if relPath != "" {
						baseLower := strings.ToLower(filepath.Base(filepath.FromSlash(relPath)))
						if want, isCore := wantCoreHashes[baseLower]; isCore && (curTargetID == "" || curTargetID == want.targetID) {
							if h != want.sha256 {
								t.Fatalf("baseline sha256 mismatch for %s (%s): got %s, want %s",
									relPath, want.targetID, h, want.sha256)
							}
							if isCoreFlag, hasFlag := val["is_core_binary"].(bool); hasFlag && !isCoreFlag {
								t.Fatalf("expected is_core_binary=true for %s (%s), got false", relPath, want.targetID)
							}
							matchedCore[baseLower] = true
						}
					}
				}
				for _, child := range val {
					walk(child, curTargetID)
				}
			case []any:
				for _, item := range val {
					walk(item, curTargetID)
				}
			}
		}
		walk(generic, "")
		if hexCount < 3 {
			t.Fatalf("expected at least 3 sha256 entries in baseline.json, found %d", hexCount)
		}
		for exeLower := range wantCoreHashes {
			if !matchedCore[exeLower] {
				t.Fatalf("baseline.json missing core binary sha256 entry for %s", exeLower)
			}
		}
	})

	t.Run("T1-F04-02_VerifyZeroModification", func(t *testing.T) {
		sb := NewFullSandbox(t)
		basePath := filepath.Join(sb.Root, "baseline.json")
		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json"); r.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}
		res := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
		if res.ExitCode != 0 {
			t.Fatalf("verify failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		vr := MustUnmarshalJSON[VerifyResponseDTO](t, res.Stdout)
		if !vr.AllIntact || len(vr.Reports) != 3 {
			t.Fatalf("expected all_intact=true with 3 reports, got %+v", vr)
		}
		for _, rep := range vr.Reports {
			if !rep.IntactInstallDir || !rep.IntactCoreBinaries || len(rep.Modified) != 0 || len(rep.Added) != 0 || len(rep.Removed) != 0 {
				t.Fatalf("unexpected diff in report %s: %+v", rep.TargetID, rep)
			}
		}
	})

	t.Run("T1-F04-03_SingleTargetFilterSnapshotAndVerify", func(t *testing.T) {
		sb := NewFullSandbox(t)
		ideBase := filepath.Join(sb.Root, "ide_base.json")
		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--target", "antigravity_ide", "--out", ideBase, "--json"); r.ExitCode != 0 {
			t.Fatalf("ide snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}

		// 修改非范围目标 Antigravity.exe，并立刻显式关闭句柄
		f, err := os.OpenFile(sb.DesktopExe, os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			t.Fatalf("open desktop exe for append: %v", err)
		}
		_, writeErr := f.Write([]byte{0x01})
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatalf("append/close desktop exe: write=%v close=%v", writeErr, closeErr)
		}

		res := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", ideBase, "--target", "antigravity_ide", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("verify ide failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		vr := MustUnmarshalJSON[VerifyResponseDTO](t, res.Stdout)
		if !vr.AllIntact || len(vr.Reports) != 1 || vr.Reports[0].TargetID != "antigravity_ide" {
			t.Fatalf("expected single intact antigravity_ide report, got %+v", vr)
		}
	})

	t.Run("T1-F04-04_UserConfigChangesDoNotAffectInstallBaseline", func(t *testing.T) {
		sb := NewFullSandbox(t)
		basePath := filepath.Join(sb.Root, "baseline.json")
		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json"); r.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}

		writeSandboxJSON(t, sb.IDESettingsPath(), map[string]any{"http.proxy": "http://127.0.0.1:17890"})
		writeSandboxJSON(t, sb.IDEArgvPath(), map[string]any{"locale": "zh-cn"})

		res := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
		if res.ExitCode != 0 {
			t.Fatalf("verify after user-level changes failed: %d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
		}
		vr := MustUnmarshalJSON[VerifyResponseDTO](t, res.Stdout)
		if !vr.AllIntact {
			t.Fatalf("user config mutation must not invalidate install baseline: %+v", vr)
		}
	})

	t.Run("T1-F04-05_ReadOnlyOnRunningExecutables", func(t *testing.T) {
		sb := NewFullSandbox(t)
		deskReady := filepath.Join(sb.Root, "desk-ready.json")
		cliReady := filepath.Join(sb.Root, "cli-ready.json")

		deskProc := StartManagedProcess(t, sb.DesktopExe, sb.Env(), "--ready-file", deskReady, "--sleep", "15s")
		defer deskProc.KillAndWait()
		cliProc := StartManagedProcess(t, sb.CLIExe, sb.Env(), "--ready-file", cliReady, "--sleep", "15s")
		defer cliProc.KillAndWait()

		t1WaitStubReady(t, deskReady, 8*time.Second)
		t1WaitStubReady(t, cliReady, 8*time.Second)

		basePath := filepath.Join(sb.Root, "running.json")
		snapRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json")
		if snapRes.ExitCode != 0 {
			t.Fatalf("snapshot while running failed: %d stderr=%s", snapRes.ExitCode, snapRes.Stderr)
		}
		verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
		if verRes.ExitCode != 0 {
			t.Fatalf("verify while running failed: %d stderr=%s", verRes.ExitCode, verRes.Stderr)
		}
		vr := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout)
		if !vr.AllIntact {
			t.Fatalf("expected AllIntact=true for running binaries, got %+v", vr)
		}

		// 确认运行中进程未被锁死或杀掉
		select {
		case err := <-deskProc.doneCh:
			t.Fatalf("desktop process exited unexpectedly during integrity check: %v", err)
		case err := <-cliProc.doneCh:
			t.Fatalf("cli process exited unexpectedly during integrity check: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
	})
}

var _ = fmt.Sprintf
