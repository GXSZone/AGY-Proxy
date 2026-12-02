//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ============================================================================
// Tier 2 共享私有辅助（全部以 t2/T2 为前缀，避免与同包 tier1_*.go 冲突）
// ============================================================================

type t2StubReport struct {
	PID         int               `json:"pid"`
	PPID        int               `json:"ppid"`
	Executable  string            `json:"executable"`
	BaseName    string            `json:"base_name"`
	Args        []string          `json:"args"`
	Env         map[string]string `json:"env"`
	ProxyUsed   string            `json:"proxy_used"`
	LocalAddrs  []string          `json:"local_addrs"`
	ChildPIDs   []int             `json:"child_pids"`
	HTTPResults []t2HTTPResult    `json:"http_results"`
}

type t2HTTPResult struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Body       string `json:"body"`
	LocalAddr  string `json:"local_addr"`
	ProxyUsed  string `json:"proxy_used"`
	Error      string `json:"error"`
}

type t2ReadyFile struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	CDPAddr string `json:"cdp_addr"`
}

func t2AssertNoPanic(t *testing.T, res CLIResult, label string) {
	t.Helper()
	combined := res.Stdout + "\n" + res.Stderr
	for _, needle := range []string{"panic:", "runtime error:", "fatal error:"} {
		if strings.Contains(strings.ToLower(combined), needle) {
			t.Fatalf("%s unexpectedly panicked (%q):\nstdout:\n%s\nstderr:\n%s", label, needle, res.Stdout, res.Stderr)
		}
	}
}

func t2FindTarget(t *testing.T, resp DetectResponseDTO, id string) TargetStatusDTO {
	t.Helper()
	for _, tgt := range resp.Targets {
		if tgt.ID == id {
			return tgt
		}
	}
	t.Fatalf("target %q not found in detect response: %+v", id, resp.Targets)
	return TargetStatusDTO{}
}

func t2ContainsAnyFold(s string, keywords ...string) bool {
	low := strings.ToLower(s)
	for _, kw := range keywords {
		if strings.Contains(low, strings.ToLower(kw)) {
			return true
		}
	}
	return false
}

func t2WaitForReadyFile(t *testing.T, path string, timeout time.Duration) t2ReadyFile {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(path); err == nil && len(bytes.TrimSpace(data)) > 0 {
			var rf t2ReadyFile
			if json.Unmarshal(data, &rf) == nil && rf.PID > 0 {
				return rf
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for stub ready file %s", path)
	return t2ReadyFile{}
}

func t2ReserveDeadAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve dead port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func t2SplitHostPortInt(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatalf("Atoi port(%q): %v", pStr, err)
	}
	return h, p
}

func t2WriteConfig(t *testing.T, sb *Sandbox, cfg map[string]any) {
	t.Helper()
	writeSandboxJSON(t, filepath.Join(sb.ConfigDir, "config.json"), cfg)
}

func t2SetupConfigWithUpstream(t *testing.T, sb *Sandbox, upType, upAddr, user, pass string) {
	t.Helper()
	upHost, upPort := t2SplitHostPortInt(t, upAddr)
	t2WriteConfig(t, sb, map[string]any{
		"listen_addr": "127.0.0.1:0",
		"upstream": map[string]any{
			"type":     upType,
			"host":     upHost,
			"port":     upPort,
			"username": user,
			"password": pass,
		},
		"bypass_hosts": []string{"localhost", "127.0.0.1", "::1"},
	})
}

func t2Socks5HTTPSRequest(gwAddr, targetHost string, targetPort int, pki *TestPKI, method, path string, body []byte) (int, []byte, error) {
	conn, err := net.DialTimeout("tcp", gwAddr, 4*time.Second)
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return 0, nil, err
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return 0, nil, fmt.Errorf("socks5 greeting read: %w", err)
	}
	if sel[0] != 0x05 || sel[1] != 0x00 {
		return 0, nil, fmt.Errorf("socks5 method rejected: %x", sel)
	}

	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(targetHost)))
	req = append(req, targetHost...)
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], uint16(targetPort))
	req = append(req, pbuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return 0, nil, err
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		return 0, nil, fmt.Errorf("socks5 reply read: %w", err)
	}
	if repHdr[1] != 0x00 {
		return 0, nil, fmt.Errorf("socks5 connect failed rep=0x%02x", repHdr[1])
	}
	var addrSkip int
	switch repHdr[3] {
	case 0x01:
		addrSkip = 4 + 2
	case 0x04:
		addrSkip = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return 0, nil, err
		}
		addrSkip = int(l[0]) + 2
	default:
		return 0, nil, fmt.Errorf("socks5 unknown atyp 0x%02x", repHdr[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, addrSkip)); err != nil {
		return 0, nil, err
	}

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: targetHost,
		RootCAs:    pki.CertPool(),
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		return 0, nil, fmt.Errorf("tls handshake: %w", err)
	}
	defer tlsConn.Close()

	var httpReq bytes.Buffer
	fmt.Fprintf(&httpReq, "%s %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n", method, path, targetHost, targetPort)
	if len(body) > 0 {
		fmt.Fprintf(&httpReq, "Content-Type: application/octet-stream\r\nContent-Length: %d\r\n", len(body))
	}
	httpReq.WriteString("\r\n")
	if len(body) > 0 {
		httpReq.Write(body)
	}
	if _, err := tlsConn.Write(httpReq.Bytes()); err != nil {
		return 0, nil, err
	}

	br := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		return 0, nil, fmt.Errorf("read http response: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, respBody, nil
}

// ============================================================================
// F1: 配置中心边界与异常 (T2-F01-01 .. T2-F01-05)
// ============================================================================

func TestT2_F01_ConfigEdge(t *testing.T) {
	t.Run("T2-F01-01_CorruptJSON", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		writeSandboxFile(t, filepath.Join(sb.ConfigDir, "config.json"), []byte("{invalid json"))

		res := RunCLI(t, sb.Env(), 10*time.Second, "config", "show", "--json")
		t2AssertNoPanic(t, res, "T2-F01-01")
		if res.ExitCode == 0 {
			t.Fatalf("expected non-zero exit code for corrupt config.json, got 0\nstdout:\n%s", res.Stdout)
		}
		if strings.TrimSpace(res.Stdout+res.Stderr) == "" {
			t.Fatalf("expected readable error output for corrupt config.json")
		}
	})

	t.Run("T2-F01-02_ZeroByteConfig", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		writeSandboxFile(t, filepath.Join(sb.ConfigDir, "config.json"), []byte{})

		res := RunCLI(t, sb.Env(), 10*time.Second, "config", "show", "--json")
		t2AssertNoPanic(t, res, "T2-F01-02")
		if res.ExitCode == 0 {
			dto := MustUnmarshalJSON[ConfigDTO](t, res.Stdout)
			if dto.ListenAddr == "" {
				t.Fatalf("expected non-empty ListenAddr fallback on 0-byte config, got %+v", dto)
			}
		} else if strings.TrimSpace(res.Stdout+res.Stderr) == "" {
			t.Fatalf("expected readable error on 0-byte config when returning non-zero")
		}
	})

	t.Run("T2-F01-03_InvalidPortAndUnknownUpstreamType", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		initRes := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json")
		if initRes.ExitCode != 0 {
			t.Fatalf("config init failed: %d %s", initRes.ExitCode, initRes.Stderr)
		}
		setOK := RunCLI(t, sb.Env(), 10*time.Second, "config", "set",
			"--upstream-type", "socks5",
			"--upstream-host", "127.0.0.1",
			"--upstream-port", "18888",
			"--json",
		)
		if setOK.ExitCode != 0 {
			t.Fatalf("initial config set failed: %d %s", setOK.ExitCode, setOK.Stderr)
		}

		badRes := RunCLI(t, sb.Env(), 10*time.Second, "config", "set",
			"--upstream-type", "ftp",
			"--upstream-port", "99999",
			"--json",
		)
		t2AssertNoPanic(t, badRes, "T2-F01-03")
		if badRes.ExitCode != 2 {
			t.Fatalf("expected exit code 2 for invalid upstream type/port, got %d\nstdout:\n%s\nstderr:\n%s",
				badRes.ExitCode, badRes.Stdout, badRes.Stderr)
		}

		showRes := RunCLI(t, sb.Env(), 10*time.Second, "config", "show", "--json")
		if showRes.ExitCode != 0 {
			t.Fatalf("config show failed after rejected set: %d %s", showRes.ExitCode, showRes.Stderr)
		}
		dto := MustUnmarshalJSON[ConfigDTO](t, showRes.Stdout)
		if dto.Upstream.Type != "socks5" || dto.Upstream.Port != 18888 {
			t.Fatalf("valid config overwritten by rejected set: %+v", dto.Upstream)
		}
	})

	t.Run("T2-F01-04_UnicodeAndSpaceConfigDir", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		unicodeDir := filepath.Join(t.TempDir(), "测试 目录 v1")
		env := sb.Env("AGY_PROXY_CONFIG_DIR=" + unicodeDir)

		if r := RunCLI(t, env, 10*time.Second, "config", "init", "--json"); r.ExitCode != 0 {
			t.Fatalf("config init in unicode dir failed: %d %s", r.ExitCode, r.Stderr)
		}
		if r := RunCLI(t, env, 10*time.Second, "config", "set",
			"--upstream-type", "http",
			"--upstream-host", "127.0.0.1",
			"--upstream-port", "18888",
			"--json",
		); r.ExitCode != 0 {
			t.Fatalf("config set in unicode dir failed: %d %s", r.ExitCode, r.Stderr)
		}

		showRes := RunCLI(t, env, 10*time.Second, "config", "show", "--json")
		if showRes.ExitCode != 0 {
			t.Fatalf("config show in unicode dir failed: %d %s", showRes.ExitCode, showRes.Stderr)
		}
		dto := MustUnmarshalJSON[ConfigDTO](t, showRes.Stdout)
		if dto.Upstream.Type != "http" || dto.Upstream.Port != 18888 {
			t.Fatalf("unicode config persistence mismatch: %+v", dto.Upstream)
		}
		diskData, err := os.ReadFile(filepath.Join(unicodeDir, "config.json"))
		if err != nil {
			t.Fatalf("read disk config.json in unicode dir: %v", err)
		}
		var diskDTO ConfigDTO
		if err := json.Unmarshal(diskData, &diskDTO); err != nil || diskDTO.Upstream.Port != 18888 {
			t.Fatalf("disk config.json invalid: err=%v raw=%s", err, string(diskData))
		}
	})

	t.Run("T2-F01-05_NestedParentDirsAndFileBlocker", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		base := t.TempDir()

		nestedDir := filepath.Join(base, "a", "b", "c")
		rOK := RunCLI(t, sb.Env("AGY_PROXY_CONFIG_DIR="+nestedDir), 10*time.Second, "config", "init", "--json")
		t2AssertNoPanic(t, rOK, "T2-F01-05-nested")
		if rOK.ExitCode != 0 {
			t.Fatalf("expected nested config dir auto-creation to succeed, got %d stderr=%s", rOK.ExitCode, rOK.Stderr)
		}
		if _, err := os.Stat(filepath.Join(nestedDir, "config.json")); err != nil {
			t.Fatalf("expected config.json under nested dir: %v", err)
		}

		blocker := filepath.Join(base, "file_blocker")
		writeSandboxFile(t, blocker, []byte("not-a-directory"))
		blockedSub := filepath.Join(blocker, "sub")
		rFail := RunCLI(t, sb.Env("AGY_PROXY_CONFIG_DIR="+blockedSub), 10*time.Second, "config", "init", "--json")
		t2AssertNoPanic(t, rFail, "T2-F01-05-blocker")
		if rFail.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when config dir parent is a regular file")
		}
	})
}

// ============================================================================
// F2: 三目标程序探测边界与异常 (T2-F02-01 .. T2-F02-05)
// ============================================================================

func TestT2_F02_DetectEdge(t *testing.T) {
	t.Run("T2-F02-01_AllTargetsMissing", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
		t2AssertNoPanic(t, res, "T2-F02-01")
		if res.ExitCode != 0 {
			t.Fatalf("expected exit 0 on empty sandbox detect, got %d stderr=%s", res.ExitCode, res.Stderr)
		}
		dto := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		if len(dto.Targets) != 3 {
			t.Fatalf("expected 3 target entries, got %d", len(dto.Targets))
		}
		for _, tgt := range dto.Targets {
			if tgt.Installed || tgt.Running {
				t.Fatalf("expected target %s not installed/running in empty sandbox, got %+v", tgt.ID, tgt)
			}
		}
	})

	t.Run("T2-F02-02_IDEStagingCoexistence", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{
			WithIDE:           true,
			WithIDEStaging:    true,
			IDEVersion:        "2.8.0",
			IDEStagingVersion: "2.9.0",
		})
		mainProd := filepath.Join(sb.IDEDir, "resources", "app", "product.json")
		stgProd := filepath.Join(sb.IDEStagingDir, "resources", "app", "product.json")
		hMain := FileSHA256(t, mainProd)
		hStg := FileSHA256(t, stgProd)

		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity_ide", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect failed: %d %s", res.ExitCode, res.Stderr)
		}
		dto := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		ide := t2FindTarget(t, dto, "antigravity_ide")
		if !ide.Installed {
			t.Fatalf("expected antigravity_ide installed=true")
		}
		hasStagingPath := false
		for _, ep := range ide.ExtraPaths {
			if strings.Contains(ep, string(filepath.Separator)+"_") || strings.HasSuffix(ep, "_") {
				hasStagingPath = true
				break
			}
		}
		if !hasStagingPath {
			t.Fatalf("expected ExtraPaths to include '_' staging path, got %v", ide.ExtraPaths)
		}
		allNotes := strings.Join(ide.Notes, " | ")
		if !t2ContainsAnyFold(allNotes, "_", "staging", "暂存", "多版本", "2.9.0") {
			t.Fatalf("expected Notes to mention staging/multi-version, got %v", ide.Notes)
		}
		if FileSHA256(t, mainProd) != hMain || FileSHA256(t, stgProd) != hStg {
			t.Fatalf("detect mutated product.json files")
		}
	})

	t.Run("T2-F02-03_CorruptVersionAndProductJSON", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{
			WithIDE: true,
			WithCLI: true,
		})
		writeSandboxFile(t, filepath.Join(sb.IDEDir, "resources", "app", "product.json"), []byte("{bad"))
		writeSandboxFile(t, sb.CLIVersionLog, []byte("{bad"))

		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
		t2AssertNoPanic(t, res, "T2-F02-03")
		if res.ExitCode != 0 {
			t.Fatalf("expected exit 0 even with corrupt version json, got %d stderr=%s", res.ExitCode, res.Stderr)
		}
		dto := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		for _, id := range []string{"antigravity_ide", "agy"} {
			tgt := t2FindTarget(t, dto, id)
			if !tgt.Installed || tgt.ExecutablePath == "" {
				t.Fatalf("expected %s installed with exe path, got %+v", id, tgt)
			}
			if tgt.Version != "" && !strings.EqualFold(tgt.Version, "unknown") {
				t.Fatalf("expected empty or unknown version on corrupt json for %s, got %q", id, tgt.Version)
			}
			if len(tgt.Notes) == 0 {
				t.Fatalf("expected parse warning in Notes for %s, got empty", id)
			}
		}
	})

	t.Run("T2-F02-04_CmdOnlyWithoutExe", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		cmdOnlyBin := filepath.Join(sb.Root, "cmd_only_ide", "bin")
		writeSandboxFile(t, filepath.Join(cmdOnlyBin, "antigravity-ide.cmd"), []byte("@echo off\r\necho missing exe\r\n"))
		sb.ExtraPathDirs = append(sb.ExtraPathDirs, cmdOnlyBin)

		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity_ide", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect failed: %d %s", res.ExitCode, res.Stderr)
		}
		dto := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		ide := t2FindTarget(t, dto, "antigravity_ide")
		if ide.Installed {
			t.Fatalf("expected antigravity_ide Installed=false when only .cmd exists without .exe, got %+v", ide)
		}
	})

	t.Run("T2-F02-05_SpaceAndUnicodeInstallPath", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{
			WithDesktop:   true,
			DesktopRelDir: filepath.Join("Program Files (Mock)", "Antigravity 测试版"),
		})
		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect failed: %d %s", res.ExitCode, res.Stderr)
		}
		dto := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		desk := t2FindTarget(t, dto, "antigravity")
		if !desk.Installed {
			t.Fatalf("expected antigravity installed=true")
		}
		if !strings.EqualFold(filepath.Clean(desk.ExecutablePath), filepath.Clean(sb.DesktopExe)) {
			t.Fatalf("ExecutablePath truncated/mismatched: got %q want %q", desk.ExecutablePath, sb.DesktopExe)
		}
	})
}

// ============================================================================
// F3: 进程树与主/子进程角色识别边界 (T2-F03-01 .. T2-F03-05，严禁 t.Parallel())
// ============================================================================

func TestT2_F03_ProcessTreeEdge(t *testing.T) {
	t.Run("T2-F03-01_RendererOnlyAlive", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithDesktop: true})
		readyPath := filepath.Join(sb.Root, "renderer-ready.json")
		mp := StartManagedProcess(t, sb.DesktopExe, sb.Env(),
			"--type=renderer", "--ready-file", readyPath, "--sleep", "15s")
		rf := t2WaitForReadyFile(t, readyPath, 5*time.Second)
		defer mp.KillAndWait()

		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect failed: %d %s", res.ExitCode, res.Stderr)
		}
		dto := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		desk := t2FindTarget(t, dto, "antigravity")
		if len(desk.MainPIDs) != 0 {
			t.Fatalf("renderer-only process must not be classified as main PID, got MainPIDs=%v", desk.MainPIDs)
		}
		foundRenderer := false
		for _, p := range desk.Processes {
			if p.PID == rf.PID {
				foundRenderer = true
				if p.Role != "renderer" {
					t.Fatalf("expected Role=\"renderer\" for pid %d, got %q", rf.PID, p.Role)
				}
			}
		}
		if !foundRenderer {
			t.Fatalf("expected renderer pid %d in Processes, got %+v", rf.PID, desk.Processes)
		}
	})

	t.Run("T2-F03-02_LookalikeDecoyProcesses", func(t *testing.T) {
		sb := NewFullSandbox(t)
		decoy1 := filepath.Join(sb.ExtraBinDir, "not_agy.exe")
		decoy2 := filepath.Join(sb.ExtraBinDir, "AntigravityHelperFake.exe")
		copyStubWithTag(t, decoy1, "decoy-1")
		copyStubWithTag(t, decoy2, "decoy-2")

		r1 := filepath.Join(sb.Root, "decoy1-ready.json")
		r2 := filepath.Join(sb.Root, "decoy2-ready.json")
		p1 := StartManagedProcess(t, decoy1, sb.Env(), "--ready-file", r1, "--sleep", "15s")
		p2 := StartManagedProcess(t, decoy2, sb.Env(), "--ready-file", r2, "--sleep", "15s")
		t2WaitForReadyFile(t, r1, 5*time.Second)
		t2WaitForReadyFile(t, r2, 5*time.Second)
		defer p1.KillAndWait()
		defer p2.KillAndWait()

		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect failed: %d %s", res.ExitCode, res.Stderr)
		}
		dto := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		for _, tgt := range dto.Targets {
			if tgt.Running || len(tgt.MainPIDs) != 0 {
				t.Fatalf("decoy process falsely matched target %s: running=%v mainPIDs=%v", tgt.ID, tgt.Running, tgt.MainPIDs)
			}
		}
	})

	t.Run("T2-F03-03_OrphanLanguageServerAlive", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithDesktop: true})
		parentReady := filepath.Join(sb.Root, "orphan-parent-ready.json")
		lsReady := filepath.Join(sb.Root, "orphan-ls-ready.json")

		spawnJSON, err := json.Marshal([]map[string]any{
			{
				"exe_path": sb.LangSrvExe,
				"args":     []string{"--ready-file", lsReady, "--sleep", "20s"},
				"wait":     false,
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		// 不绑定 Job Object，以便单杀父 Antigravity.exe 制造真实孤儿 language_server.exe
		parentCmd := exec.Command(sb.DesktopExe, "--ready-file", parentReady, "--sleep", "20s")
		parentCmd.Env = sb.Env("AGY_STUB_SPAWN_JSON=" + string(spawnJSON))
		if err := parentCmd.Start(); err != nil {
			t.Fatalf("start parent desktop stub: %v", err)
		}

		parentPID := parentCmd.Process.Pid
		var lsPID int
		t.Cleanup(func() {
			if lsPID > 0 {
				killProcessTree(lsPID)
			}
			killProcessTree(parentPID)
		})

		_ = t2WaitForReadyFile(t, parentReady, 6*time.Second)
		lsRF := t2WaitForReadyFile(t, lsReady, 6*time.Second)
		lsPID = lsRF.PID
		if lsRF.PPID != parentPID {
			t.Fatalf("expected language_server PPID=%d, got %d", parentPID, lsRF.PPID)
		}

		// 强杀父进程本身，使其来不及清理子进程从而形成孤儿进程
		if err := parentCmd.Process.Kill(); err != nil {
			t.Fatalf("kill parent process: %v", err)
		}
		_ = parentCmd.Wait()
		time.Sleep(100 * time.Millisecond)

		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity", "--json")
		t2AssertNoPanic(t, res, "T2-F03-03")
		if res.ExitCode != 0 {
			t.Fatalf("detect failed for orphan process: %d %s", res.ExitCode, res.Stderr)
		}
		dto := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		desk := t2FindTarget(t, dto, "antigravity")
		for _, mpid := range desk.MainPIDs {
			if mpid == parentPID {
				t.Fatalf("dead parent PID %d should not appear in MainPIDs", parentPID)
			}
		}
		foundLS := false
		for _, p := range desk.Processes {
			if p.PID == lsPID {
				foundLS = true
				if p.Role != "language_server" {
					t.Fatalf("expected Role=\"language_server\", got %q", p.Role)
				}
			}
		}
		if !foundLS {
			t.Fatalf("expected orphan language_server pid %d to still be associated, Processes=%+v", lsPID, desk.Processes)
		}
	})

	t.Run("T2-F03-04_ShortLivedProcessRace", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithCLI: true})
		env := sb.Env()

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				cmd := exec.Command(sb.CLIExe, "--sleep", "20ms")
				cmd.Env = env
				if err := cmd.Start(); err == nil {
					_ = cmd.Wait()
				}
			}
		}()

		for i := 0; i < 5; i++ {
			res := RunCLI(t, env, 10*time.Second, "detect", "--json")
			t2AssertNoPanic(t, res, fmt.Sprintf("T2-F03-04-iter-%d", i))
			if res.ExitCode != 0 {
				wg.Wait()
				t.Fatalf("detect iter %d failed: %d %s", i, res.ExitCode, res.Stderr)
			}
			_ = MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		}
		wg.Wait()
	})

	t.Run("T2-F03-05_DualIDEInstances", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithIDE: true})
		r1 := filepath.Join(sb.Root, "ide-ready-1.json")
		r2 := filepath.Join(sb.Root, "ide-ready-2.json")

		p1 := StartManagedProcess(t, sb.IDEExe, sb.Env(), "--ready-file", r1, "--sleep", "15s")
		p2 := StartManagedProcess(t, sb.IDEExe, sb.Env(), "--ready-file", r2, "--sleep", "15s")
		rf1 := t2WaitForReadyFile(t, r1, 5*time.Second)
		rf2 := t2WaitForReadyFile(t, r2, 5*time.Second)
		defer p1.KillAndWait()
		defer p2.KillAndWait()

		res := RunCLI(t, sb.Env(), 10*time.Second, "detect", "--target", "antigravity_ide", "--json")
		if res.ExitCode != 0 {
			t.Fatalf("detect failed: %d %s", res.ExitCode, res.Stderr)
		}
		dto := MustUnmarshalJSON[DetectResponseDTO](t, res.Stdout)
		ide := t2FindTarget(t, dto, "antigravity_ide")
		if len(ide.MainPIDs) != 2 {
			t.Fatalf("expected 2 MainPIDs for dual IDE instances, got %v", ide.MainPIDs)
		}
		seen := map[int]bool{}
		for _, id := range ide.MainPIDs {
			seen[id] = true
		}
		if !seen[rf1.PID] || !seen[rf2.PID] {
			t.Fatalf("expected MainPIDs to contain %d and %d, got %v", rf1.PID, rf2.PID, ide.MainPIDs)
		}
	})
}

// ============================================================================
// F4: 软件本体 SHA-256 校验边界与异常 (T2-F04-01 .. T2-F04-05)
// ============================================================================

// t2TamperOneByteInPlacePreserveStat 对指定文件执行等长原地 1 字节异或翻转并恢复原修改时间，
// 确保文件长度与 ModTime 完全不变，从而彻底封杀仅比对 size/mtime 的假完整性校验实现。
func t2TamperOneByteInPlacePreserveStat(t *testing.T, path string) {
	t.Helper()
	infoBefore, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat before in-place tamper %s: %v", path, err)
	}
	if infoBefore.Size() == 0 {
		t.Fatalf("cannot in-place tamper 0-byte file %s", path)
	}
	offset := infoBefore.Size() / 2
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open for in-place tamper %s: %v", path, err)
	}
	var b [1]byte
	if _, err := f.ReadAt(b[:], offset); err != nil {
		_ = f.Close()
		t.Fatalf("read byte at offset %d in %s: %v", offset, path, err)
	}
	b[0] ^= 0xFF
	if _, err := f.WriteAt(b[:], offset); err != nil {
		_ = f.Close()
		t.Fatalf("write byte at offset %d in %s: %v", offset, path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close after in-place tamper %s: %v", path, err)
	}
	if err := os.Chtimes(path, infoBefore.ModTime(), infoBefore.ModTime()); err != nil {
		t.Fatalf("restore mtime on %s: %v", path, err)
	}
	infoAfter, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat after in-place tamper %s: %v", path, err)
	}
	if infoAfter.Size() != infoBefore.Size() {
		t.Fatalf("file size changed during equal-length tamper of %s: before=%d after=%d", path, infoBefore.Size(), infoAfter.Size())
	}
}

func TestT2_F04_IntegrityEdge(t *testing.T) {
	t.Run("T2-F04-01_TamperCoreExeOneByte", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithCLI: true})
		basePath := filepath.Join(sb.Root, "baseline.json")

		snapRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json")
		if snapRes.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", snapRes.ExitCode, snapRes.Stderr)
		}

		// 等长原地 1 字节翻转（保持 size 与 ModTime 完全不变），确保必须通过真实 SHA-256 检出
		t2TamperOneByteInPlacePreserveStat(t, sb.CLIExe)

		verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
		if verRes.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when core binary tampered, got 0\nstdout:\n%s", verRes.Stdout)
		}
		dto := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout)
		if dto.AllIntact {
			t.Fatalf("expected AllIntact=false")
		}
		foundTamper := false
		for _, rep := range dto.Reports {
			if rep.TargetID == "agy" {
				if rep.IntactCoreBinaries {
					t.Fatalf("expected IntactCoreBinaries=false for agy")
				}
				for _, m := range rep.Modified {
					if strings.Contains(strings.ToLower(m), "agy.exe") {
						foundTamper = true
					}
				}
			}
		}
		if !foundTamper {
			t.Fatalf("expected Modified to list agy.exe, reports=%+v", dto.Reports)
		}
	})

	t.Run("T2-F04-02_TamperResourceAsarOneByte", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithDesktop: true})
		basePath := filepath.Join(sb.Root, "baseline-asar.json")

		snapRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json")
		if snapRes.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", snapRes.ExitCode, snapRes.Stderr)
		}

		// 等长原地 1 字节翻转（保持 size 与 ModTime 完全不变），确保必须通过真实 SHA-256 检出
		t2TamperOneByteInPlacePreserveStat(t, sb.DesktopAsar)

		verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
		if verRes.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when app.asar tampered")
		}
		dto := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout)
		if dto.AllIntact {
			t.Fatalf("expected AllIntact=false")
		}
		var rep DiffReportDTO
		for _, r := range dto.Reports {
			if r.TargetID == "antigravity" {
				rep = r
			}
		}
		if rep.IntactInstallDir {
			t.Fatalf("expected IntactInstallDir=false")
		}
		if !rep.IntactCoreBinaries {
			t.Fatalf("resource tampering must keep IntactCoreBinaries=true, got false: %+v", rep)
		}
		foundAsar := false
		for _, m := range rep.Modified {
			if strings.Contains(strings.ToLower(m), "app.asar") {
				foundAsar = true
			}
		}
		if !foundAsar {
			t.Fatalf("expected Modified to include app.asar, got %v", rep.Modified)
		}
	})

	t.Run("T2-F04-03_AddUnknownDLL", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithIDE: true})
		basePath := filepath.Join(sb.Root, "baseline-dll.json")

		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json"); r.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}
		writeSandboxFile(t, filepath.Join(sb.IDEDir, "version.dll"), []byte("MZ_UNEXPECTED"))

		verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
		if verRes.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when unknown DLL added")
		}
		dto := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout)
		foundAdded := false
		for _, rep := range dto.Reports {
			if rep.TargetID == "antigravity_ide" {
				if rep.IntactInstallDir {
					t.Fatalf("expected IntactInstallDir=false when version.dll added")
				}
				for _, a := range rep.Added {
					if strings.Contains(strings.ToLower(a), "version.dll") {
						foundAdded = true
					}
				}
			}
		}
		if !foundAdded {
			t.Fatalf("expected Added to include version.dll, reports=%+v", dto.Reports)
		}
	})

	t.Run("T2-F04-04_RemoveCoreBinary", func(t *testing.T) {
		sb := NewSandbox(t, SandboxOptions{WithDesktop: true})
		basePath := filepath.Join(sb.Root, "baseline-rm.json")

		if r := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "snapshot", "--out", basePath, "--json"); r.ExitCode != 0 {
			t.Fatalf("snapshot failed: %d %s", r.ExitCode, r.Stderr)
		}
		if err := os.Remove(sb.LangSrvExe); err != nil {
			t.Fatal(err)
		}

		verRes := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", basePath, "--json")
		if verRes.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when core binary removed")
		}
		dto := MustUnmarshalJSON[VerifyResponseDTO](t, verRes.Stdout)
		foundRemoved := false
		for _, rep := range dto.Reports {
			if rep.TargetID == "antigravity" {
				if rep.IntactCoreBinaries {
					t.Fatalf("expected IntactCoreBinaries=false when language_server.exe removed")
				}
				for _, rm := range rep.Removed {
					if strings.Contains(strings.ToLower(rm), "language_server.exe") {
						foundRemoved = true
					}
				}
			}
		}
		if !foundRemoved {
			t.Fatalf("expected Removed to include language_server.exe, reports=%+v", dto.Reports)
		}
	})

	t.Run("T2-F04-05_MissingOrCorruptBaseline", func(t *testing.T) {
		sb := NewEmptySandbox(t)
		missingPath := filepath.Join(sb.Root, "not_exist.json")
		r1 := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", missingPath, "--json")
		t2AssertNoPanic(t, r1, "T2-F04-05-missing")
		if r1.ExitCode == 0 {
			t.Fatalf("expected non-zero exit for missing baseline file")
		}

		badPath := filepath.Join(sb.Root, "bad.json")
		writeSandboxFile(t, badPath, []byte("{bad"))
		r2 := RunCLI(t, sb.Env(), 10*time.Second, "integrity", "verify", "--baseline", badPath, "--json")
		t2AssertNoPanic(t, r2, "T2-F04-05-corrupt")
		if r2.ExitCode == 0 {
			t.Fatalf("expected non-zero exit for corrupt baseline file")
		}
	})
}

// ============================================================================
// F5: 本地监听网关边界与异常 (T2-F05-01 .. T2-F05-05)
// ============================================================================

func TestT2_F05_GatewayEdge(t *testing.T) {
	t.Run("T2-F05-01_ListenPortOccupied", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		occupiedAddr := ln.Addr().String()
		defer ln.Close()

		sb := NewEmptySandbox(t)
		res := RunCLI(t, sb.Env(), 4*time.Second,
			"serve", "--headless", "--listen", occupiedAddr, "--webui-addr", "127.0.0.1:0")
		t2AssertNoPanic(t, res, "T2-F05-01")
		if res.ExitCode == 0 {
			t.Fatalf("expected serve to fail when listen port %s is occupied, got exit 0", occupiedAddr)
		}
		if res.Duration > 3500*time.Millisecond {
			t.Fatalf("serve took too long (%s) to fail on occupied port", res.Duration)
		}
	})

	t.Run("T2-F05-02_GarbageProtocolFirstBytes", func(t *testing.T) {
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		sb := NewEmptySandbox(t)
		t2SetupConfigWithUpstream(t, sb, "http", hp.Addr(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		c, err := net.DialTimeout("tcp", sh.Ready.ListenAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial gateway: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte{0xFF, 0x00, 0xAA, 0x55})
		_, readErr := io.ReadAll(c)
		_ = c.Close()
		if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("expected garbage connection to close promptly rather than hang")
		}

		// 验证网关仍然健康可服务后续正常请求
		gwURL, _ := url.Parse("http://" + sh.Ready.ListenAddr)
		client := &http.Client{
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(gwURL),
				TLSClientConfig: &tls.Config{RootCAs: pki.CertPool()},
			},
			Timeout: 5 * time.Second,
		}
		resp, err := client.Get(target.URLForProxy("/ping?after=garbage"))
		if err != nil {
			t.Fatalf("valid request after garbage bytes failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 after garbage bytes, got %d", resp.StatusCode)
		}
	})

	t.Run("T2-F05-03_MalformedSOCKS5Handshake", func(t *testing.T) {
		s5 := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{})
		sb := NewEmptySandbox(t)
		t2SetupConfigWithUpstream(t, sb, "socks5", s5.Addr(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		// (a) 仅提议 GSSAPI (0x01) -> 必须返回 0x05 0xFF 并关闭
		c1, err := net.DialTimeout("tcp", sh.Ready.ListenAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c1.Write([]byte{0x05, 0x01, 0x01})
		var rep1 [2]byte
		if _, err := io.ReadFull(c1, rep1[:]); err != nil {
			_ = c1.Close()
			t.Fatalf("read socks5 method reject: %v", err)
		}
		_ = c1.Close()
		if rep1 != [2]byte{0x05, 0xFF} {
			t.Fatalf("expected 0x05 0xFF for unsupported method, got %x", rep1)
		}

		// (b) 无认证握手后发送不支持命令 BIND (0x02) -> 返回 REP == 0x07
		c2, err := net.DialTimeout("tcp", sh.Ready.ListenAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c2.Close()
		_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c2.Write([]byte{0x05, 0x01, 0x00})
		var sel [2]byte
		if _, err := io.ReadFull(c2, sel[:]); err != nil || sel != [2]byte{0x05, 0x00} {
			t.Fatalf("no-auth handshake failed: sel=%x err=%v", sel, err)
		}
		_, _ = c2.Write([]byte{0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50})
		var rep2 [4]byte
		if _, err := io.ReadFull(c2, rep2[:]); err != nil {
			t.Fatalf("read BIND reply: %v", err)
		}
		if rep2[1] != 0x07 {
			t.Fatalf("expected REP=0x07 (Command not supported) for BIND, got 0x%02x", rep2[1])
		}
	})

	t.Run("T2-F05-04_HighConcurrency100MixedTunnels", func(t *testing.T) {
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		sb := NewEmptySandbox(t)
		t2SetupConfigWithUpstream(t, sb, "http", hp.Addr(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		gwURL, _ := url.Parse("http://" + sh.Ready.ListenAddr)
		httpClient := &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(gwURL),
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{RootCAs: pki.CertPool()},
			},
			Timeout: 10 * time.Second,
		}

		const half = 50
		errCh := make(chan error, half*2)
		var wg sync.WaitGroup

		for i := 0; i < half; i++ {
			idx := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				payload := bytes.Repeat([]byte{byte('A' + (idx % 26))}, 1024)
				sum := sha256.Sum256(payload)
				wantHex := hex.EncodeToString(sum[:])

				resp, err := httpClient.Post(target.URLForProxy(fmt.Sprintf("/echo?http=%d", idx)), "application/octet-stream", bytes.NewReader(payload))
				if err != nil {
					errCh <- fmt.Errorf("http[%d] post: %w", idx, err)
					return
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("http[%d] status=%d", idx, resp.StatusCode)
					return
				}
				var echo struct {
					BodyLen    int    `json:"body_len"`
					BodySHA256 string `json:"body_sha256"`
				}
				if err := json.Unmarshal(body, &echo); err != nil || echo.BodyLen != 1024 || echo.BodySHA256 != wantHex {
					errCh <- fmt.Errorf("http[%d] echo mismatch: err=%v echo=%+v", idx, err, echo)
				}
			}()
		}

		for i := 0; i < half; i++ {
			idx := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				payload := bytes.Repeat([]byte{byte('a' + (idx % 26))}, 1024)
				sum := sha256.Sum256(payload)
				wantHex := hex.EncodeToString(sum[:])

				code, body, err := t2Socks5HTTPSRequest(sh.Ready.ListenAddr, "mock-target.agy.test", target.Port(), pki, http.MethodPost, fmt.Sprintf("/echo?s5=%d", idx), payload)
				if err != nil {
					errCh <- fmt.Errorf("socks5[%d]: %w", idx, err)
					return
				}
				if code != http.StatusOK {
					errCh <- fmt.Errorf("socks5[%d] status=%d", idx, code)
					return
				}
				var echo struct {
					BodyLen    int    `json:"body_len"`
					BodySHA256 string `json:"body_sha256"`
				}
				if err := json.Unmarshal(body, &echo); err != nil || echo.BodyLen != 1024 || echo.BodySHA256 != wantHex {
					errCh <- fmt.Errorf("socks5[%d] echo mismatch: err=%v echo=%+v", idx, err, echo)
				}
			}()
		}

		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent tunnel failure: %v", err)
		}

		var stats ProxyStatsDTO
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			code, st := sh.Client.ProxyStats(t)
			if code == http.StatusOK {
				stats = st
				if stats.ActiveConns == 0 && stats.SuccessConns >= 100 {
					break
				}
			}
			time.Sleep(30 * time.Millisecond)
		}
		if stats.ActiveConns != 0 || stats.TotalConns < 100 || stats.SuccessConns < 100 || stats.FailedConns != 0 {
			t.Fatalf("unexpected proxy stats after 100 mixed tunnels: %+v", stats)
		}
	})

	t.Run("T2-F05-05_TCPHalfCloseWrite", func(t *testing.T) {
		halfAddr := StartHalfCloseEchoTarget(t)
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		sb := NewEmptySandbox(t)
		t2SetupConfigWithUpstream(t, sb, "http", hp.Addr(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		c, err := net.DialTimeout("tcp", sh.Ready.ListenAddr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))

		_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", halfAddr, halfAddr)
		br := bufio.NewReader(c)
		statusLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "200") {
			t.Fatalf("CONNECT failed: line=%q err=%v", statusLine, err)
		}
		for {
			l, err := br.ReadString('\n')
			if err != nil || l == "\r\n" || l == "" {
				break
			}
		}

		if _, err := io.WriteString(c, "HELLO"); err != nil {
			t.Fatal(err)
		}
		cw, ok := c.(interface{ CloseWrite() error })
		if !ok {
			t.Fatalf("net.Conn does not implement CloseWrite")
		}
		if err := cw.CloseWrite(); err != nil {
			t.Fatal(err)
		}

		reply, err := io.ReadAll(br)
		if err != nil || string(reply) != "FINAL-REPLY" {
			t.Fatalf("expected FINAL-REPLY across half-close tunnel, got %q err=%v", string(reply), err)
		}
	})
}

// ============================================================================
// F6: 上游转发边界与异常 (T2-F06-01 .. T2-F06-05，零静默直连红线)
// ============================================================================

func TestT2_F06_UpstreamFaultEdge(t *testing.T) {
	t.Run("T2-F06-01_EmptyUpstreamNoSilentDirect", func(t *testing.T) {
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})

		sb := NewEmptySandbox(t)
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json"); r.ExitCode != 0 {
			t.Fatalf("config init failed: %d %s", r.ExitCode, r.Stderr)
		}
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		gwURL, _ := url.Parse("http://" + sh.Ready.ListenAddr)
		httpClient := &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(gwURL), // 显式直指网关端口，不走 ProxyFromEnvironment
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{RootCAs: pki.CertPool()},
			},
			Timeout: 4 * time.Second,
		}
		if resp, err := httpClient.Get(target.URLForProxy("/ping?empty=http")); err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				t.Fatalf("expected 502/503 proxy failure with empty upstream, got %d", resp.StatusCode)
			}
		}

		if code, _, err := t2Socks5HTTPSRequest(sh.Ready.ListenAddr, "mock-target.agy.test", target.Port(), pki, http.MethodGet, "/ping?empty=s5", nil); err == nil {
			t.Fatalf("expected SOCKS5 failure with empty upstream, got HTTP status %d", code)
		}

		// 对照探测：显式经本地网关访问真实可直连地址 127.0.0.1:<targetPort>，防止因 .agy.test NXDOMAIN 掩护静默直连
		if resp, err := httpClient.Get(target.URLDirect("/ping?direct_leak_probe=1")); err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				t.Fatalf("SILENT DIRECT LEAK DETECTED (HTTP CONNECT): expected 502/503 for URLDirect via gateway, got %d", resp.StatusCode)
			}
		}
		if code, _, err := t2Socks5HTTPSRequest(sh.Ready.ListenAddr, "127.0.0.1", target.Port(), pki, http.MethodGet, "/ping?direct_leak_probe=s5", nil); err == nil {
			t.Fatalf("SILENT DIRECT LEAK DETECTED (SOCKS5): expected failure for 127.0.0.1 via gateway, got HTTP status %d", code)
		}

		if target.HitCount() != 0 || len(target.NewConnAddrs()) != 0 {
			t.Fatalf("SILENT DIRECT LEAK DETECTED: mockTarget.HitCount()=%d newConns=%v, want 0", target.HitCount(), target.NewConnAddrs())
		}
	})

	t.Run("T2-F06-02_UpstreamConnectionRefused", func(t *testing.T) {
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		deadAddr := t2ReserveDeadAddr(t)

		sb := NewEmptySandbox(t)
		t2SetupConfigWithUpstream(t, sb, "http", deadAddr, "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		gwURL, _ := url.Parse("http://" + sh.Ready.ListenAddr)
		client := &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(gwURL), // 显式直指网关端口，不走 ProxyFromEnvironment
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{RootCAs: pki.CertPool()},
			},
			Timeout: 4 * time.Second,
		}
		start := time.Now()
		resp, err := client.Get(target.URLForProxy("/ping?dead=1"))
		elapsed := time.Since(start)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				t.Fatalf("expected 502 error for refused upstream, got %d", resp.StatusCode)
			}
		}
		if elapsed > 2500*time.Millisecond {
			t.Fatalf("expected fast connection refused failure, took %s", elapsed)
		}

		// 对照探测：上游死端口时经本地网关访问真实可直连地址 127.0.0.1:<targetPort> 也必须被拒绝且零直连命中
		if respDirect, errDirect := client.Get(target.URLDirect("/ping?direct_leak_probe=1")); errDirect == nil {
			respDirect.Body.Close()
			if respDirect.StatusCode < 500 {
				t.Fatalf("SILENT DIRECT LEAK DETECTED (HTTP CONNECT): expected 502/503 for URLDirect with dead upstream, got %d", respDirect.StatusCode)
			}
		}
		if code, _, errS5 := t2Socks5HTTPSRequest(sh.Ready.ListenAddr, "127.0.0.1", target.Port(), pki, http.MethodGet, "/ping?direct_leak_probe=s5", nil); errS5 == nil {
			t.Fatalf("SILENT DIRECT LEAK DETECTED (SOCKS5): expected failure for 127.0.0.1 with dead upstream, got HTTP status %d", code)
		}

		_, stats := sh.Client.ProxyStats(t)
		if stats.FailedConns < 1 {
			t.Fatalf("expected FailedConns >= 1, got %+v", stats)
		}
		if target.HitCount() != 0 || len(target.NewConnAddrs()) != 0 {
			t.Fatalf("SILENT DIRECT LEAK DETECTED: mockTarget.HitCount()=%d newConns=%v, want 0", target.HitCount(), target.NewConnAddrs())
		}
	})

	t.Run("T2-F06-03_Upstream407AndSOCKS5AuthFail", func(t *testing.T) {
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hpAuth := NewMockHTTPProxy(t, HTTPProxyOptions{
			RequireAuth: true,
			Username:    "userA",
			Password:    "passA",
		})
		s5Auth := NewMockSOCKS5Proxy(t, SOCKS5ProxyOptions{
			RequireAuth: true,
			Username:    "userA",
			Password:    "passA",
		})

		sb := NewEmptySandbox(t)
		t2SetupConfigWithUpstream(t, sb, "http", hpAuth.Addr(), "userA", "wrong")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		gwURL, _ := url.Parse("http://" + sh.Ready.ListenAddr)
		client := &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(gwURL),
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{RootCAs: pki.CertPool()},
			},
			Timeout: 4 * time.Second,
		}
		if resp, err := client.Get(target.URLForProxy("/ping?auth=http")); err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway && resp.StatusCode != http.StatusProxyAuthRequired {
				t.Fatalf("expected 502/407 on HTTP upstream auth failure, got %d", resp.StatusCode)
			}
		}

		// 热切换为错误密码的 SOCKS5 上游
		code, _ := sh.Client.SetConfig(t, map[string]any{
			"listen_addr": sh.Ready.ListenAddr,
			"upstream": map[string]any{
				"type":     "socks5",
				"host":     s5Auth.Host(),
				"port":     s5Auth.Port(),
				"username": "userA",
				"password": "wrong",
			},
		})
		if code != http.StatusOK {
			t.Fatalf("hot update config failed: %d", code)
		}
		if resp, err := client.Get(target.URLForProxy("/ping?auth=s5")); err == nil {
			resp.Body.Close()
			if resp.StatusCode < 400 {
				t.Fatalf("expected failure on SOCKS5 upstream auth fail, got %d", resp.StatusCode)
			}
		}

		_, logs, _ := sh.Client.ProxyLogs(t, 10)
		foundAuthErr := false
		for _, l := range logs {
			if l.Error != "" || strings.Contains(strings.ToLower(l.Status), "fail") || strings.Contains(strings.ToLower(l.Status), "err") {
				foundAuthErr = true
			}
		}
		if !foundAuthErr {
			t.Fatalf("expected auth failure recorded in proxy logs, got %+v", logs)
		}
		if target.HitCount() != 0 {
			t.Fatalf("SILENT DIRECT LEAK DETECTED: mockTarget.HitCount()=%d, want 0", target.HitCount())
		}
	})

	t.Run("T2-F06-04_UpstreamBlackholeTimeout", func(t *testing.T) {
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hpBlack := NewMockHTTPProxy(t, HTTPProxyOptions{Mode: ProxyModeBlackhole})

		sb := NewEmptySandbox(t)
		t2SetupConfigWithUpstream(t, sb, "http", hpBlack.Addr(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		gwURL, _ := url.Parse("http://" + sh.Ready.ListenAddr)
		client := &http.Client{
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(gwURL),
				TLSClientConfig: &tls.Config{RootCAs: pki.CertPool()},
			},
			Timeout: 3 * time.Second,
		}
		resp, err := client.Get(target.URLForProxy("/ping?blackhole=1"))
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				t.Fatalf("expected 502/504 or client timeout against blackhole upstream, got %d", resp.StatusCode)
			}
		}

		// 管控 API 仍需保持秒级健康响应，绝不被黑洞阻塞
		hCode, _ := sh.Client.Health(t)
		if hCode != http.StatusOK {
			t.Fatalf("expected health endpoint 200 while upstream blackholed, got %d", hCode)
		}
		if target.HitCount() != 0 {
			t.Fatalf("SILENT DIRECT LEAK DETECTED: mockTarget.HitCount()=%d, want 0", target.HitCount())
		}
	})

	t.Run("T2-F06-05_UpstreamMidStreamRST", func(t *testing.T) {
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hpRST := NewMockHTTPProxy(t, HTTPProxyOptions{
			Mode:            ProxyModeResetMidStream,
			ResetAfterBytes: 64,
		})

		sb := NewEmptySandbox(t)
		t2SetupConfigWithUpstream(t, sb, "http", hpRST.Addr(), "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		gwURL, _ := url.Parse("http://" + sh.Ready.ListenAddr)
		client := &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(gwURL),
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{RootCAs: pki.CertPool()},
			},
			Timeout: 5 * time.Second,
		}

		_, err := client.Post(target.URLForProxy("/echo"), "text/plain", strings.NewReader(strings.Repeat("X", 512)))
		if err == nil {
			t.Fatalf("expected error on mid-stream upstream TCP RST")
		}

		// 切回正常模式验证网关未崩溃且后续请求成功
		hpRST.SetMode(ProxyModeNormal)
		resp, err := client.Get(target.URLForProxy("/ping?recovered=1"))
		if err != nil {
			t.Fatalf("gateway request after upstream RST failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 after recovery, got %d", resp.StatusCode)
		}
	})
}

// ============================================================================
// F7: 四级诊断流水线边界与异常 (T2-F07-01 .. T2-F07-05，严禁 t.Parallel())
// ============================================================================

func TestT2_F07_DiagEdge(t *testing.T) {
	t.Run("T2-F07-01_DiagWithEmptyUpstream", func(t *testing.T) {
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		sb := NewEmptySandbox(t)
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "init", "--json"); r.ExitCode != 0 {
			t.Fatalf("config init failed: %d %s", r.ExitCode, r.Stderr)
		}
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		code, report, raw := sh.Client.DiagRun(t, map[string]any{
			"probe_url": target.URLForProxy("/generate_204"),
		})
		if code != http.StatusOK {
			t.Fatalf("diag/run HTTP failed: %d %s", code, string(raw))
		}
		if report.OverallStatus != "error" && report.OverallStatus != "degraded" {
			t.Fatalf("expected OverallStatus error/degraded with empty upstream, got %q", report.OverallStatus)
		}
		hasFailedCheckWithSuggestion := false
		for _, chk := range report.Checks {
			if chk.Status != "healthy" && chk.Status != "ok" && chk.Status != "pass" && chk.Suggestion != "" {
				hasFailedCheckWithSuggestion = true
			}
		}
		if !hasFailedCheckWithSuggestion {
			t.Fatalf("expected failed check with non-empty Suggestion, checks=%+v", report.Checks)
		}
	})

	t.Run("T2-F07-02_DiagWithDeadUpstreamPort", func(t *testing.T) {
		pki := NewTestPKI(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		deadAddr := t2ReserveDeadAddr(t)

		sb := NewEmptySandbox(t)
		t2SetupConfigWithUpstream(t, sb, "http", deadAddr, "", "")
		sh := StartServe(t, sb, nil, ServeOptions{NoRegistry: true})

		code, report, raw := sh.Client.DiagRun(t, map[string]any{
			"probe_url": target.URLForProxy("/generate_204"),
		})
		if code != http.StatusOK {
			t.Fatalf("diag/run HTTP failed: %d %s", code, string(raw))
		}
		if report.OverallStatus == "healthy" {
			t.Fatalf("expected non-healthy status for dead upstream")
		}
		if len(report.Checks) < 2 {
			t.Fatalf("expected at least 2 checks, got %+v", report.Checks)
		}
		if !t2ContainsAnyFold(report.Checks[0].Status, "ok", "pass", "healthy") {
			t.Fatalf("expected Level 1 listen check to pass, got %+v", report.Checks[0])
		}
		lvl2 := report.Checks[1]
		if t2ContainsAnyFold(lvl2.Status, "ok", "pass", "healthy") {
			t.Fatalf("expected Level 2 upstream check to fail, got %+v", lvl2)
		}
		if !t2ContainsAnyFold(lvl2.Detail+" "+lvl2.Suggestion, "refused", "拒绝", "connect", "失败", "unreachable") {
			t.Fatalf("expected Level 2 detail to describe connection refusal, got %+v", lvl2)
		}
	})

	t.Run("T2-F07-03_DiagWithUpstream407", func(t *testing.T) {
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hpAuth := NewMockHTTPProxy(t, HTTPProxyOptions{
			RequireAuth: true,
			Username:    "u1",
			Password:    "p1",
		})

		sb := NewEmptySandbox(t)
		t2SetupConfigWithUpstream(t, sb, "http", hpAuth.Addr(), "u1", "wrong-pass")
		sh := StartServe(t, sb, []string{"AGY_PROXY_PROBE_CA_FILE=" + caFile}, ServeOptions{NoRegistry: true})

		code, report, raw := sh.Client.DiagRun(t, map[string]any{
			"probe_url": target.URLForProxy("/generate_204"),
		})
		if code != http.StatusOK {
			t.Fatalf("diag/run HTTP failed: %d %s", code, string(raw))
		}
		if len(report.Checks) < 2 {
			t.Fatalf("expected >= 2 checks, got %+v", report.Checks)
		}
		lvl2 := report.Checks[1]
		if t2ContainsAnyFold(lvl2.Status, "ok", "pass", "healthy") {
			t.Fatalf("expected Level 2 to fail on 407 auth error, got %+v", lvl2)
		}
		if !t2ContainsAnyFold(lvl2.Detail, "407", "auth", "认证", "credential") {
			t.Fatalf("expected Level 2 Detail to classify 407/auth error, got %+v", lvl2)
		}
		if !t2ContainsAnyFold(lvl2.Suggestion, "密码", "用户", "认证", "username", "password", "auth") {
			t.Fatalf("expected Level 2 Suggestion to mention credentials, got %+v", lvl2)
		}
	})

	t.Run("T2-F07-04_DiagTarget500AndBadCA", func(t *testing.T) {
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		sb := NewEmptySandbox(t)
		t2SetupConfigWithUpstream(t, sb, "http", hp.Addr(), "", "")
		sh := StartServe(t, sb, []string{"AGY_PROXY_PROBE_CA_FILE=" + caFile}, ServeOptions{NoRegistry: true})

		// 写实际监听端口到 config.json，供后续独立 CLI diag 复用
		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "set", "--listen", sh.Ready.ListenAddr, "--json"); r.ExitCode != 0 {
			t.Fatalf("config set listen failed: %d %s", r.ExitCode, r.Stderr)
		}

		// (a) 靶标返回 HTTP 500
		target.SetOverrideStatus(500)
		code, rep500, raw := sh.Client.DiagRun(t, map[string]any{
			"probe_url": target.URLForProxy("/generate_204"),
		})
		if code != http.StatusOK {
			t.Fatalf("diag/run HTTP failed: %d %s", code, string(raw))
		}
		if len(rep500.Checks) < 3 {
			t.Fatalf("expected >= 3 checks, got %+v", rep500.Checks)
		}
		if !t2ContainsAnyFold(rep500.Checks[0].Status, "ok", "pass", "healthy") ||
			!t2ContainsAnyFold(rep500.Checks[1].Status, "ok", "pass", "healthy") {
			t.Fatalf("expected Level 1 & 2 to pass when only target returns 500, checks=%+v", rep500.Checks)
		}
		lvl3A := rep500.Checks[2]
		if t2ContainsAnyFold(lvl3A.Status, "ok", "pass", "healthy") || !strings.Contains(lvl3A.Detail, "500") {
			t.Fatalf("expected Level 3 failure mentioning 500, got %+v", lvl3A)
		}

		// (b) 靶标恢复 204，但 CLI diag 不传入 AGY_PROXY_PROBE_CA_FILE（不信任自签 CA）
		target.SetOverrideStatus(0)
		cliRes := RunCLI(t, sb.Env("!AGY_PROXY_PROBE_CA_FILE"), 10*time.Second,
			"diag", "--probe-url", target.URLForProxy("/generate_204"), "--json")
		t2AssertNoPanic(t, cliRes, "T2-F07-04-bad-ca")
		repTLS := MustUnmarshalJSON[DiagReportDTO](t, cliRes.Stdout)
		if repTLS.OverallStatus == "healthy" || len(repTLS.Checks) < 3 {
			t.Fatalf("expected non-healthy report when CA is untrusted, got %+v", repTLS)
		}
		lvl3B := repTLS.Checks[2]
		if t2ContainsAnyFold(lvl3B.Status, "ok", "pass", "healthy") {
			t.Fatalf("expected Level 3 TLS failure without CA, got %+v", lvl3B)
		}
		if !t2ContainsAnyFold(lvl3B.Detail, "tls", "x509", "cert", "证书", "unknown authority") {
			t.Fatalf("expected Level 3 TLS failure detail, got %+v", lvl3B)
		}
	})

	t.Run("T2-F07-05_DiagSlowTargetTimeout", func(t *testing.T) {
		pki := NewTestPKI(t)
		caFile := pki.WriteCAFile(t)
		target := NewMockHTTPTarget(t, TargetOptions{PKI: pki})
		target.SetDelay(4 * time.Second)
		hp := NewMockHTTPProxy(t, HTTPProxyOptions{})

		sb := NewEmptySandbox(t)
		t2SetupConfigWithUpstream(t, sb, "http", hp.Addr(), "", "")
		sh := StartServe(t, sb, []string{"AGY_PROXY_PROBE_CA_FILE=" + caFile}, ServeOptions{NoRegistry: true})

		if r := RunCLI(t, sb.Env(), 10*time.Second, "config", "set", "--listen", sh.Ready.ListenAddr, "--json"); r.ExitCode != 0 {
			t.Fatalf("config set listen failed: %d %s", r.ExitCode, r.Stderr)
		}

		res := RunCLI(t, sb.Env("AGY_PROXY_PROBE_CA_FILE="+caFile), 5*time.Second,
			"diag", "--timeout", "500ms", "--probe-url", target.URLForProxy("/generate_204"), "--json")
		t2AssertNoPanic(t, res, "T2-F07-05")
		if res.Duration >= 1800*time.Millisecond {
			t.Fatalf("expected diag --timeout 500ms to return in < 1.8s, took %s", res.Duration)
		}
		rep := MustUnmarshalJSON[DiagReportDTO](t, res.Stdout)
		if rep.OverallStatus == "healthy" || len(rep.Checks) < 3 {
			t.Fatalf("expected non-healthy report on timeout, got %+v", rep)
		}
		lvl3 := rep.Checks[2]
		if t2ContainsAnyFold(lvl3.Status, "ok", "pass", "healthy") {
			t.Fatalf("expected Level 3 timeout failure, got %+v", lvl3)
		}
		if !t2ContainsAnyFold(lvl3.Detail, "timeout", "deadline", "超时", "canceled") {
			t.Fatalf("expected Level 3 Detail to describe timeout, got %+v", lvl3)
		}
	})
}
