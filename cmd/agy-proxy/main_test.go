package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/accountauth"
	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/desktop"
	"github.com/agy-proxy/agy-proxy/internal/diag"
	"github.com/agy-proxy/agy-proxy/internal/launcher"
	"github.com/agy-proxy/agy-proxy/internal/proxy"
	"github.com/agy-proxy/agy-proxy/internal/webui"
)

func setupIsolatedCLIEnv(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	t.Setenv("AGY_PROXY_CONFIG_DIR", cfgDir)
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	t.Setenv("USERPROFILE", filepath.Join(root, "home"))
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("APPDATA", filepath.Join(root, "roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "local"))
	t.Setenv("PATH", "")
	return root
}

func runCLICapture(args ...string) (int, string, string) {
	var outBuf, errBuf bytes.Buffer
	code := runApp(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func TestCLI_HelpAndFlagExtraction(t *testing.T) {
	setupIsolatedCLIEnv(t)

	for _, arg := range []string{"help", "--help", "-h"} {
		code, out, errStr := runCLICapture(arg)
		if code != 0 {
			t.Fatalf("%s exit=%d stderr=%s", arg, code, errStr)
		}
		for _, kw := range []string{"配置", "探测", "代理", "诊断", "汉化"} {
			if !strings.Contains(out, kw) {
				t.Fatalf("%s missing %q", arg, kw)
			}
		}
	}

	// 验证全局标志在子命令前后及 "--" 透传隔离行为
	gf, rest, err := extractGlobalFlags([]string{"--config-dir", "C:\\x", "launch", "--target", "agy", "--json", "--", "--json", "--help"})
	if err != nil {
		t.Fatal(err)
	}
	if !gf.JSON || gf.ConfigDir != "C:\\x" {
		t.Fatalf("unexpected globalFlags: %+v", gf)
	}
	if strings.Join(rest, " ") != "launch --target agy -- --json --help" {
		t.Fatalf("unexpected rest args: %v", rest)
	}

	// 验证 --web 标志提取
	gfWeb, restWeb, err := extractGlobalFlags([]string{"--web", "--no-registry"})
	if err != nil || !gfWeb.Web || !gfWeb.NoRegistry || len(restWeb) != 0 {
		t.Fatalf("unexpected --web globalFlags: gf=%+v rest=%v err=%v", gfWeb, restWeb, err)
	}

	// 未知子命令返回 Exit 2
	code, _, _ := runCLICapture("unknown-cmd")
	if code != 2 {
		t.Fatalf("unknown command expected exit 2, got %d", code)
	}
}

func TestCLI_ConfigLifecycleAndExitCodes(t *testing.T) {
	root := setupIsolatedCLIEnv(t)
	cfgDir := filepath.Join(root, "cfg")

	code, out, errStr := runCLICapture("config", "init", "--json")
	if code != 0 {
		t.Fatalf("config init exit=%d err=%s", code, errStr)
	}
	if !strings.Contains(out, "127.0.0.1:") {
		t.Fatalf("unexpected init out: %s", out)
	}

	// 设置带密码的上游与 target-override
	code, _, errStr = runCLICapture(
		"config", "set",
		"--upstream-type", "http",
		"--upstream-host", "127.0.0.1",
		"--upstream-port", "19001",
		"--upstream-user", "u1",
		"--upstream-pass", "sec-pw",
		"--target-override", "agy="+filepath.Join(root, "agy.exe"),
		"--json",
	)
	if code != 0 {
		t.Fatalf("config set exit=%d err=%s", code, errStr)
	}

	// config show 必须脱敏密码且保留 bypass_hosts
	code, showOut, _ := runCLICapture("config", "show", "--json")
	if code != 0 || strings.Contains(showOut, "sec-pw") || !strings.Contains(showOut, `"password_set":true`) {
		t.Fatalf("config show unexpected: code=%d out=%s", code, showOut)
	}

	// 局部更新仅修改 listen，应保留 bypass_hosts 与原密码
	code, _, _ = runCLICapture("config", "set", "--listen", "127.0.0.1:19111", "--json")
	if code != 0 {
		t.Fatalf("partial config set failed: %d", code)
	}
	code, showOut2, _ := runCLICapture("config", "show", "--json")
	if code != 0 || !strings.Contains(showOut2, "localhost") || !strings.Contains(showOut2, `"password_set":true`) {
		t.Fatalf("partial config set lost fields: %s", showOut2)
	}

	// 非法参数返回 Exit 2 且不得破坏磁盘已有有效配置
	code, _, _ = runCLICapture("config", "set", "--upstream-type", "ftp", "--upstream-port", "99999", "--json")
	if code != 2 {
		t.Fatalf("invalid config set expected exit 2, got %d", code)
	}
	code, showOut3, _ := runCLICapture("config", "show", "--json")
	if code != 0 || !strings.Contains(showOut3, "127.0.0.1:19111") {
		t.Fatalf("invalid config set corrupted existing config: %s", showOut3)
	}

	// 损坏 JSON 文件返回 Exit 1
	_ = os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte("{bad"), 0o600)
	code, _, _ = runCLICapture("config", "show", "--json")
	if code != 1 {
		t.Fatalf("corrupted config expected exit 1, got %d", code)
	}
}

func TestCLI_DetectIntegrityDiagProfileIDEI18n(t *testing.T) {
	root := setupIsolatedCLIEnv(t)

	// 创建模拟安装目录
	deskDir := filepath.Join(root, "desk")
	_ = os.MkdirAll(filepath.Join(deskDir, "resources"), 0o755)
	_ = os.WriteFile(filepath.Join(deskDir, "Antigravity.exe"), []byte("MZ-desk"), 0o755)
	_ = os.WriteFile(filepath.Join(deskDir, "resources", "app.asar"), []byte("asar-v1"), 0o644)

	_, _, _ = runCLICapture("config", "init")
	_, _, _ = runCLICapture("config", "set", "--target-override", "antigravity="+filepath.Join(deskDir, "Antigravity.exe"))

	// detect
	code, detOut, _ := runCLICapture("detect", "--target", "antigravity", "--json")
	if code != 0 || !strings.Contains(detOut, `"installed":true`) {
		t.Fatalf("detect failed: code=%d out=%s", code, detOut)
	}
	codeBadDet, _, _ := runCLICapture("detect", "--target", "nope", "--json")
	if codeBadDet != 2 {
		t.Fatalf("detect invalid target expected exit 2, got %d", codeBadDet)
	}

	// integrity snapshot & verify（篡改 app.asar -> Exit 1, intact_core_binaries=true）
	basePath := filepath.Join(root, "base.json")
	code, snapOut, errStr := runCLICapture("integrity", "snapshot", "--out", basePath, "--target", "antigravity", "--json")
	if code != 0 || !strings.Contains(snapOut, `"file_count":2`) {
		t.Fatalf("snapshot failed: code=%d out=%s err=%s", code, snapOut, errStr)
	}
	_ = os.WriteFile(filepath.Join(deskDir, "resources", "app.asar"), []byte("asar-v2"), 0o644)
	code, verOut, _ := runCLICapture("integrity", "verify", "--baseline", basePath, "--target", "antigravity", "--json")
	if code != 1 {
		t.Fatalf("tampered verify expected exit 1, got %d", code)
	}
	if !strings.Contains(verOut, `"intact_install_dir":false`) || !strings.Contains(verOut, `"intact_core_binaries":true`) {
		t.Fatalf("unexpected verify output: %s", verOut)
	}

	// diag（未配置上游 -> Exit 1 且耗时受控）
	code, diagOut, _ := runCLICapture("diag", "--scan-upstreams=false", "--timeout", "400ms", "--json")
	if code != 1 || !strings.Contains(diagOut, `"overall_status":"error"`) {
		t.Fatalf("diag expected exit 1 error status, got %d (%s)", code, diagOut)
	}

	// profile CRUD
	code, _, errStr = runCLICapture("profile", "create", "--id", "p1", "--name", "账号1", "--upstream-mode", "custom", "--upstream-type", "http", "--upstream-host", "127.0.0.1", "--upstream-port", "19002", "--upstream-pass", "secret", "--json")
	if code != 0 {
		t.Fatalf("profile create failed: %d (%s)", code, errStr)
	}
	code, pShow, _ := runCLICapture("profile", "show", "--id", "p1", "--json")
	if code != 0 || strings.Contains(pShow, "secret") || !strings.Contains(pShow, `"password_set":true`) {
		t.Fatalf("profile show unexpected: %d (%s)", code, pShow)
	}
	code, pList, _ := runCLICapture("profile", "list", "--json")
	if code != 0 || !strings.Contains(pList, `"p1"`) {
		t.Fatalf("profile list unexpected: %d (%s)", code, pList)
	}
	code, _, _ = runCLICapture("profile", "delete", "--id", "p1", "--json")
	if code != 0 {
		t.Fatalf("profile delete failed: %d", code)
	}

	// ide sync-proxy
	code, _, errStr = runCLICapture("ide", "sync-proxy", "--enable", "--proxy-addr", "127.0.0.1:18080", "--json")
	if code != 0 {
		t.Fatalf("ide sync-proxy enable failed: %d (%s)", code, errStr)
	}
	code, _, errStr = runCLICapture("ide", "sync-proxy", "--disable", "--json")
	if code != 0 {
		t.Fatalf("ide sync-proxy disable failed: %d (%s)", code, errStr)
	}

	// i18n
	code, bOut, _ := runCLICapture("i18n", "boundaries", "--json")
	if code != 0 || !strings.Contains(bOut, "antigravity_ide") {
		t.Fatalf("i18n boundaries failed: %d (%s)", code, bOut)
	}
	code, _, unkErr := runCLICapture("i18n", "status", "--target", "unknown_app", "--json")
	if code != 2 || !strings.Contains(unkErr, "antigravity") || !strings.Contains(unkErr, "antigravity_ide") || !strings.Contains(unkErr, "agy") {
		t.Fatalf("i18n unknown target expected exit 2 listing 3 targets, got %d (%s)", code, unkErr)
	}
	code, iOut, _ := runCLICapture("i18n", "apply", "--target", "antigravity_ide", "--json")
	if code != 0 || !strings.Contains(iOut, `"applied":true`) {
		t.Fatalf("i18n apply IDE failed: %d (%s)", code, iOut)
	}
	code, iRev, _ := runCLICapture("i18n", "revert", "--target", "antigravity_ide", "--json")
	if code != 0 || !strings.Contains(iRev, `"applied":false`) {
		t.Fatalf("i18n revert IDE failed: %d (%s)", code, iRev)
	}
}

func TestCLI_ServeLifecycleAndRunExitCodePassthrough(t *testing.T) {
	goExe, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("LookPath(go): %v", err)
	}
	origEnv := os.Environ()
	root := setupIsolatedCLIEnv(t)
	tmpBinDir := t.TempDir()
	proxyBin := filepath.Join(tmpBinDir, "agy-proxy-test.exe")

	buildCmd := exec.Command(goExe, "build", "-o", proxyBin, ".")
	buildCmd.Env = append(append([]string(nil), origEnv...), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build agy-proxy binary failed: %v\n%s", err, string(out))
	}

	// 1. 编译一个微型 Go stub 冒充 agy.exe 测试 run 退出码透传
	stubSrc := filepath.Join(tmpBinDir, "stub_agy.go")
	stubExe := filepath.Join(tmpBinDir, "agy.exe")
	_ = os.WriteFile(stubSrc, []byte(`package main
import (
	"fmt"
	"os"
)
func main() {
	fmt.Println("stub-stdout-ok")
	for _, a := range os.Args[1:] {
		if a == "--exit7" {
			os.Exit(7)
		}
	}
}
`), 0o644)
	stubBuild := exec.Command(goExe, "build", "-o", stubExe, stubSrc)
	stubBuild.Env = append(append([]string(nil), origEnv...), "CGO_ENABLED=0")
	if out, err := stubBuild.CombinedOutput(); err != nil {
		t.Fatalf("build stub agy.exe failed: %v\n%s", err, string(out))
	}

	env := append(os.Environ(),
		"AGY_PROXY_CONFIG_DIR="+filepath.Join(root, "cfg2"),
		"AGY_PROXY_NO_REGISTRY=1",
		"USERPROFILE="+filepath.Join(root, "home2"),
		"APPDATA="+filepath.Join(root, "roaming2"),
		"LOCALAPPDATA="+filepath.Join(root, "local2"),
	)
	setCmd := exec.Command(proxyBin, "config", "set", "--target-override", "agy="+stubExe)
	setCmd.Env = env
	if out, err := setCmd.CombinedOutput(); err != nil {
		t.Fatalf("config set override failed: %v\n%s", err, string(out))
	}

	runCmd := exec.Command(proxyBin, "run", "--", "--exit7")
	runCmd.Env = env
	var runOut, runErr bytes.Buffer
	runCmd.Stdout = &runOut
	runCmd.Stderr = &runErr
	err = runCmd.Run()
	if runCmd.ProcessState == nil || runCmd.ProcessState.ExitCode() != 7 {
		t.Fatalf("expected run exit code 7, got err=%v code=%v out=%s stderr=%s",
			err, runCmd.ProcessState, runOut.String(), runErr.String())
	}
	if !strings.Contains(runOut.String(), "stub-stdout-ok") {
		t.Fatalf("expected stub stdout passthrough, got %q", runOut.String())
	}

	// 2. 测试 serve 端口占用快速失败 (<3.5s)
	occLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occLn.Close()
	occStart := time.Now()
	occCmd := exec.Command(proxyBin, "serve", "--headless", "--listen", occLn.Addr().String(), "--webui-addr", "127.0.0.1:0")
	occCmd.Env = env
	_ = occCmd.Run()
	if occCmd.ProcessState == nil || occCmd.ProcessState.ExitCode() != 1 || time.Since(occStart) > 3500*time.Millisecond {
		t.Fatalf("occupied port should fail fast with exit 1 (<3.5s), got code=%v elapsed=%v",
			occCmd.ProcessState, time.Since(occStart))
	}

	// 3. 测试 serve 正常启动、首行 JSON + ready-file、以及 POST /api/v1/shutdown 优雅退出 (<3s, Exit 0)
	readyFile := filepath.Join(root, "ready.json")
	srvCmd := exec.Command(proxyBin, "serve", "--headless", "--listen", "127.0.0.1:0", "--webui-addr", "127.0.0.1:0", "--ready-file", readyFile)
	srvCmd.Env = env
	stdoutPipe, err := srvCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := srvCmd.Start(); err != nil {
		t.Fatal(err)
	}

	lineCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdoutPipe)
		if sc.Scan() {
			lineCh <- sc.Text()
		}
	}()

	var firstLine string
	select {
	case firstLine = <-lineCh:
	case <-time.After(5 * time.Second):
		_ = srvCmd.Process.Kill()
		t.Fatalf("timed out waiting for serve stdout ready line")
	}

	var ready serveReadyDTO
	if err := json.Unmarshal([]byte(firstLine), &ready); err != nil {
		_ = srvCmd.Process.Kill()
		t.Fatalf("parse serve ready line %q: %v", firstLine, err)
	}
	if ready.ListenAddr == "" || ready.WebUIAddr == "" || ready.Token == "" || ready.PID <= 0 {
		_ = srvCmd.Process.Kill()
		t.Fatalf("invalid ready DTO: %+v", ready)
	}

	var rfBytes []byte
	var rfErr error
	rfDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(rfDeadline) {
		rfBytes, rfErr = os.ReadFile(readyFile)
		if rfErr == nil && strings.Contains(string(rfBytes), ready.Token) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if rfErr != nil || !strings.Contains(string(rfBytes), ready.Token) {
		_ = srvCmd.Process.Kill()
		t.Fatalf("ready-file invalid: err=%v content=%s", rfErr, string(rfBytes))
	}

	req, _ := http.NewRequest(http.MethodPost, "http://"+ready.WebUIAddr+"/api/v1/shutdown", strings.NewReader("{}"))
	req.Header.Set("X-AGY-Token", ready.Token)
	req.Header.Set("Origin", "http://"+ready.WebUIAddr)
	hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
	resp, err := hc.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		_ = srvCmd.Process.Kill()
		t.Fatalf("shutdown request failed: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()

	waitCh := make(chan error, 1)
	go func() { waitCh <- srvCmd.Wait() }()
	select {
	case wErr := <-waitCh:
		if wErr != nil {
			t.Fatalf("serve expected exit 0 on shutdown, got %v", wErr)
		}
	case <-time.After(3 * time.Second):
		_ = srvCmd.Process.Kill()
		t.Fatalf("serve did not exit within 3s after shutdown")
	}
}

func TestCLI_LaunchPrintsWarningsOnStderr(t *testing.T) {
	root := setupIsolatedCLIEnv(t)

	ideDir := filepath.Join(root, "ide")
	_ = os.MkdirAll(ideDir, 0o755)
	ideExe := filepath.Join(ideDir, "Antigravity IDE.exe")
	_ = os.WriteFile(ideExe, []byte("MZ-ide"), 0o755)

	_, _, _ = runCLICapture("config", "init")
	code, _, errStr := runCLICapture("config", "set", "--target-override", "antigravity_ide="+ideExe)
	if code != 0 {
		t.Fatalf("config set override failed: %d (%s)", code, errStr)
	}
	code, _, errStr = runCLICapture("profile", "create", "--id", "p-warn", "--name", "告警测试")
	if code != 0 {
		t.Fatalf("profile create failed: %d (%s)", code, errStr)
	}

	// 非 --json 模式下启动 IDE（故意不安装 agy.exe），stderr 必须打印降级警告
	code, outStr, errStr := runCLICapture("launch", "--target", "antigravity_ide", "--profile", "p-warn", "--proxy-addr", "127.0.0.1:18080", "--dry-run")
	if code != 0 {
		t.Fatalf("launch expected exit 0, got %d stdout=%s stderr=%s", code, outStr, errStr)
	}
	if !strings.Contains(errStr, "警告:") || !strings.Contains(strings.ToLower(errStr), "agy") {
		t.Fatalf("expected missing agy warning on stderr, got stderr=%q stdout=%q", errStr, outStr)
	}
	if !strings.Contains(outStr, "已启动 antigravity_ide") {
		t.Fatalf("expected launch confirmation on stdout, got %q", outStr)
	}
}

func TestCLI_RunCustomProfileBannerUsesDedicatedLabel(t *testing.T) {
	goExe, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("LookPath(go): %v", err)
	}
	origEnv := os.Environ()
	root := setupIsolatedCLIEnv(t)
	tmpBinDir := t.TempDir()

	// 编译一个立即退出 0 的微型 stub agy.exe 与一个占位 mock 上游监听
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	upPort := upLn.Addr().(*net.TCPAddr).Port

	stubSrc := filepath.Join(tmpBinDir, "stub_agy_run.go")
	stubExe := filepath.Join(tmpBinDir, "agy.exe")
	_ = os.WriteFile(stubSrc, []byte("package main\nfunc main() {}\n"), 0o644)
	stubBuild := exec.Command(goExe, "build", "-o", stubExe, stubSrc)
	stubBuild.Env = append(append([]string(nil), origEnv...), "CGO_ENABLED=0")
	if out, bErr := stubBuild.CombinedOutput(); bErr != nil {
		t.Fatalf("build stub agy.exe failed: %v\n%s", bErr, string(out))
	}

	_, _, _ = runCLICapture("config", "init")
	_, _, _ = runCLICapture("config", "set", "--listen", "127.0.0.1:19876", "--target-override", "agy="+stubExe)
	code, _, errStr := runCLICapture(
		"profile", "create",
		"--id", "p-custom-banner",
		"--name", "专属网关横幅",
		"--upstream-mode", "custom",
		"--upstream-type", "http",
		"--upstream-host", "127.0.0.1",
		"--upstream-port", strconv.Itoa(upPort),
	)
	if code != 0 {
		t.Fatalf("profile create failed: %d (%s)", code, errStr)
	}

	_ = root
	code, _, runErr := runCLICapture("run", "--profile", "p-custom-banner")
	if code != 0 {
		t.Fatalf("run custom profile failed: %d (%s)", code, runErr)
	}
	if !strings.Contains(runErr, "按需专属本地网关") {
		t.Fatalf("expected dedicated gateway label in banner, got stderr=%q", runErr)
	}
	if strings.Contains(runErr, "127.0.0.1:19876") {
		t.Fatalf("custom profile banner must not leak global listen addr 127.0.0.1:19876, got stderr=%q", runErr)
	}
}

func startMinimalMockCDPServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]string{
			{
				"id":                   "page-1",
				"type":                 "page",
				"title":                "Antigravity",
				"url":                  "http://127.0.0.1/app",
				"webSocketDebuggerUrl": "ws://127.0.0.1:" + strconv.Itoa(port) + "/devtools/page/page-1",
			},
		})
	})
	mux.HandleFunc("/devtools/page/", func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Sec-WebSocket-Key")
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")
		br := rw.Reader
		for {
			var hdr [2]byte
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				return
			}
			op := hdr[0] & 0x0F
			masked := (hdr[1] & 0x80) != 0
			n := uint64(hdr[1] & 0x7F)
			if n == 126 {
				var ext [2]byte
				if _, err := io.ReadFull(br, ext[:]); err != nil {
					return
				}
				n = uint64(binary.BigEndian.Uint16(ext[:]))
			} else if n == 127 {
				var ext [8]byte
				if _, err := io.ReadFull(br, ext[:]); err != nil {
					return
				}
				n = binary.BigEndian.Uint64(ext[:])
			}
			var mask [4]byte
			if masked {
				if _, err := io.ReadFull(br, mask[:]); err != nil {
					return
				}
			}
			payload := make([]byte, n)
			if _, err := io.ReadFull(br, payload); err != nil {
				return
			}
			if masked {
				for i := range payload {
					payload[i] ^= mask[i%4]
				}
			}
			if op == 0x8 {
				return
			}
			var req struct {
				ID     int64  `json:"id"`
				Method string `json:"method"`
			}
			if json.Unmarshal(payload, &req) != nil {
				continue
			}
			var result any = map[string]any{}
			if req.Method == "Page.addScriptToEvaluateOnNewDocument" {
				result = map[string]any{"identifier": "mock-s1"}
			} else if req.Method == "Runtime.evaluate" {
				result = map[string]any{"result": map[string]any{"type": "boolean", "value": true}}
			}
			respBytes, _ := json.Marshal(map[string]any{"id": req.ID, "result": result})
			var outHdr [10]byte
			outHdr[0] = 0x81
			hlen := 2
			if len(respBytes) <= 125 {
				outHdr[1] = byte(len(respBytes))
			} else {
				outHdr[1] = 126
				binary.BigEndian.PutUint16(outHdr[2:4], uint16(len(respBytes)))
				hlen = 4
			}
			_, _ = conn.Write(outHdr[:hlen])
			_, _ = conn.Write(respBytes)
		}
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = ln.Close()
	})
	return port
}

func TestDesktopAdapter_SetAllLocalizationAggregatesErrors(t *testing.T) {
	root := setupIsolatedCLIEnv(t)
	cfgDir := filepath.Join(root, "cfg")
	cfgPath := filepath.Join(cfgDir, config.ConfigFileName)
	homeDir := filepath.Join(root, "home")

	cdpPort := startMinimalMockCDPServer(t)
	cfg := config.DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Localization.DesktopCDPPort = cdpPort
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = gw.Stop(ctx)
	})

	srv, err := webui.NewServer(webui.Options{
		ListenAddr: "127.0.0.1:0",
		ConfigDir:  cfgDir,
		ConfigPath: cfgPath,
		Token:      "test-adapter-token",
		NoRegistry: true,
		Gateway:    gw,
		Config:     cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})

	adapter := newDesktopAdapter(srv, cfgDir, cfgPath, true)
	ideDot := filepath.Join(homeDir, ".antigravity-ide")
	_ = os.MkdirAll(ideDot, 0o755)
	argvPath := filepath.Join(ideDot, "argv.json")

	// 1. IDE 失败 (errIDE != nil) 且桌面端成功 (errDesk == nil) 时绝不能静默吞掉 errIDE
	_ = os.WriteFile(argvPath, []byte("{corrupt-jsonc"), 0o644)
	if err := adapter.SetAllLocalization(context.Background(), true); err == nil {
		t.Fatalf("expected error when IDE fails even if Desktop succeeds, got nil")
	} else if !strings.Contains(err.Error(), "Antigravity IDE") {
		t.Fatalf("expected Antigravity IDE error context, got: %v", err)
	}

	// 2. IDE 失败且桌面端也失败时，应聚合返回两端错误而非仅返回单一错误
	closedLn, _ := net.Listen("tcp", "127.0.0.1:0")
	deadPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()
	cfgDead := cfg.Clone()
	cfgDead.Localization.DesktopCDPPort = deadPort
	rawDead, _ := json.Marshal(map[string]any{"localization": cfgDead.Localization})
	req, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/v1/config", bytes.NewReader(rawDead))
	req.Header.Set("X-AGY-Token", srv.Token())
	req.Header.Set("Origin", "http://"+srv.Addr())
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("update config dead CDP port failed: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()

	if err := adapter.SetAllLocalization(context.Background(), true); err == nil {
		t.Fatalf("expected aggregated error when both IDE and Desktop fail")
	} else if !strings.Contains(err.Error(), "Antigravity IDE") || !strings.Contains(err.Error(), "Antigravity 桌面端") {
		t.Fatalf("expected both IDE and Desktop errors aggregated, got: %v", err)
	}

	// 3. 修复 argv.json 并恢复可达 CDP 端口，两者都成功时返回 nil
	_ = os.WriteFile(argvPath, []byte("{}"), 0o644)
	rawOK, _ := json.Marshal(map[string]any{"localization": cfg.Localization})
	reqOK, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/v1/config", bytes.NewReader(rawOK))
	reqOK.Header.Set("X-AGY-Token", srv.Token())
	reqOK.Header.Set("Origin", "http://"+srv.Addr())
	respOK, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(reqOK)
	if err != nil || respOK.StatusCode != http.StatusOK {
		t.Fatalf("restore config CDP port failed: err=%v resp=%v", err, respOK)
	}
	_ = respOK.Body.Close()

	if err := adapter.SetAllLocalization(context.Background(), true); err != nil {
		t.Fatalf("expected nil when both IDE and Desktop succeed, got: %v", err)
	}
}

func TestCLI_DiagUsesActiveRuntimePortWhenConfigIsDefaultFixedAddr(t *testing.T) {
	root := setupIsolatedCLIEnv(t)
	cfgDir := filepath.Join(root, "cfg")
	cfgPath := filepath.Join(cfgDir, config.ConfigFileName)

	// 启动本地 mock HTTP 代理上游
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				dst, dErr := net.DialTimeout("tcp", r.Host, 2*time.Second)
				if dErr != nil {
					http.Error(w, dErr.Error(), http.StatusBadGateway)
					return
				}
				_ = dst.Close()
				if hj, ok := w.(http.Hijacker); ok {
					c, _, hErr := hj.Hijack()
					if hErr == nil {
						_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
						_ = c.Close()
						return
					}
				}
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = upSrv.Serve(upLn) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = upSrv.Shutdown(ctx)
		_ = upLn.Close()
	})
	upHost, upPortStr, _ := net.SplitHostPort(upLn.Addr().String())

	// 1. config init + 显式保持默认非 :0 监听地址 "127.0.0.1:17890"
	if code, _, errStr := runCLICapture("config", "init"); code != 0 {
		t.Fatalf("config init failed: %d (%s)", code, errStr)
	}
	if code, _, errStr := runCLICapture(
		"config", "set",
		"--listen", config.DefaultListenAddr,
		"--upstream-type", "http",
		"--upstream-host", upHost,
		"--upstream-port", upPortStr,
	); code != 0 {
		t.Fatalf("config set failed: %d (%s)", code, errStr)
	}
	cfgLoaded, err := config.Load(cfgPath)
	if err != nil || cfgLoaded.ListenAddr != "127.0.0.1:17890" {
		t.Fatalf("expected non-:0 default listen_addr 127.0.0.1:17890, got cfg=%+v err=%v", cfgLoaded, err)
	}

	// 2. 启动监听动态端口 (127.0.0.1:0) 的真实活跃 serve，写入 runtime.json
	readyFile := filepath.Join(root, "serve_ready.json")
	var srvOut, srvErr bytes.Buffer
	srvDone := make(chan int, 1)
	go func() {
		srvDone <- runApp([]string{
			"serve", "--headless",
			"--listen", "127.0.0.1:0",
			"--webui-addr", "127.0.0.1:0",
			"--ready-file", readyFile,
		}, &srvOut, &srvErr)
	}()

	var ready serveReadyDTO
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if raw, rErr := os.ReadFile(readyFile); rErr == nil && len(raw) > 0 {
			if json.Unmarshal(raw, &ready) == nil && ready.ListenAddr != "" && ready.WebUIAddr != "" {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if ready.ListenAddr == "" || ready.ListenAddr == "127.0.0.1:17890" {
		t.Fatalf("expected serve to bind dynamic listen_addr != 17890, got ready=%+v stderr=%s", ready, srvErr.String())
	}

	shutdownServe := func() {
		req, _ := http.NewRequest(http.MethodPost, "http://"+ready.WebUIAddr+"/api/v1/shutdown", strings.NewReader("{}"))
		req.Header.Set("X-AGY-Token", ready.Token)
		req.Header.Set("Origin", "http://"+ready.WebUIAddr)
		resp, sErr := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 2 * time.Second}).Do(req)
		if sErr == nil {
			_ = resp.Body.Close()
		}
		select {
		case <-srvDone:
		case <-time.After(4 * time.Second):
			t.Fatalf("serve did not shut down within timeout")
		}
	}
	cleanedUp := false
	t.Cleanup(func() {
		if !cleanedUp {
			shutdownServe()
		}
	})

	// 3. 执行 diag：即使 cfg.ListenAddr 是非 :0 的 "127.0.0.1:17890"，仍应优先探测活跃 runtime.json 的动态端口
	code, diagOut, diagErr := runCLICapture("diag", "--scan-upstreams=false", "--json")
	if code != 0 {
		t.Fatalf("expected diag exit 0 using active runtime listen_addr %s, got code=%d out=%s err=%s",
			ready.ListenAddr, code, diagOut, diagErr)
	}
	var report diag.DiagReport
	if err := json.Unmarshal([]byte(diagOut), &report); err != nil {
		t.Fatalf("unmarshal diag report: %v\nraw=%s", err, diagOut)
	}
	if report.OverallStatus != diag.OverallHealthy || len(report.Checks) < 2 {
		t.Fatalf("expected healthy diag report, got %+v", report)
	}
	if !strings.Contains(report.Checks[0].Detail, ready.ListenAddr) {
		t.Fatalf("expected Level 1 check to probe active runtime %s, got %+v", ready.ListenAddr, report.Checks[0])
	}

	// 4. 关闭 serve，模拟遗留的已退出进程 runtime.json（dead PID + dead port）与关闭的 cfg.ListenAddr，
	// 验证 cmdDiag 绝不误用已退出进程的残留端口而是回退探测 cfg.ListenAddr
	shutdownServe()
	cleanedUp = true

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadCfgAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	if cCode, _, cErr := runCLICapture("config", "set", "--listen", deadCfgAddr); cCode != 0 {
		t.Fatalf("config set deadCfgAddr failed: %d (%s)", cCode, cErr)
	}
	_ = launcher.SaveRuntimeState(cfgDir, &launcher.RuntimeState{
		PID:        999999, // 已退出/不存在 PID
		ListenAddr: ready.ListenAddr,
	})

	deadCode, deadOut, _ := runCLICapture("diag", "--scan-upstreams=false", "--timeout", "1s", "--json")
	if deadCode != 1 {
		t.Fatalf("expected diag exit 1 after serve stopped, got %d out=%s", deadCode, deadOut)
	}
	var deadReport diag.DiagReport
	if err := json.Unmarshal([]byte(deadOut), &deadReport); err != nil {
		t.Fatalf("unmarshal dead diag report: %v\nraw=%s", err, deadOut)
	}
	if deadReport.OverallStatus == diag.OverallHealthy || !strings.Contains(deadReport.Checks[0].Detail, deadCfgAddr) {
		t.Fatalf("expected Level 1 to fall back to cfg.ListenAddr %s and fail, got %+v", deadCfgAddr, deadReport)
	}
}

func TestDesktopAdapter_LaunchTargetAutoAttachDesktopCDP(t *testing.T) {
	goExe, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("LookPath(go): %v", err)
	}
	origEnv := os.Environ()
	root := setupIsolatedCLIEnv(t)
	cfgDir := filepath.Join(root, "cfg")
	cfgPath := filepath.Join(cfgDir, config.ConfigFileName)

	stubDir := t.TempDir()
	stubSrc := filepath.Join(stubDir, "stub_desk.go")
	stubName := "antigravity"
	if runtime.GOOS == "windows" {
		stubName = "Antigravity.exe"
	}
	stubExe := filepath.Join(stubDir, stubName)
	_ = os.WriteFile(stubSrc, []byte(`package main
import (
	"encoding/json"
	"os"
)
func main() {
	if out := os.Getenv("AGY_TEST_ARGS_OUT"); out != "" {
		b, _ := json.Marshal(os.Args[1:])
		_ = os.WriteFile(out, b, 0o644)
	}
}
`), 0o644)
	buildCmd := exec.Command(goExe, "build", "-o", stubExe, stubSrc)
	buildCmd.Env = append(append([]string(nil), origEnv...), "CGO_ENABLED=0")
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build desktop stub failed: %v\n%s", bErr, string(out))
	}

	cfg := config.DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.TargetOverrides = map[string]string{"antigravity": stubExe}
	cfg.Localization.AutoAttachDesktopCDP = true
	cfg.Localization.DesktopCDPPort = 0
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = gw.Stop(ctx)
	})
	cfg.ListenAddr = gw.ListenAddr()
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	srv, err := webui.NewServer(webui.Options{
		ListenAddr: "127.0.0.1:0",
		ConfigDir:  cfgDir,
		ConfigPath: cfgPath,
		Token:      "test-b1-token",
		NoRegistry: true,
		Gateway:    gw,
		Config:     cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	srv.SyncRuntimeState()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})

	adapter := newDesktopAdapter(srv, cfgDir, cfgPath, true)
	readArgs := func(outFile string) []string {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if raw, rErr := os.ReadFile(outFile); rErr == nil && len(raw) > 0 {
				var args []string
				if json.Unmarshal(raw, &args) == nil {
					return args
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for stub args file %s", outFile)
		return nil
	}
	hasArg := func(args []string, want string) bool {
		for _, a := range args {
			if a == want {
				return true
			}
		}
		return false
	}
	hasPrefix := func(args []string, pref string) bool {
		for _, a := range args {
			if strings.HasPrefix(a, pref) {
				return true
			}
		}
		return false
	}

	// 1. AutoAttachDesktopCDP=true, DesktopCDPPort=0 -> 附带 --remote-debugging-port=0
	out1 := filepath.Join(root, "args1.json")
	t.Setenv("AGY_TEST_ARGS_OUT", out1)
	if err := adapter.LaunchTarget(context.Background(), "", "antigravity"); err != nil {
		t.Fatalf("LaunchTarget case 1 failed: %v", err)
	}
	if args1 := readArgs(out1); !hasArg(args1, "--remote-debugging-port=0") {
		t.Fatalf("expected --remote-debugging-port=0 when AutoAttachDesktopCDP=true, got %v", args1)
	}

	// 2. 直接调用 POST /api/v1/launch 不传 cdp_port 时仍保持默认 -1（零黑盒契约回归）
	outRaw := filepath.Join(root, "args_raw.json")
	t.Setenv("AGY_TEST_ARGS_OUT", outRaw)
	rawReq, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/v1/launch", strings.NewReader(`{"target_id":"antigravity"}`))
	rawReq.Header.Set("X-AGY-Token", srv.Token())
	rawReq.Header.Set("Origin", "http://"+srv.Addr())
	rawResp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}).Do(rawReq)
	if err != nil || rawResp.StatusCode != http.StatusOK {
		t.Fatalf("raw /api/v1/launch failed: err=%v resp=%v", err, rawResp)
	}
	_ = rawResp.Body.Close()
	if argsRaw := readArgs(outRaw); hasPrefix(argsRaw, "--remote-debugging-port=") {
		t.Fatalf("raw /api/v1/launch without cdp_port must not attach --remote-debugging-port, got %v", argsRaw)
	}

	// 3. AutoAttachDesktopCDP=false -> adapter 不附带 --remote-debugging-port
	locDisabled, _ := json.Marshal(map[string]any{
		"localization": map[string]any{
			"auto_attach_desktop_cdp": false,
			"desktop_cdp_port":        9222,
		},
	})
	cfgReq, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/v1/config", bytes.NewReader(locDisabled))
	cfgReq.Header.Set("X-AGY-Token", srv.Token())
	cfgReq.Header.Set("Origin", "http://"+srv.Addr())
	cfgResp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}).Do(cfgReq)
	if err != nil || cfgResp.StatusCode != http.StatusOK {
		t.Fatalf("disable auto_attach_desktop_cdp failed: err=%v resp=%v", err, cfgResp)
	}
	_ = cfgResp.Body.Close()

	out2 := filepath.Join(root, "args2.json")
	t.Setenv("AGY_TEST_ARGS_OUT", out2)
	if err := adapter.LaunchTarget(context.Background(), "", "antigravity"); err != nil {
		t.Fatalf("LaunchTarget case 3 failed: %v", err)
	}
	if args2 := readArgs(out2); hasPrefix(args2, "--remote-debugging-port=") {
		t.Fatalf("expected no --remote-debugging-port when AutoAttachDesktopCDP=false, got %v", args2)
	}
}

func TestDesktopAdapter_UpdateProfileUpstreamPasswordHandling(t *testing.T) {
	root := setupIsolatedCLIEnv(t)
	cfgDir := filepath.Join(root, "cfg")
	cfgPath := filepath.Join(cfgDir, config.ConfigFileName)
	cfg := config.DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = gw.Stop(ctx)
	})

	srv, err := webui.NewServer(webui.Options{
		ListenAddr: "127.0.0.1:0",
		ConfigDir:  cfgDir,
		ConfigPath: cfgPath,
		Token:      "test-r2-token",
		NoRegistry: true,
		Gateway:    gw,
		Config:     cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})

	if _, err := launcher.CreateProfile(cfgDir, launcher.Profile{
		ID:           "p-up-pw",
		Name:         "密码隔离测试",
		UpstreamMode: launcher.UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type:     "http",
			Host:     "127.0.0.1",
			Port:     19001,
			Username: "alice",
			Password: "old-secret-password",
		},
	}); err != nil {
		t.Fatal(err)
	}

	adapter := newDesktopAdapter(srv, cfgDir, cfgPath, true)

	// 1. 同一 type/host/port 下更新（例如切回 custom 确认同端点）应保留原用户名与密码
	if err := adapter.UpdateProfileUpstream(context.Background(), "p-up-pw", launcher.UpstreamModeCustom, "HTTP", "127.0.0.1", 19001); err != nil {
		t.Fatalf("UpdateProfileUpstream same endpoint failed: %v", err)
	}
	pSame, err := launcher.GetProfile(cfgDir, "p-up-pw")
	if err != nil {
		t.Fatal(err)
	}
	if pSame.CustomUpstream == nil || pSame.CustomUpstream.Username != "alice" || pSame.CustomUpstream.Password != "old-secret-password" {
		t.Fatalf("expected credentials preserved on unchanged endpoint, got %+v", pSame.CustomUpstream)
	}

	// 2. 切换到新端口/类型时绝不能沿用旧用户名或旧密码
	if err := adapter.UpdateProfileUpstream(context.Background(), "p-up-pw", launcher.UpstreamModeCustom, "socks5", "127.0.0.1", 19002); err != nil {
		t.Fatalf("UpdateProfileUpstream changed endpoint failed: %v", err)
	}
	pChanged, err := launcher.GetProfile(cfgDir, "p-up-pw")
	if err != nil {
		t.Fatal(err)
	}
	if pChanged.CustomUpstream == nil || pChanged.CustomUpstream.Port != 19002 || pChanged.CustomUpstream.Type != "socks5" {
		t.Fatalf("unexpected changed upstream: %+v", pChanged.CustomUpstream)
	}
	if pChanged.CustomUpstream.Username != "" || pChanged.CustomUpstream.Password != "" {
		t.Fatalf("old credentials leaked onto new upstream endpoint: %+v", pChanged.CustomUpstream)
	}
}

func TestCLI_I18nProfileIgnoresGlobalDesktopCDPPort(t *testing.T) {
	root := setupIsolatedCLIEnv(t)
	cfgDir := filepath.Join(root, "cfg")

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := deadLn.Addr().(*net.TCPAddr).Port
	_ = deadLn.Close()

	cdpPort := startMinimalMockCDPServer(t)

	if code, _, errStr := runCLICapture("config", "init"); code != 0 {
		t.Fatalf("config init failed: %d (%s)", code, errStr)
	}
	if code, _, errStr := runCLICapture("config", "set", "--cdp-port", strconv.Itoa(deadPort)); code != 0 {
		t.Fatalf("config set --cdp-port failed: %d (%s)", code, errStr)
	}
	if code, _, errStr := runCLICapture("profile", "create", "--id", "p-cdp-cli", "--name", "CLI-CDP隔离"); code != 0 {
		t.Fatalf("profile create failed: %d (%s)", code, errStr)
	}
	dirs, err := launcher.EnsureProfileDirs(cfgDir, "p-cdp-cli")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dirs.DesktopData, "DevToolsActivePort"),
		[]byte(strconv.Itoa(cdpPort)+"\n/devtools/browser/1\n"), 0o644)

	// 指定 --profile 且未传 --cdp-port 时，必须解析 Profile 的 DevToolsActivePort，不被全局 deadPort 覆盖
	for _, action := range []string{"apply", "status", "revert"} {
		code, out, errStr := runCLICapture("i18n", action, "--target", "antigravity", "--profile", "p-cdp-cli", "--json")
		if code != 0 {
			t.Fatalf("i18n %s with profile failed: code=%d out=%s err=%s", action, code, out, errStr)
		}
		if !strings.Contains(out, strconv.Itoa(cdpPort)) {
			t.Fatalf("i18n %s did not hit profile CDP port %d, got %s", action, cdpPort, out)
		}
	}

	// 不传 --profile 时，仍回退全局 DesktopCDPPort (deadPort) 并失败
	codeGlobal, _, _ := runCLICapture("i18n", "apply", "--target", "antigravity", "--json")
	if codeGlobal == 0 {
		t.Fatalf("expected global i18n apply without --profile to fail on dead global port %d", deadPort)
	}
}

func TestDesktopAdapter_CustomUpstreamCaseAndWhitespaceNormalization(t *testing.T) {
	root := setupIsolatedCLIEnv(t)
	cfgDir := filepath.Join(root, "cfg")
	cfgPath := filepath.Join(cfgDir, config.ConfigFileName)
	hostHome := filepath.Join(root, "host_home")
	cfg := config.DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = gw.Stop(ctx)
	})

	srv, err := webui.NewServer(webui.Options{
		ListenAddr:  "127.0.0.1:0",
		ConfigDir:   cfgDir,
		ConfigPath:  cfgPath,
		Token:       "test-case-norm-token",
		NoRegistry:  true,
		Gateway:     gw,
		Config:      cfg,
		HostHome:    hostHome,
		OAuthClient: &accountauth.OAuthClientConfig{ClientID: "cid", ClientSecret: "sec"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})

	if _, err := launcher.CreateProfile(cfgDir, launcher.Profile{
		ID:           "p-norm",
		Name:         "NormInit",
		UpstreamMode: launcher.UpstreamModeGlobal,
	}); err != nil {
		t.Fatal(err)
	}

	adapter := newDesktopAdapter(srv, cfgDir, cfgPath, true)
	ctx := context.Background()

	// 1. UpdateProfileUpstream 支持 " CUSTOM "、" HTTP " 与带空白主机
	if err := adapter.UpdateProfileUpstream(ctx, "p-norm", " CUSTOM ", " HTTP ", " 127.0.0.1 ", 19011); err != nil {
		t.Fatalf("UpdateProfileUpstream with mixed case/whitespace failed: %v", err)
	}
	p1, err := launcher.GetProfile(cfgDir, "p-norm")
	if err != nil {
		t.Fatal(err)
	}
	if p1.UpstreamMode != launcher.UpstreamModeCustom || p1.CustomUpstream == nil ||
		p1.CustomUpstream.Type != "http" || p1.CustomUpstream.Host != "127.0.0.1" || p1.CustomUpstream.Port != 19011 {
		t.Fatalf("unexpected normalized profile after UpdateProfileUpstream: %+v", p1)
	}

	// 2. RenameProfile 保留 custom_upstream
	if err := adapter.RenameProfile(ctx, "p-norm", "NormRenamed"); err != nil {
		t.Fatalf("RenameProfile failed: %v", err)
	}
	p2, err := launcher.GetProfile(cfgDir, "p-norm")
	if err != nil {
		t.Fatal(err)
	}
	if p2.Name != "NormRenamed" || p2.CustomUpstream == nil || p2.CustomUpstream.Port != 19011 {
		t.Fatalf("RenameProfile lost custom_upstream: %+v", p2)
	}

	// 3. PrepareOAuth 支持 " Custom "
	prep, err := adapter.PrepareOAuth(ctx, "oauth-case", " Custom ", " SOCKS5 ", " 127.0.0.1 ", 19012)
	if err != nil || prep.FlowID == "" {
		t.Fatalf("PrepareOAuth with mixed-case custom mode failed: prep=%+v err=%v", prep, err)
	}
	_ = adapter.CancelOAuth(ctx, prep.FlowID)

	// 4. ListLocalSources 正确解码 snake_case 字段，ImportLocalSource 支持 " CUSTOM "
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	pl := base64.RawURLEncoding.EncodeToString([]byte(`{"email":"norm-local@example.com"}`))
	idTok := hdr + "." + pl + ".sig"
	if err := accountauth.WriteSandboxTokens(hostHome, &accountauth.SandboxTokenFile{
		Token: accountauth.SandboxOAuthToken{
			AccessToken:  "at-norm",
			TokenType:    "Bearer",
			RefreshToken: "1//rt-norm",
			Expiry:       time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		},
		AuthMethod: "consumer",
		IDToken:    idTok,
	}); err != nil {
		t.Fatal(err)
	}
	sources, err := adapter.ListLocalSources(ctx)
	if err != nil {
		t.Fatalf("ListLocalSources failed: %v", err)
	}
	var foundJetski bool
	for _, s := range sources {
		if s.SourceID == accountauth.LocalSourceJetski && s.Available && s.AccountEmail == "norm-local@example.com" {
			foundJetski = true
			break
		}
	}
	if !foundJetski {
		t.Fatalf("ListLocalSources failed to decode source_id/account_email, got %+v", sources)
	}
	locProf, err := adapter.ImportLocalSource(ctx, accountauth.LocalSourceJetski, "local-norm", " CUSTOM ", " HTTP ", " 127.0.0.1 ", 19013)
	if err != nil {
		t.Fatalf("ImportLocalSource with mixed-case custom mode failed: %v", err)
	}
	locSaved, err := launcher.GetProfile(cfgDir, locProf.ID)
	if err != nil || locSaved.UpstreamMode != launcher.UpstreamModeCustom || locSaved.CustomUpstream == nil || locSaved.CustomUpstream.Port != 19013 {
		t.Fatalf("ImportLocalSource did not preserve normalized custom_upstream: %+v err=%v", locSaved, err)
	}

	// 5. ImportTokensOrJSON 支持 " Custom "
	tokJSON, _ := json.Marshal(map[string]any{
		"token": map[string]any{
			"access_token":  "at-json-norm",
			"token_type":    "Bearer",
			"refresh_token": "1//rt-json-norm",
			"expiry":        time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		},
		"auth_method": "consumer",
		"id_token":    idTok,
	})
	tokRes, err := adapter.ImportTokensOrJSON(ctx, desktop.TokenImportRequest{
		AccountName:  "json-norm",
		RawInput:     string(tokJSON),
		UpstreamMode: " Custom ",
		CustomType:   " SOCKS5 ",
		CustomHost:   " 127.0.0.1 ",
		CustomPort:   19014,
		VerifyOnline: false,
	})
	if err != nil || tokRes.ImportedCount != 1 || len(tokRes.Profiles) != 1 {
		t.Fatalf("ImportTokensOrJSON with mixed-case custom mode failed: res=%+v err=%v", tokRes, err)
	}
	jsonSaved, err := launcher.GetProfile(cfgDir, tokRes.Profiles[0].ID)
	if err != nil || jsonSaved.UpstreamMode != launcher.UpstreamModeCustom || jsonSaved.CustomUpstream == nil || jsonSaved.CustomUpstream.Port != 19014 || jsonSaved.CustomUpstream.Type != "socks5" {
		t.Fatalf("ImportTokensOrJSON did not preserve normalized custom_upstream: %+v err=%v", jsonSaved, err)
	}
}

func TestDesktopAdapter_Tier5RepairEnvironmentAndAtomicUpdateAndSingleLockToggle(t *testing.T) {
	root := setupIsolatedCLIEnv(t)
	cfgDir := filepath.Join(root, "cfg")
	cfgPath := filepath.Join(cfgDir, config.ConfigFileName)
	cfg := config.DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	_ = config.Save(cfgPath, cfg)

	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gw: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = gw.Stop(ctx)
	})

	srv, err := webui.NewServer(webui.Options{
		ListenAddr: "127.0.0.1:0",
		ConfigDir:  cfgDir,
		ConfigPath: cfgPath,
		Token:      "adapter-t5-token",
		NoRegistry: true,
		Gateway:    gw,
		Config:     cfg,
	})
	if err != nil || srv.Start() != nil {
		t.Fatalf("start srv: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})

	// 1. ToggleGateway 与 WebUI 共享单锁状态同步
	if !srv.IsGatewayRunning() {
		t.Fatalf("expected gateway initially running")
	}
	rOff, _, err := srv.ToggleGateway(context.Background(), "toggle")
	if err != nil || rOff || srv.IsGatewayRunning() {
		t.Fatalf("ToggleGateway stop failed: rOff=%v running=%v err=%v", rOff, srv.IsGatewayRunning(), err)
	}
	rOn, _, err := srv.ToggleGateway(context.Background(), "toggle")
	if err != nil || !rOn || !srv.IsGatewayRunning() {
		t.Fatalf("ToggleGateway start failed: rOn=%v running=%v err=%v", rOn, srv.IsGatewayRunning(), err)
	}

	// 2. UpdateProfile 单次原子更新：失败不改名称也不部分写盘
	if _, err := launcher.CreateProfile(cfgDir, launcher.Profile{
		ID:   "p-atomic",
		Name: "OldAtomicName",
	}); err != nil {
		t.Fatal(err)
	}
	adapter := newDesktopAdapter(srv, cfgDir, cfgPath, true)
	if err := adapter.UpdateProfile(context.Background(), "p-atomic", "NewNameShouldRollback", "custom", "http", "127.0.0.1", 0); err == nil {
		t.Fatalf("expected invalid custom port 0 to fail")
	}
	afterFail, _ := launcher.GetProfile(cfgDir, "p-atomic")
	if afterFail.Name != "OldAtomicName" || afterFail.UpstreamMode != launcher.UpstreamModeGlobal {
		t.Fatalf("failed UpdateProfile mutated profile: %+v", afterFail)
	}
	if err := adapter.UpdateProfile(context.Background(), "p-atomic", "NewAtomicName", "custom", "socks5", "127.0.0.1", 19022); err != nil {
		t.Fatalf("valid UpdateProfile failed: %v", err)
	}
	afterOK, _ := launcher.GetProfile(cfgDir, "p-atomic")
	if afterOK.Name != "NewAtomicName" || afterOK.UpstreamMode != launcher.UpstreamModeCustom || afterOK.CustomUpstream.Port != 19022 {
		t.Fatalf("valid UpdateProfile mismatch: %+v", afterOK)
	}

	// 3. RepairEnvironment 走统一后端且在 EnsureCLIShim 失败时绝不吞错
	cliStub := filepath.Join(root, "bin", "agy.exe")
	if runtime.GOOS != "windows" {
		cliStub = filepath.Join(root, "bin", "agy")
	}
	_ = os.MkdirAll(filepath.Dir(cliStub), 0o755)
	_ = os.WriteFile(cliStub, []byte("stub"), 0o755)
	_ = adapter.SaveTargetOverride(context.Background(), "agy", cliStub)

	msg, err := adapter.RepairEnvironment(context.Background())
	if err != nil || msg == "" {
		t.Fatalf("RepairEnvironment valid failed: msg=%q err=%v", msg, err)
	}

	badHomeFile := filepath.Join(root, "home_as_file")
	_ = os.WriteFile(badHomeFile, []byte("x"), 0o644)
	t.Setenv("USERPROFILE", badHomeFile)
	t.Setenv("HOME", badHomeFile)
	if _, err := adapter.RepairEnvironment(context.Background()); err == nil {
		t.Fatalf("RepairEnvironment must propagate EnsureCLIShim error instead of swallowing it")
	}

	// 4. cmdCLI 子命令覆盖（缺子命令 exit 2 + --check-escape --json）
	var outBuf, errBuf bytes.Buffer
	if code := runApp([]string{"--config-dir", cfgDir, "--no-registry", "cli"}, &outBuf, &errBuf); code != 2 {
		t.Fatalf("cli without subcommand expected exit 2, got %d", code)
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := runApp([]string{"--config-dir", cfgDir, "--no-registry", "--json", "cli", "shim", "--check-escape"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("cli shim --check-escape failed: code=%d stderr=%s", code, errBuf.String())
	}
}

type orderedReadyStdout struct {
	mu               sync.Mutex
	buf              bytes.Buffer
	readyFile        string
	writeBeforeReady bool
	syncBeforeReady  bool
	synced           bool
	writtenCh        chan struct{}
	once             sync.Once
}

func (w *orderedReadyStdout) Write(p []byte) (int, error) {
	w.mu.Lock()
	_, readyStatErr := os.Stat(w.readyFile)
	if os.IsNotExist(readyStatErr) {
		w.writeBeforeReady = true
	}
	n, err := w.buf.Write(p)
	hasLine := strings.Contains(w.buf.String(), "\n")
	w.mu.Unlock()
	if hasLine {
		w.once.Do(func() { close(w.writtenCh) })
	}
	return n, err
}

func (w *orderedReadyStdout) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.synced = true
	if _, err := os.Stat(w.readyFile); os.IsNotExist(err) {
		w.syncBeforeReady = true
	}
	return nil
}

func (w *orderedReadyStdout) Snapshot() (text string, writeBefore, syncBefore, synced bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String(), w.writeBeforeReady, w.syncBeforeReady, w.synced
}

func TestServe_StdoutBeforeReadyFileOrder(t *testing.T) {
	root := setupIsolatedCLIEnv(t)
	cfgDir := filepath.Join(root, "cfg")
	readyFile := filepath.Join(root, "serve-ready.json")

	outW := &orderedReadyStdout{
		readyFile: readyFile,
		writtenCh: make(chan struct{}),
	}
	var errBuf bytes.Buffer
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- runApp([]string{
			"--config-dir", cfgDir,
			"--no-registry",
			"serve", "--headless",
			"--listen", "127.0.0.1:0",
			"--webui-addr", "127.0.0.1:0",
			"--ready-file", readyFile,
		}, outW, &errBuf)
	}()

	select {
	case <-outW.writtenCh:
	case code := <-doneCh:
		t.Fatalf("serve exited early with code=%d stderr=%s", code, errBuf.String())
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for serve stdout ready line")
	}

	// 等待 ready-file 落盘完成
	var ready serveReadyDTO
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(readyFile); err == nil && len(bytes.TrimSpace(raw)) > 0 {
			if json.Unmarshal(raw, &ready) == nil && ready.WebUIAddr != "" {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ready.WebUIAddr == "" || ready.ListenAddr == "" || ready.Token == "" {
		t.Fatalf("ready-file not populated: %+v", ready)
	}

	outText, writeBefore, syncBefore, synced := outW.Snapshot()
	if !writeBefore || !synced || !syncBefore {
		t.Fatalf("expected stdout write+sync strictly before ready-file creation, got writeBefore=%v synced=%v syncBefore=%v",
			writeBefore, synced, syncBefore)
	}
	firstLine, _, _ := strings.Cut(outText, "\n")
	var outReady serveReadyDTO
	if err := json.Unmarshal([]byte(firstLine), &outReady); err != nil {
		t.Fatalf("unmarshal stdout ready failed: %v raw=%q", err, firstLine)
	}
	if outReady.ListenAddr != ready.ListenAddr || outReady.WebUIAddr != ready.WebUIAddr || outReady.Token != ready.Token {
		t.Fatalf("stdout/ready-file mismatch: stdout=%+v file=%+v", outReady, ready)
	}

	req, _ := http.NewRequest(http.MethodPost, "http://"+ready.WebUIAddr+"/api/v1/shutdown", strings.NewReader("{}"))
	req.Header.Set("X-AGY-Token", ready.Token)
	req.Header.Set("Origin", "http://"+ready.WebUIAddr)
	hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("shutdown request failed: %v", err)
	}
	_ = resp.Body.Close()

	select {
	case code := <-doneCh:
		if code != 0 {
			t.Fatalf("serve exit=%d stderr=%s", code, errBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for serve shutdown")
	}
}

func startTestAuthHTTPProxy(t *testing.T, wantUser, wantPass string) (host string, port int, authedHits *int32) {
	t.Helper()
	var hits int32
	var mu sync.Mutex
	expectedCred := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen auth proxy: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Proxy-Authorization") != expectedCred {
				w.Header().Set("Proxy-Authenticate", `Basic realm="test"`)
				http.Error(w, "proxy auth required", http.StatusProxyAuthRequired)
				return
			}
			mu.Lock()
			hits++
			mu.Unlock()
			if r.Method == http.MethodConnect {
				dst, err := net.DialTimeout("tcp", r.Host, 3*time.Second)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				hj, ok := w.(http.Hijacker)
				if !ok {
					_ = dst.Close()
					http.Error(w, "hijack unsupported", http.StatusInternalServerError)
					return
				}
				clientConn, _, err := hj.Hijack()
				if err != nil {
					_ = dst.Close()
					return
				}
				_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() {
					_, _ = io.Copy(dst, clientConn)
					_ = dst.Close()
				}()
				go func() {
					_, _ = io.Copy(clientConn, dst)
					_ = clientConn.Close()
				}()
				return
			}
			outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			outReq.Header = r.Header.Clone()
			outReq.Header.Del("Proxy-Authorization")
			resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}).Do(outReq)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			for k, vs := range resp.Header {
				for _, v := range vs {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		}),
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	ta := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", ta.Port, &hits
}

func TestDesktopAdapter_02BReauthAndImportPreservesCustomUpstreamAuth(t *testing.T) {
	root := setupIsolatedCLIEnv(t)
	cfgDir := filepath.Join(root, "cfg")
	cfgPath := filepath.Join(cfgDir, config.ConfigFileName)
	hostHome := filepath.Join(root, "host_home")

	proxyHost, proxyPort, _ := startTestAuthHTTPProxy(t, "proxyuser", "proxypass123")
	var tokenRequests int
	var mu sync.Mutex
	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth":
			_, _ = io.WriteString(w, "ok")
		case "/token":
			mu.Lock()
			tokenRequests++
			n := tokenRequests
			mu.Unlock()
			hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
			pl := base64.RawURLEncoding.EncodeToString([]byte(`{"email":"reauth-auth@example.test","sub":"s1"}`))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "at-reauth-" + strconv.Itoa(n),
				"token_type":    "Bearer",
				"refresh_token": "1//rt-reauth-" + strconv.Itoa(n),
				"expires_in":    3600,
				"scope":         "openid https://www.googleapis.com/auth/aicode",
				"id_token":      hdr + "." + pl + ".sig",
			})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "reauth-auth@example.test"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOAuth.Close()

	cfg := config.DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil || gw.Start() != nil {
		t.Fatalf("start gw: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = gw.Stop(ctx)
	})

	srv, err := webui.NewServer(webui.Options{
		ListenAddr:  "127.0.0.1:0",
		ConfigDir:   cfgDir,
		ConfigPath:  cfgPath,
		Token:       "test-r5-2-token",
		NoRegistry:  true,
		Gateway:     gw,
		Config:      cfg,
		HostHome:    hostHome,
		OAuthClient: &accountauth.OAuthClientConfig{ClientID: "cid-r52", ClientSecret: "sec-r52"},
		OAuthEndpoints: accountauth.OAuthEndpoints{
			AuthURL:     mockOAuth.URL + "/auth",
			TokenURL:    mockOAuth.URL + "/token",
			UserInfoURL: mockOAuth.URL + "/userinfo",
		},
	})
	if err != nil || srv.Start() != nil {
		t.Fatalf("start srv: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})

	if _, err := launcher.CreateProfile(cfgDir, launcher.Profile{
		ID:           "p-auth-reauth",
		Name:         "带密码代理档案",
		UpstreamMode: launcher.UpstreamModeCustom,
		CustomUpstream: &config.UpstreamConfig{
			Type:     "http",
			Host:     proxyHost,
			Port:     proxyPort,
			Username: "proxyuser",
			Password: "proxypass123",
		},
	}); err != nil {
		t.Fatal(err)
	}

	adapter := newDesktopAdapter(srv, cfgDir, cfgPath, true)
	ctx := context.Background()

	assertAuthPreserved := func(stage string) {
		t.Helper()
		p, err := launcher.GetProfile(cfgDir, "p-auth-reauth")
		if err != nil {
			t.Fatalf("[%s] GetProfile failed: %v", stage, err)
		}
		if p.CustomUpstream == nil || p.CustomUpstream.Username != "proxyuser" || p.CustomUpstream.Password != "proxypass123" {
			t.Fatalf("[%s] custom_upstream credentials wiped! got=%+v", stage, p.CustomUpstream)
		}
		snap, err := adapter.LoadSnapshot(ctx)
		if err != nil {
			t.Fatalf("[%s] LoadSnapshot failed: %v", stage, err)
		}
		rawSnap, _ := json.Marshal(snap)
		if strings.Contains(string(rawSnap), "proxypass123") {
			t.Fatalf("[%s] plaintext proxy password leaked in desktop Snapshot", stage)
		}
	}

	// 1. PrepareOAuthForTarget 在线换票走带认证代理并完整保留凭据
	prep, err := adapter.PrepareOAuthForTarget(ctx, "p-auth-reauth", "带密码代理档案", "custom", "http", proxyHost, proxyPort)
	if err != nil || prep.FlowID == "" {
		t.Fatalf("PrepareOAuthForTarget failed: prep=%+v err=%v", prep, err)
	}
	parsedAuth, err := url.Parse(prep.AuthURL)
	if err != nil {
		t.Fatal(err)
	}
	cbURL := prep.RedirectURI + "?code=code-r52&state=" + url.QueryEscape(parsedAuth.Query().Get("state"))
	profOAuth, err := adapter.SubmitOAuthCallback(ctx, prep.FlowID, cbURL)
	if err != nil {
		t.Fatalf("SubmitOAuthCallback failed (likely 407 if password dropped): %v", err)
	}
	if profOAuth.ID != "p-auth-reauth" || !profOAuth.HasCredentials {
		t.Fatalf("unexpected OAuth callback profile: %+v", profOAuth)
	}
	assertAuthPreserved("oauth-reauth")

	// 2. ImportLocalSourceForTarget（写入已过期宿主 Token 强制触发经认证代理刷新）
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	pl := base64.RawURLEncoding.EncodeToString([]byte(`{"email":"local-auth@example.test","sub":"s2"}`))
	if err := accountauth.WriteSandboxTokens(hostHome, &accountauth.SandboxTokenFile{
		Token: accountauth.SandboxOAuthToken{
			AccessToken:  "",
			TokenType:    "Bearer",
			RefreshToken: "1//host-rt-r52",
			Expiry:       time.Now().Add(-1 * time.Hour).UTC().Format(time.RFC3339),
		},
		AuthMethod: "consumer",
		IDToken:    hdr + "." + pl + ".sig",
	}); err != nil {
		t.Fatal(err)
	}
	profLocal, err := adapter.ImportLocalSourceForTarget(ctx, "p-auth-reauth", accountauth.LocalSourceJetski, "带密码代理档案", "custom", "http", proxyHost, proxyPort)
	if err != nil {
		t.Fatalf("ImportLocalSourceForTarget failed (likely 407 if password dropped): %v", err)
	}
	if profLocal.ID != "p-auth-reauth" {
		t.Fatalf("unexpected local overwrite profile ID: %+v", profLocal)
	}
	assertAuthPreserved("local-import-overwrite")

	// 3. ImportTokensOrJSON（VerifyOnline=true 经认证代理在线验证）并完整保留凭据
	tokRes, err := adapter.ImportTokensOrJSON(ctx, desktop.TokenImportRequest{
		TargetProfileID: "p-auth-reauth",
		AccountName:     "带密码代理档案",
		RawInput:        "1//tok-online-r52",
		UpstreamMode:    "custom",
		CustomType:      "http",
		CustomHost:      proxyHost,
		CustomPort:      proxyPort,
		VerifyOnline:    true,
	})
	if err != nil || tokRes.ImportedCount != 1 || len(tokRes.Profiles) != 1 || tokRes.Profiles[0].ID != "p-auth-reauth" {
		t.Fatalf("ImportTokensOrJSON failed: res=%+v err=%v", tokRes, err)
	}
	assertAuthPreserved("token-import-overwrite")

	mu.Lock()
	gotTokens := tokenRequests
	mu.Unlock()
	if gotTokens < 3 {
		t.Fatalf("expected all 3 online auth flows to reach /token via authenticated custom proxy, got %d", gotTokens)
	}

	// 4. 若用户修改了代理端口，绝不错误回填旧代理账号密码
	tokChanged, err := adapter.ImportTokensOrJSON(ctx, desktop.TokenImportRequest{
		TargetProfileID: "p-auth-reauth",
		AccountName:     "带密码代理档案",
		RawInput:        `{"token":{"access_token":"at-off","token_type":"Bearer","refresh_token":"1//rt-off"},"id_token":"` + hdr + `.` + pl + `.sig"}`,
		UpstreamMode:    "custom",
		CustomType:      "http",
		CustomHost:      proxyHost,
		CustomPort:      proxyPort + 1,
		VerifyOnline:    false,
	})
	if err != nil || tokChanged.ImportedCount != 1 {
		t.Fatalf("ImportTokensOrJSON changed port failed: res=%+v err=%v", tokChanged, err)
	}
	pChanged, err := launcher.GetProfile(cfgDir, "p-auth-reauth")
	if err != nil {
		t.Fatal(err)
	}
	if pChanged.CustomUpstream == nil || pChanged.CustomUpstream.Port != proxyPort+1 {
		t.Fatalf("expected port updated to %d, got %+v", proxyPort+1, pChanged.CustomUpstream)
	}
	if pChanged.CustomUpstream.Username != "" || pChanged.CustomUpstream.Password != "" {
		t.Fatalf("old credentials leaked onto changed custom upstream endpoint: %+v", pChanged.CustomUpstream)
	}
}

func TestCLI_AndAdapter_ProfileUpdateAndDelete(t *testing.T) {
	root := setupIsolatedCLIEnv(t)
	cfgDir := filepath.Join(root, "cfg")
	cfgPath := filepath.Join(cfgDir, config.ConfigFileName)
	cfg := config.DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	// 1. CLI profile create -> update -> show -> delete
	var out, errBuf bytes.Buffer
	if code := runApp([]string{
		"--config-dir", cfgDir, "--no-registry", "--json",
		"profile", "create",
		"--id", "cli-edit",
		"--name", "初始CLI号",
		"--note", "note-1",
		"--upstream-mode", "custom",
		"--upstream-type", "http",
		"--upstream-host", "127.0.0.1",
		"--upstream-port", "18080",
		"--upstream-user", "u1",
		"--upstream-pass", "p1-secret",
		"--localization=true",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("profile create failed (%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	// 同端点仅改名、改备注与开关 -> 应保留原密码 p1-secret
	if code := runApp([]string{
		"--config-dir", cfgDir, "--no-registry", "--json",
		"profile", "update",
		"--id", "cli-edit",
		"--name", "已修改CLI号",
		"--note", "note-2",
		"--inherit-git-ssh=true",
		"--localization=false",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("profile update failed (%d): %s", code, errBuf.String())
	}
	profAfter, err := launcher.GetProfile(cfgDir, "cli-edit")
	if err != nil {
		t.Fatal(err)
	}
	if profAfter.Name != "已修改CLI号" || profAfter.Note != "note-2" || !profAfter.InheritGitSSH || profAfter.LocalizationEnabled {
		t.Fatalf("CLI update fields mismatch: %+v", profAfter)
	}
	if profAfter.CustomUpstream == nil || profAfter.CustomUpstream.Password != "p1-secret" {
		t.Fatalf("expected password preserved on unchanged endpoint in CLI update: %+v", profAfter.CustomUpstream)
	}

	// 换端口未传新密码 -> 绝不回填旧密码
	out.Reset()
	errBuf.Reset()
	if code := runApp([]string{
		"--config-dir", cfgDir, "--no-registry", "--json",
		"profile", "update",
		"--id", "cli-edit",
		"--upstream-port", "18081",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("profile update port failed (%d): %s", code, errBuf.String())
	}
	profPort, err := launcher.GetProfile(cfgDir, "cli-edit")
	if err != nil {
		t.Fatal(err)
	}
	if profPort.CustomUpstream == nil || profPort.CustomUpstream.Port != 18081 || profPort.CustomUpstream.Password != "" {
		t.Fatalf("expected old password cleared when CLI changed port: %+v", profPort.CustomUpstream)
	}

	// 2. 通过适配器 SaveProfileEdit 修改完整字段并删除
	gw, err := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	defer gw.Stop(context.Background())

	srv, err := webui.NewServer(webui.Options{
		ListenAddr: "127.0.0.1:0",
		ConfigDir:  cfgDir,
		ConfigPath: cfgPath,
		Token:      "test-edit-tok",
		NoRegistry: true,
		Gateway:    gw,
		Config:     cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop(context.Background())

	adapter := newDesktopAdapter(srv, cfgDir, cfgPath, true)
	if err := adapter.SaveProfileEdit(context.Background(), desktop.ProfileUpdateRequest{
		ProfileID:           "cli-edit",
		Name:                "适配器全字段修改",
		Note:                "adapter-note",
		UpstreamMode:        launcher.UpstreamModeCustom,
		CustomType:          "socks5",
		CustomHost:          "127.0.0.1",
		CustomPort:          18082,
		CustomUser:          "u2",
		CustomPass:          "p2-secret",
		InheritGitSSH:       false,
		LocalizationEnabled: true,
	}); err != nil {
		t.Fatalf("SaveProfileEdit failed: %v", err)
	}
	snap, err := adapter.LoadSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Profiles) != 1 || !snap.Profiles[0].CustomUpstreamPassSet || snap.Profiles[0].CustomUpstreamUser != "u2" ||
		snap.Profiles[0].Note != "adapter-note" || !snap.Profiles[0].LocalizationEnabled {
		t.Fatalf("LoadSnapshot DTO mismatch after SaveProfileEdit: %+v", snap.Profiles)
	}

	// ClearPassword 清空密码
	if err := adapter.SaveProfileEdit(context.Background(), desktop.ProfileUpdateRequest{
		ProfileID:           "cli-edit",
		Name:                "适配器清空密码",
		Note:                "adapter-note",
		UpstreamMode:        launcher.UpstreamModeCustom,
		CustomType:          "socks5",
		CustomHost:          "127.0.0.1",
		CustomPort:          18082,
		CustomUser:          "u2",
		ClearPassword:       true,
		InheritGitSSH:       false,
		LocalizationEnabled: true,
	}); err != nil {
		t.Fatalf("SaveProfileEdit clear password failed: %v", err)
	}
	profClr, err := launcher.GetProfile(cfgDir, "cli-edit")
	if err != nil {
		t.Fatal(err)
	}
	if profClr.CustomUpstream == nil || profClr.CustomUpstream.Password != "" {
		t.Fatalf("expected password cleared via ClearPassword, got %+v", profClr.CustomUpstream)
	}

	if err := adapter.DeleteProfile(context.Background(), "cli-edit"); err != nil {
		t.Fatalf("DeleteProfile failed: %v", err)
	}
	if _, err := launcher.GetProfile(cfgDir, "cli-edit"); !errors.Is(err, launcher.ErrProfileNotFound) {
		t.Fatalf("expected profile deleted, got err=%v", err)
	}
}

func TestVersionCommand(t *testing.T) {
	origVer, origCommit, origDate := version, commit, buildDate
	version, commit, buildDate = "v0.1.0", "abc1234", "2026-12-02T00:00:00Z"
	defer func() {
		version, commit, buildDate = origVer, origCommit, origDate
	}()

	for _, arg := range []string{"version", "--version", "-v"} {
		var out, errBuf strings.Builder
		code := runApp([]string{arg}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("%s exit=%d stderr=%s", arg, code, errBuf.String())
		}
		if !strings.Contains(out.String(), "AGY-Proxy v0.1.0 (commit abc1234, built 2026-12-02T00:00:00Z)") {
			t.Fatalf("%s unexpected output: %q", arg, out.String())
		}
	}

	var jsonOut, jsonErr strings.Builder
	if code := runApp([]string{"--json", "version"}, &jsonOut, &jsonErr); code != 0 {
		t.Fatalf("--json version exit=%d stderr=%s", code, jsonErr.String())
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(jsonOut.String()), &payload); err != nil {
		t.Fatalf("invalid json output %q: %v", jsonOut.String(), err)
	}
	if payload["version"] != "v0.1.0" || payload["commit"] != "abc1234" || payload["build_date"] != "2026-12-02T00:00:00Z" {
		t.Fatalf("unexpected version json: %+v", payload)
	}
}
