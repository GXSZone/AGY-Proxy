package detector

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"unicode/utf16"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

func TestVersionExtraction_AsarProductAgyAndPE(t *testing.T) {
	dir := t.TempDir()

	// 1. Desktop: 根目录 version 文件 ("44.9.1") 与 app.asar package.json ("2.36.0") 共存，严禁误读 version 文件
	deskDir := filepath.Join(dir, "desktop")
	if err := os.MkdirAll(filepath.Join(deskDir, "resources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deskDir, "version"), []byte("44.9.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deskExe := filepath.Join(deskDir, "Antigravity.exe")
	if err := os.WriteFile(deskExe, []byte("MZ-not-real-pe"), 0o600); err != nil {
		t.Fatal(err)
	}
	asarPath := filepath.Join(deskDir, "resources", "app.asar")
	if err := os.WriteFile(asarPath, buildTestAsar(`{"name":"antigravity","version":"2.36.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resolveVersionForDesktop(deskExe, deskDir, ""); got != "2.36.0" {
		t.Fatalf("expected 2.36.0 from app.asar (ignoring root version 44.9.1), got %q", got)
	}

	// 2. IDE: product.json ideVersion
	prodPath := filepath.Join(dir, "product.json")
	if err := os.WriteFile(prodPath, []byte(`{"nameShort":"Antigravity","ideVersion":"2.8.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readProductJSONVersion(prodPath); err != nil || got != "2.8.0" {
		t.Fatalf("readProductJSONVersion got %q err=%v", got, err)
	}

	// 3. CLI: agy.version.json
	agyVerPath := filepath.Join(dir, "agy.version.json")
	if err := os.WriteFile(agyVerPath, []byte(`{"version":"1.5.21","size":123}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readAgyVersionJSON(agyVerPath); err != nil || got != "1.5.21" {
		t.Fatalf("readAgyVersionJSON got %q err=%v", got, err)
	}

	// 4. VS_VERSIONINFO 解析（合成合法 StringFileInfo + VS_FIXEDFILEINFO 二进制块）
	vsBytes := buildTestVSVersionInfo("2.36.0", "2.36.0.0")
	if got, err := parseVSVersionInfo(vsBytes); err != nil || got != "2.36.0" {
		t.Fatalf("parseVSVersionInfo got %q err=%v", got, err)
	}
}

func TestDetectAll_JSONSnakeCaseTags(t *testing.T) {
	st := TargetStatus{
		ID:             TargetDesktop,
		DisplayName:    "Antigravity",
		Installed:      true,
		InstallDir:     `C:\fake\dir`,
		ExecutablePath: `C:\fake\dir\Antigravity.exe`,
		Version:        "2.36.0",
		Running:        true,
		MainPIDs:       []int{100},
		Processes: []ProcessInfo{
			{
				PID:         100,
				PPID:        1,
				Name:        "Antigravity.exe",
				Role:        "main",
				ExePath:     `C:\fake\dir\Antigravity.exe`,
				CommandLine: `"Antigravity.exe"`,
			},
		},
		ProxyEnvActive:      true,
		Notes:               []string{"note"},
		ThirdPartyArtifacts: []string{"version.dll"},
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{
		"id", "display_name", "installed", "install_dir", "executable_path",
		"version", "running", "main_pids", "processes", "proxy_env_active",
		"notes", "third_party_artifacts",
	} {
		if _, ok := m[k]; !ok {
			t.Fatalf("missing snake_case field %q in %s", k, string(raw))
		}
	}
}

func TestProcessTreeClassification_All8RolesAndProxyExemption(t *testing.T) {
	deskExe := `C:\Sandbox\antigravity\Antigravity.exe`
	ideExe := `C:\Sandbox\ide\Antigravity IDE.exe`
	cliExe := `C:\Sandbox\cli\agy.exe`

	results := []TargetStatus{
		{ID: TargetDesktop, DisplayName: "Antigravity", Installed: true, InstallDir: `C:\Sandbox\antigravity`, ExecutablePath: deskExe},
		{ID: TargetIDE, DisplayName: "Antigravity IDE", Installed: true, InstallDir: `C:\Sandbox\ide`, ExecutablePath: ideExe},
		{ID: TargetCLI, DisplayName: "Antigravity CLI (agy)", Installed: true, InstallDir: `C:\Sandbox\cli`, ExecutablePath: cliExe},
	}

	proxyEnv := map[string]string{"HTTPS_PROXY": "http://127.0.0.1:17890", "NO_PROXY": "localhost"}
	procs := []rawProc{
		// Desktop tree
		{PID: 100, PPID: 1, Name: "Antigravity.exe", ExePath: deskExe, CommandLine: `"` + deskExe + `"`, Env: proxyEnv, CreationTime: 1000},
		// Sandbox renderer 仅 6 个变量、无代理变量：必须归类为 renderer 且被 ProxyEnvActive 豁免！
		{PID: 101, PPID: 100, Name: "Antigravity.exe", ExePath: deskExe, CommandLine: `"` + deskExe + `" --type=renderer`, Env: map[string]string{"SYSTEMROOT": `C:\Windows`}, CreationTime: 1010},
		{PID: 102, PPID: 100, Name: "language_server.exe", ExePath: `C:\Sandbox\antigravity\resources\bin\language_server.exe`, CommandLine: `language_server.exe --standalone`, Env: proxyEnv, CreationTime: 1020},
		// ELECTRON_RUN_AS_NODE=1 sidecar：必须归类为 node 且绝不能进入 MainPIDs！
		{PID: 103, PPID: 102, Name: "Antigravity.exe", ExePath: deskExe, CommandLine: `"` + deskExe + `" --import=file:///sidecar_sdk/register_loader.js`, Env: map[string]string{"ELECTRON_RUN_AS_NODE": "1", "HTTPS_PROXY": "http://127.0.0.1:17890"}, CreationTime: 1030},
		{PID: 104, PPID: 100, Name: "Antigravity.exe", ExePath: deskExe, CommandLine: `"` + deskExe + `" --type=gpu-process`, Env: proxyEnv, CreationTime: 1040},
		// PID 复用防护：CreationTime < 父进程 CreationTime 的进程不可挂载
		{PID: 105, PPID: 100, Name: "unrelated.exe", ExePath: `C:\Other\unrelated.exe`, CommandLine: "unrelated.exe", CreationTime: 500},
		// 孤儿 language_server（PPID 不存在但路径在 Desktop InstallDir 内）
		{PID: 106, PPID: 99999, Name: "language_server_windows_x64.exe", ExePath: `C:\Sandbox\antigravity\resources\bin\language_server_windows_x64.exe`, CommandLine: "--override_ide_name antigravity", Env: proxyEnv, CreationTime: 1050},

		// IDE tree（含 NodeService -> agy.exe --hub、acp、harness）
		{PID: 200, PPID: 1, Name: "Antigravity IDE.exe", ExePath: ideExe, CommandLine: `"` + ideExe + `"`, Env: proxyEnv, CreationTime: 2000},
		{PID: 201, PPID: 200, Name: "Antigravity IDE.exe", ExePath: ideExe, CommandLine: `"` + ideExe + `" --type=utility --utility-sub-type=node.mojom.NodeService`, Env: proxyEnv, CreationTime: 2010},
		{PID: 202, PPID: 201, Name: "agy.exe", ExePath: cliExe, CommandLine: `"` + cliExe + `" --hub --hub-port=12345`, Env: proxyEnv, CreationTime: 2020},
		{PID: 203, PPID: 200, Name: "agy_acp_server.exe", ExePath: `C:\Sandbox\ide\agy_acp_server.exe`, CommandLine: "agy_acp_server.exe", Env: proxyEnv, CreationTime: 2030},
		{PID: 204, PPID: 200, Name: "localharness_external.exe", ExePath: `C:\Sandbox\ide\localharness_external.exe`, CommandLine: "localharness_external.exe", Env: proxyEnv, CreationTime: 2040},

		// 独立 CLI tree（带子进程 agy.exe helper 与 NO_PROXY=* 阻断检验）
		{PID: 300, PPID: 1, Name: "agy.exe", ExePath: cliExe, CommandLine: `"` + cliExe + `" chat`, Env: map[string]string{"HTTPS_PROXY": "http://127.0.0.1:17890", "NO_PROXY": "*"}, CreationTime: 3000},
		{PID: 301, PPID: 300, Name: "agy.exe", ExePath: cliExe, CommandLine: `"` + cliExe + `" --worker`, Env: map[string]string{"HTTPS_PROXY": "http://127.0.0.1:17890"}, CreationTime: 3010},
	}

	snap := buildProcSnapshot(procs)
	attachAndClassifyProcesses(results, config.DefaultConfig(), true, snap, nil)

	// 验证 Desktop
	desk := results[0]
	if !reflect.DeepEqual(desk.MainPIDs, []int{100}) {
		t.Fatalf("desktop MainPIDs got %v, want [100]", desk.MainPIDs)
	}
	if !desk.Running || !desk.ProxyEnvActive {
		t.Fatalf("desktop Running=%v ProxyEnvActive=%v, expected both true (renderer must be exempted)", desk.Running, desk.ProxyEnvActive)
	}
	deskRoles := roleMap(desk.Processes)
	if deskRoles[101] != "renderer" || deskRoles[102] != "language_server" || deskRoles[103] != "node" || deskRoles[104] != "helper" || deskRoles[106] != "language_server" {
		t.Fatalf("unexpected desktop roles: %v", deskRoles)
	}
	if _, leaked := deskRoles[105]; leaked {
		t.Fatalf("PID reuse guard failed: unrelated PID 105 attached to desktop")
	}

	// 验证 IDE（agy.exe --hub 归入 IDE，不归入 CLI）
	ide := results[1]
	if !reflect.DeepEqual(ide.MainPIDs, []int{200}) {
		t.Fatalf("IDE MainPIDs got %v, want [200]", ide.MainPIDs)
	}
	if !ide.ProxyEnvActive {
		t.Fatalf("expected IDE ProxyEnvActive=true, notes=%v", ide.Notes)
	}
	ideRoles := roleMap(ide.Processes)
	if ideRoles[201] != "node" || ideRoles[202] != "hub" || ideRoles[203] != "acp" || ideRoles[204] != "harness" {
		t.Fatalf("unexpected IDE roles: %v", ideRoles)
	}

	// 验证 CLI（PID 300 为 main，301 为 helper，NO_PROXY=* 导致 ProxyEnvActive=false）
	cli := results[2]
	if !reflect.DeepEqual(cli.MainPIDs, []int{300}) {
		t.Fatalf("CLI MainPIDs got %v, want [300] (must exclude hub 202 and child 301)", cli.MainPIDs)
	}
	cliRoles := roleMap(cli.Processes)
	if cliRoles[300] != "main" || cliRoles[301] != "helper" {
		t.Fatalf("unexpected CLI roles: %v", cliRoles)
	}
	if cli.ProxyEnvActive {
		t.Fatalf("expected CLI ProxyEnvActive=false when NO_PROXY=* is set")
	}
}

func TestBoundaryHardening_RelativeOverrideMalformedLnkAndCaseInsensitiveEnv(t *testing.T) {
	// 1. targetOverride 相对路径应转为绝对路径
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()
	absExe := filepath.Join(tmpDir, "agy.exe")
	relExe, relErr := filepath.Rel(wd, absExe)
	if relErr == nil && !filepath.IsAbs(relExe) {
		cfg := config.DefaultConfig()
		cfg.TargetOverrides[string(TargetCLI)] = relExe
		gotOverride, ok := targetOverride(cfg, TargetCLI)
		if !ok || !filepath.IsAbs(gotOverride) || !sameComparablePath(gotOverride, absExe) {
			t.Fatalf("targetOverride(%q) got (%q, %v), want absolute %q", relExe, gotOverride, ok, absExe)
		}
	} else {
		cfg := config.DefaultConfig()
		cfg.TargetOverrides[string(TargetCLI)] = filepath.Join("rel_dir", "agy.exe")
		gotOverride, ok := targetOverride(cfg, TargetCLI)
		if !ok || !filepath.IsAbs(gotOverride) {
			t.Fatalf("targetOverride relative path did not resolve to absolute: (%q, %v)", gotOverride, ok)
		}
	}

	// 2. LinkInfo 偏移为 0 或小于 headerSize 的畸形 .lnk 绝不可从 block[0] 误读字节
	malformedLnk := make([]byte, lnkHeaderSize+0x24+4)
	binary.LittleEndian.PutUint32(malformedLnk[0:4], lnkHeaderSize)
	copy(malformedLnk[4:20], lnkCLSID[:])
	binary.LittleEndian.PutUint32(malformedLnk[0x14:0x18], lnkFlagHasLinkInfo)
	li := malformedLnk[lnkHeaderSize:]
	binary.LittleEndian.PutUint32(li[0:4], 0x24) // LinkInfoSize
	binary.LittleEndian.PutUint32(li[4:8], 0x24) // LinkInfoHeaderSize
	binary.LittleEndian.PutUint32(li[8:12], lnkInfoVolLocalBase)
	binary.LittleEndian.PutUint32(li[32:36], 16)
	if target, err := parseLnkBytes(filepath.Join(tmpDir, "bad_offset.lnk"), malformedLnk); err == nil || target != "" {
		t.Fatalf("expected error for LinkInfo with zero/in-header offsets, got target=%q err=%v", target, err)
	}

	// 3. checkProcessProxyActive 大小写无关环境变量查找
	if active, _ := checkProcessProxyActive(&rawProc{
		Env: map[string]string{"https_proxy": "http://127.0.0.1:17890"},
	}, "main"); !active {
		t.Fatalf("expected lowercase https_proxy to be recognized as active")
	}
	if active, _ := checkProcessProxyActive(&rawProc{
		Env: map[string]string{"All_Proxy": "socks5://127.0.0.1:17890", "No_Proxy": "*"},
	}, "main"); active {
		t.Fatalf("expected mixed-case No_Proxy=* to disable proxy active flag")
	}
}

func TestProcessTreeClassification_OrphanNonMainElectronProcesses(t *testing.T) {
	deskExe := `C:\Sandbox\antigravity\Antigravity.exe`
	ideExe := `C:\Sandbox\ide\Antigravity IDE.exe`
	cliExe := `C:\Sandbox\cli\agy.exe`
	decoyExe := `C:\Sandbox\extra\AntigravityHelperFake.exe`

	results := []TargetStatus{
		{ID: TargetDesktop, DisplayName: "Antigravity", Installed: true, InstallDir: `C:\Sandbox\antigravity`, ExecutablePath: deskExe},
		{ID: TargetIDE, DisplayName: "Antigravity IDE", Installed: true, InstallDir: `C:\Sandbox\ide`, ExecutablePath: ideExe},
		{ID: TargetCLI, DisplayName: "Antigravity CLI (agy)", Installed: true, InstallDir: `C:\Sandbox\cli`, ExecutablePath: cliExe},
	}

	proxyEnv := map[string]string{"HTTPS_PROXY": "http://127.0.0.1:17890"}
	procs := []rawProc{
		{PID: 401, PPID: 99999, Name: "Antigravity.exe", ExePath: deskExe, CommandLine: `"` + deskExe + `" --type=renderer`, Env: map[string]string{"SYSTEMROOT": `C:\Windows`}, CreationTime: 1000},
		{PID: 501, PPID: 88888, Name: "Antigravity IDE.exe", ExePath: ideExe, CommandLine: `"` + ideExe + `" --type=utility --utility-sub-type=node.mojom.NodeService`, Env: proxyEnv, CreationTime: 2000},
		{PID: 502, PPID: 501, Name: "agy.exe", ExePath: cliExe, CommandLine: `"` + cliExe + `" --hub --hub-port=23456`, Env: proxyEnv, CreationTime: 2010},
		{PID: 601, PPID: 1, Name: "AntigravityHelperFake.exe", ExePath: decoyExe, CommandLine: `"` + decoyExe + `" --type=renderer`, Env: proxyEnv, CreationTime: 3000},
	}

	snap := buildProcSnapshot(procs)
	attachAndClassifyProcesses(results, config.DefaultConfig(), true, snap, nil)

	desk := results[0]
	if len(desk.MainPIDs) != 0 {
		t.Fatalf("orphan renderer must not appear in MainPIDs, got %v", desk.MainPIDs)
	}
	if !desk.Running {
		t.Fatalf("expected desktop Running=true when orphan renderer is alive")
	}
	if desk.ProxyEnvActive {
		t.Fatalf("expected desktop ProxyEnvActive=false when only exempted renderer is alive")
	}
	deskRoles := roleMap(desk.Processes)
	if deskRoles[401] != "renderer" {
		t.Fatalf("expected orphan PID 401 role=renderer, got %v", deskRoles)
	}
	if len(desk.Notes) == 0 {
		t.Fatalf("expected non-empty Notes for orphan renderer")
	}

	ide := results[1]
	if len(ide.MainPIDs) != 0 {
		t.Fatalf("orphan IDE utility must not appear in MainPIDs, got %v", ide.MainPIDs)
	}
	if !ide.Running {
		t.Fatalf("expected IDE Running=true when orphan utility+hub are alive")
	}
	ideRoles := roleMap(ide.Processes)
	if ideRoles[501] != "node" || ideRoles[502] != "hub" {
		t.Fatalf("unexpected orphan IDE roles: %v", ideRoles)
	}

	cli := results[2]
	if cli.Running || len(cli.Processes) != 0 {
		t.Fatalf("expected CLI not running (hub belongs to IDE, decoy ignored), got %+v", cli)
	}
	for _, st := range results {
		for _, p := range st.Processes {
			if p.PID == 601 {
				t.Fatalf("decoy PID 601 falsely matched target %s", st.ID)
			}
		}
	}
}

func roleMap(procs []ProcessInfo) map[int]string {
	m := make(map[int]string, len(procs))
	for _, p := range procs {
		m[p.PID] = p.Role
	}
	return m
}

func mustWriteFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

type lnkSpec struct {
	flags        uint32
	linkInfoBase string
	linkInfoSuf  string
	relPath      string
	workingDir   string
	envTarget    string
}

func buildTestLnk(spec lnkSpec) []byte {
	var buf []byte
	hdr := make([]byte, lnkHeaderSize)
	binary.LittleEndian.PutUint32(hdr[0:4], lnkHeaderSize)
	copy(hdr[4:20], lnkCLSID[:])
	binary.LittleEndian.PutUint32(hdr[0x14:0x18], spec.flags)
	buf = append(buf, hdr...)

	if spec.flags&lnkFlagHasLinkInfo != 0 {
		baseU := encodeUTF16Null(spec.linkInfoBase)
		sufU := encodeUTF16Null(spec.linkInfoSuf)
		baseA := append([]byte(spec.linkInfoBase), 0)
		sufA := append([]byte(spec.linkInfoSuf), 0)
		hdrSize := 0x24
		liHdr := make([]byte, hdrSize)
		off := hdrSize
		baseAOff := off
		off += len(baseA)
		sufAOff := off
		off += len(sufA)
		baseUOff := off
		off += len(baseU)
		sufUOff := off
		off += len(sufU)

		binary.LittleEndian.PutUint32(liHdr[0:4], uint32(off))
		binary.LittleEndian.PutUint32(liHdr[4:8], uint32(hdrSize))
		binary.LittleEndian.PutUint32(liHdr[8:12], lnkInfoVolLocalBase)
		binary.LittleEndian.PutUint32(liHdr[16:20], uint32(baseAOff))
		binary.LittleEndian.PutUint32(liHdr[24:28], uint32(sufAOff))
		binary.LittleEndian.PutUint32(liHdr[28:32], uint32(baseUOff))
		binary.LittleEndian.PutUint32(liHdr[32:36], uint32(sufUOff))

		buf = append(buf, liHdr...)
		buf = append(buf, baseA...)
		buf = append(buf, sufA...)
		buf = append(buf, baseU...)
		buf = append(buf, sufU...)
	}

	writeStrData := func(s string) {
		runes := utf16.Encode([]rune(s))
		var cnt [2]byte
		binary.LittleEndian.PutUint16(cnt[:], uint16(len(runes)))
		buf = append(buf, cnt[:]...)
		for _, r := range runes {
			var b [2]byte
			binary.LittleEndian.PutUint16(b[:], r)
			buf = append(buf, b[:]...)
		}
	}
	if spec.flags&lnkFlagHasRelPath != 0 {
		writeStrData(spec.relPath)
	}
	if spec.flags&lnkFlagHasWorkingDir != 0 {
		writeStrData(spec.workingDir)
	}

	if spec.envTarget != "" {
		block := make([]byte, 788)
		binary.LittleEndian.PutUint32(block[0:4], 788)
		binary.LittleEndian.PutUint32(block[4:8], lnkExtraEnvDataSig)
		copy(block[8:268], []byte(spec.envTarget))
		copy(block[268:788], encodeUTF16Null(spec.envTarget))
		buf = append(buf, block...)
	}
	buf = append(buf, 0, 0, 0, 0)
	return buf
}

func encodeUTF16Null(s string) []byte {
	runes := utf16.Encode([]rune(s))
	out := make([]byte, len(runes)*2+2)
	for i, r := range runes {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], r)
	}
	return out
}

func buildTestAsar(pkgJSON string) []byte {
	hdrJSON := []byte(`{"files":{"package.json":{"size":` + jsonInt(len(pkgJSON)) + `,"offset":"0"}}}`)
	aligned := (len(hdrJSON) + 3) &^ 3
	headerPickleSize := uint32(8 + aligned)

	var out []byte
	var prefix [16]byte
	binary.LittleEndian.PutUint32(prefix[0:4], 4)
	binary.LittleEndian.PutUint32(prefix[4:8], headerPickleSize)
	binary.LittleEndian.PutUint32(prefix[8:12], uint32(aligned+4))
	binary.LittleEndian.PutUint32(prefix[12:16], uint32(len(hdrJSON)))
	out = append(out, prefix[:]...)
	out = append(out, hdrJSON...)
	for len(out) < int(8+headerPickleSize) {
		out = append(out, 0)
	}
	out = append(out, []byte(pkgJSON)...)
	return out
}

func jsonInt(v int) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func buildTestVSVersionInfo(prodVer, fileVer string) []byte {
	strNode := func(key, val string) []byte {
		keyB := encodeUTF16Null(key)
		valB := encodeUTF16Null(val)
		valLenWords := len(valB) / 2
		valOff := align4(6 + len(keyB))
		total := align4(valOff + len(valB))
		b := make([]byte, total)
		binary.LittleEndian.PutUint16(b[0:2], uint16(total))
		binary.LittleEndian.PutUint16(b[2:4], uint16(valLenWords))
		binary.LittleEndian.PutUint16(b[4:6], 1)
		copy(b[6:], keyB)
		copy(b[valOff:], valB)
		return b
	}

	wrapParent := func(key string, val []byte, valType uint16, children ...[]byte) []byte {
		keyB := encodeUTF16Null(key)
		valOff := align4(6 + len(keyB))
		childOff := align4(valOff + len(val))
		var childBuf []byte
		for _, c := range children {
			childBuf = append(childBuf, c...)
		}
		total := childOff + len(childBuf)
		b := make([]byte, total)
		binary.LittleEndian.PutUint16(b[0:2], uint16(total))
		binary.LittleEndian.PutUint16(b[2:4], uint16(len(val)))
		binary.LittleEndian.PutUint16(b[4:6], valType)
		copy(b[6:], keyB)
		copy(b[valOff:], val)
		copy(b[childOff:], childBuf)
		return b
	}

	fixed := make([]byte, 52)
	binary.LittleEndian.PutUint32(fixed[0:4], vsFixedFileInfoSig)
	binary.LittleEndian.PutUint32(fixed[16:20], (2<<16)|36)
	binary.LittleEndian.PutUint32(fixed[20:24], 0)

	pv := strNode("ProductVersion", prodVer)
	fv := strNode("FileVersion", fileVer)
	langTable := wrapParent("040904b0", nil, 1, pv, fv)
	sfi := wrapParent("StringFileInfo", nil, 1, langTable)
	return wrapParent("VS_VERSION_INFO", fixed, 0, sfi)
}
