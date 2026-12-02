//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"
)

// --- 1. 严格对齐 PROJECT.md & cases/handoff.md §3 的 snake_case 黑盒接收 DTO ---

type ConfigDTO struct {
	ListenAddr      string            `json:"listen_addr"`
	Upstream        UpstreamDTO       `json:"upstream"`
	TargetOverrides map[string]string `json:"target_overrides"`
	Localization    LocalizationDTO   `json:"localization"`
	BypassHosts     []string          `json:"bypass_hosts"`
}

type UpstreamDTO struct {
	Type        string `json:"type"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	Password    string `json:"password,omitempty"`
	PasswordSet bool   `json:"password_set"`
}

type LocalizationDTO struct {
	DesktopCDPPort       int    `json:"desktop_cdp_port"`
	AutoAttachDesktopCDP bool   `json:"auto_attach_desktop_cdp"`
	ManageIDELocale      bool   `json:"manage_ide_locale"`
	CustomDictPath       string `json:"custom_dict_path"`
}

type DetectResponseDTO struct {
	Targets []TargetStatusDTO `json:"targets"`
}

type TargetStatusDTO struct {
	ID                  string           `json:"id"`
	DisplayName         string           `json:"display_name"`
	Installed           bool             `json:"installed"`
	InstallDir          string           `json:"install_dir"`
	ExecutablePath      string           `json:"executable_path"`
	ExtraPaths          []string         `json:"extra_paths"`
	Version             string           `json:"version"`
	Running             bool             `json:"running"`
	MainPIDs            []int            `json:"main_pids"`
	Processes           []ProcessInfoDTO `json:"processes"`
	ProxyEnvActive      bool             `json:"proxy_env_active"`
	ThirdPartyArtifacts []string         `json:"third_party_artifacts"`
	Notes               []string         `json:"notes"`
}

type ProcessInfoDTO struct {
	PID         int    `json:"pid"`
	PPID        int    `json:"ppid"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	ExePath     string `json:"exe_path"`
	CommandLine string `json:"command_line"`
}

type SnapshotResponseDTO struct {
	CapturedAt string               `json:"captured_at"`
	Snapshots  []SnapshotSummaryDTO `json:"snapshots"`
}

type SnapshotSummaryDTO struct {
	TargetID        string `json:"target_id"`
	RootDir         string `json:"root_dir"`
	FileCount       int    `json:"file_count"`
	CoreBinaryCount int    `json:"core_binary_count"`
}

type VerifyResponseDTO struct {
	AllIntact bool            `json:"all_intact"`
	Reports   []DiffReportDTO `json:"reports"`
}

type DiffReportDTO struct {
	TargetID           string   `json:"target_id"`
	IntactInstallDir   bool     `json:"intact_install_dir"`
	IntactCoreBinaries bool     `json:"intact_core_binaries"`
	Modified           []string `json:"modified"`
	Added              []string `json:"added"`
	Removed            []string `json:"removed"`
}

type ServeReadyDTO struct {
	ListenAddr string `json:"listen_addr"`
	WebUIAddr  string `json:"webui_addr"`
	Token      string `json:"token"`
	PID        int    `json:"pid"`
}

type DiagReportDTO struct {
	Timestamp           string                 `json:"timestamp"`
	OverallStatus       string                 `json:"overall_status"`
	Checks              []DiagCheckDTO         `json:"checks"`
	DiscoveredUpstreams []UpstreamCandidateDTO `json:"discovered_upstreams"`
}

type DiagCheckDTO struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	LatencyMs  int64  `json:"latency_ms"`
	Detail     string `json:"detail"`
	Suggestion string `json:"suggestion"`
}

type UpstreamCandidateDTO struct {
	Type      string `json:"type"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Source    string `json:"source"`
	Reachable bool   `json:"reachable"`
}

type ProxyStatsDTO struct {
	ActiveConns  int64 `json:"active_conns"`
	TotalConns   int64 `json:"total_conns"`
	SuccessConns int64 `json:"success_conns"`
	FailedConns  int64 `json:"failed_conns"`
	BytesSent    int64 `json:"bytes_sent"`
	BytesRecv    int64 `json:"bytes_recv"`
}

type ProxyLogEntryDTO struct {
	Timestamp  string `json:"timestamp"`
	Protocol   string `json:"protocol"`
	TargetHost string `json:"target_host"`
	Status     string `json:"status"`
	Error      string `json:"error"`
	BytesTx    int64  `json:"bytes_tx"`
	BytesRx    int64  `json:"bytes_rx"`
}

type LaunchResultDTO struct {
	TargetID             string   `json:"target_id"`
	PID                  int      `json:"pid"`
	Executable           string   `json:"executable"`
	ProxyAddr            string   `json:"proxy_addr"`
	InjectedEnvKeys      []string `json:"injected_env_keys"`
	Args                 []string `json:"args"`
	SystemProxyUntouched bool     `json:"system_proxy_untouched"`
	ProfileID            string   `json:"profile_id,omitempty"`
	ListenAddr           string   `json:"listen_addr,omitempty"`
}

type IDESyncProxyDTO struct {
	SettingsPath     string `json:"settings_path"`
	BackupPath       string `json:"backup_path"`
	HTTPProxy        string `json:"http_proxy"`
	HTTPProxySupport string `json:"http_proxy_support"`
	Restored         bool   `json:"restored"`
}

type CLIShimDTO struct {
	ShimPath         string           `json:"shim_path"`
	TargetExe        string           `json:"target_exe"`
	ProxyAddr        string           `json:"proxy_addr"`
	EscapedProcesses []ProcessInfoDTO `json:"escaped_processes"`
}

type I18nActionDTO struct {
	TargetID            string `json:"target_id"`
	Applied             bool   `json:"applied"`
	Mode                string `json:"mode"`
	InstallDirUntouched bool   `json:"install_dir_untouched"`
	Detail              string `json:"detail"`
}

type I18nBoundariesResponseDTO struct {
	Targets []BoundaryReportDTO `json:"targets"`
}

type BoundaryReportDTO struct {
	TargetID          string   `json:"target_id"`
	Mechanism         string   `json:"mechanism"`
	ModificationLevel string   `json:"modification_level"`
	SupportedScope    []string `json:"supported_scope"`
	UnsupportedScope  []string `json:"unsupported_scope"`
	TechnicalBasis    string   `json:"technical_basis"`
}

type ProfileDTO struct {
	ID                  string       `json:"id"`
	Name                string       `json:"name"`
	Note                string       `json:"note"`
	UpstreamMode        string       `json:"upstream_mode"`
	CustomUpstream      *UpstreamDTO `json:"custom_upstream,omitempty"`
	InheritGitSSH       bool         `json:"inherit_git_ssh"`
	LocalizationEnabled bool         `json:"localization_enabled"`
	CreatedAt           string       `json:"created_at"`
	RootDir             string       `json:"root_dir,omitempty"`
	ListenAddr          string       `json:"listen_addr,omitempty"`
}

type ProfileListDTO struct {
	Profiles []ProfileDTO `json:"profiles"`
}

// --- 2. 宿主机 Windows 系统代理注册表只读快照 (advapi32.dll) ---

type SystemProxySnapshot struct {
	KeyExists        bool
	ProxyEnable      uint32
	HasProxyEnable   bool
	ProxyServer      string
	HasProxyServer   bool
	ProxyOverride    string
	HasProxyOverride bool
	AutoConfigURL    string
	HasAutoConfigURL bool
}

var (
	advapi32DLL         = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW   = advapi32DLL.NewProc("RegOpenKeyExW")
	procRegQueryValueEx = advapi32DLL.NewProc("RegQueryValueExW")
	procRegCloseKey     = advapi32DLL.NewProc("RegCloseKey")
)

const (
	regHKeyCurrentUser  = uintptr(0x80000001)
	regKeyQueryValue    = uintptr(0x0001)
	regErrSuccess       = uintptr(0)
	regErrFileNotFound  = uintptr(2)
	regErrMoreData      = uintptr(234)
	regInternetSettings = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
)

func CaptureSystemProxySnapshot(t *testing.T) SystemProxySnapshot {
	t.Helper()
	var snap SystemProxySnapshot

	subKey, err := syscall.UTF16PtrFromString(regInternetSettings)
	if err != nil {
		t.Fatalf("utf16 subkey: %v", err)
	}
	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		regHKeyCurrentUser,
		uintptr(unsafe.Pointer(subKey)),
		0,
		regKeyQueryValue,
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r1 == regErrFileNotFound {
		return snap
	}
	if r1 != regErrSuccess {
		t.Fatalf("RegOpenKeyExW Internet Settings failed with win32 err %d", r1)
	}
	defer procRegCloseKey.Call(hKey)
	snap.KeyExists = true

	if val, ok, err := queryRegDWORD(hKey, "ProxyEnable"); err != nil {
		t.Fatalf("query ProxyEnable: %v", err)
	} else if ok {
		snap.HasProxyEnable = true
		snap.ProxyEnable = val
	}
	if val, ok, err := queryRegString(hKey, "ProxyServer"); err != nil {
		t.Fatalf("query ProxyServer: %v", err)
	} else if ok {
		snap.HasProxyServer = true
		snap.ProxyServer = val
	}
	if val, ok, err := queryRegString(hKey, "ProxyOverride"); err != nil {
		t.Fatalf("query ProxyOverride: %v", err)
	} else if ok {
		snap.HasProxyOverride = true
		snap.ProxyOverride = val
	}
	if val, ok, err := queryRegString(hKey, "AutoConfigURL"); err != nil {
		t.Fatalf("query AutoConfigURL: %v", err)
	} else if ok {
		snap.HasAutoConfigURL = true
		snap.AutoConfigURL = val
	}
	return snap
}

func AssertSystemProxyUnchanged(t *testing.T, before SystemProxySnapshot) {
	t.Helper()
	after := CaptureSystemProxySnapshot(t)
	if before != after {
		t.Fatalf("Windows Internet Settings registry mutated!\nbefore: %+v\nafter:  %+v", before, after)
	}
}

func queryRegDWORD(hKey uintptr, name string) (uint32, bool, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, false, err
	}
	var valType uint32
	var data uint32
	dataLen := uint32(unsafe.Sizeof(data))
	r1, _, _ := procRegQueryValueEx.Call(
		hKey,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&data)),
		uintptr(unsafe.Pointer(&dataLen)),
	)
	if r1 == regErrFileNotFound {
		return 0, false, nil
	}
	if r1 != regErrSuccess {
		return 0, false, fmt.Errorf("RegQueryValueExW(%s) err=%d", name, r1)
	}
	return data, true, nil
}

func queryRegString(hKey uintptr, name string) (string, bool, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false, err
	}
	var valType uint32
	var dataLen uint32
	r1, _, _ := procRegQueryValueEx.Call(
		hKey,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		0,
		uintptr(unsafe.Pointer(&dataLen)),
	)
	if r1 == regErrFileNotFound {
		return "", false, nil
	}
	if r1 != regErrSuccess && r1 != regErrMoreData {
		return "", false, fmt.Errorf("RegQueryValueExW(%s) size err=%d", name, r1)
	}
	if dataLen == 0 {
		return "", true, nil
	}
	buf := make([]byte, dataLen+2)
	bufLen := uint32(len(buf))
	r1, _, _ = procRegQueryValueEx.Call(
		hKey,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufLen)),
	)
	if r1 != regErrSuccess {
		return "", false, fmt.Errorf("RegQueryValueExW(%s) read err=%d", name, r1)
	}
	u16Len := int(bufLen) / 2
	u16 := make([]uint16, u16Len)
	for i := 0; i < u16Len; i++ {
		u16[i] = uint16(buf[2*i]) | uint16(buf[2*i+1])<<8
	}
	for len(u16) > 0 && u16[len(u16)-1] == 0 {
		u16 = u16[:len(u16)-1]
	}
	return string(utf16.Decode(u16)), true, nil
}

// --- 3. Win32 Job Object 进程树绑定清理 + 托管进程 ---

var (
	kernel32DLL                  = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW         = kernel32DLL.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = kernel32DLL.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = kernel32DLL.NewProc("AssignProcessToJobObject")
	procOpenProcess              = kernel32DLL.NewProc("OpenProcess")
	procCloseHandle              = kernel32DLL.NewProc("CloseHandle")
)

const (
	jobObjectExtendedLimitInfoClass = uintptr(9)
	jobObjectLimitKillOnJobClose    = uint32(0x00002000)
	processAllAccess                = uint32(0x001F0FFF)
)

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type jobObjectIOCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInformation struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                jobObjectIOCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type processJob struct {
	handle uintptr
	mu     sync.Mutex
	closed bool
}

func newProcessJob() (*processJob, error) {
	h, _, err := procCreateJobObjectW.Call(0, 0)
	if h == 0 {
		return nil, fmt.Errorf("CreateJobObjectW: %w", err)
	}
	var info jobObjectExtendedLimitInformation
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	r1, _, err := procSetInformationJobObject.Call(
		h,
		jobObjectExtendedLimitInfoClass,
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r1 == 0 {
		_, _, _ = procCloseHandle.Call(h)
		return nil, fmt.Errorf("SetInformationJobObject: %w", err)
	}
	return &processJob{handle: h}, nil
}

func (j *processJob) assignPID(pid int) error {
	if j == nil || pid <= 0 {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed || j.handle == 0 {
		return nil
	}
	ph, _, err := procOpenProcess.Call(uintptr(processAllAccess), 0, uintptr(uint32(pid)))
	if ph == 0 {
		return fmt.Errorf("OpenProcess(%d): %w", pid, err)
	}
	defer procCloseHandle.Call(ph)
	r1, _, err := procAssignProcessToJobObject.Call(j.handle, ph)
	if r1 == 0 {
		return fmt.Errorf("AssignProcessToJobObject(%d): %w", pid, err)
	}
	return nil
}

func (j *processJob) Close() {
	if j == nil {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.closed && j.handle != 0 {
		_, _, _ = procCloseHandle.Call(j.handle)
		j.handle = 0
		j.closed = true
	}
}

func killProcessTree(pid int) {
	if pid <= 0 {
		return
	}
	cmd := exec.Command("taskkill", "/F", "/T", "/PID", strconv.Itoa(pid))
	_ = cmd.Run()
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

type ManagedProcess struct {
	Cmd    *exec.Cmd
	PID    int
	Stdout *safeBuffer
	Stderr *safeBuffer
	job    *processJob
	doneCh chan error
	mu     sync.Mutex
	waited bool
	waitEr error
}

func StartManagedProcess(t *testing.T, exePath string, env []string, args ...string) *ManagedProcess {
	t.Helper()
	cmd := exec.Command(exePath, args...)
	if env != nil {
		cmd.Env = env
	}
	return startManagedCmd(t, cmd, exePath)
}

// StartManagedProcessWithCmdLine 使用原始 Windows 命令行（SysProcAttr.CmdLine）启动受管后台进程，
// 避免 syscall.EscapeArg 与 cmd.exe /c 首尾引号剥离陷阱，完整保留 Job Object 与退出清理机制。
func StartManagedProcessWithCmdLine(t *testing.T, exePath string, env []string, cmdLine string) *ManagedProcess {
	t.Helper()
	cmd := exec.Command(exePath)
	if env != nil {
		cmd.Env = env
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine: cmdLine,
	}
	return startManagedCmd(t, cmd, exePath)
}

func startManagedCmd(t *testing.T, cmd *exec.Cmd, label string) *ManagedProcess {
	t.Helper()
	job, err := newProcessJob()
	if err != nil {
		t.Fatalf("newProcessJob: %v", err)
	}

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		job.Close()
		t.Fatalf("start %s: %v", label, err)
	}
	pid := cmd.Process.Pid
	_ = job.assignPID(pid)

	mp := &ManagedProcess{
		Cmd:    cmd,
		PID:    pid,
		Stdout: stdout,
		Stderr: stderr,
		job:    job,
		doneCh: make(chan error, 1),
	}
	go func() {
		mp.doneCh <- cmd.Wait()
	}()

	t.Cleanup(func() {
		mp.KillAndWait()
	})
	return mp
}

func (m *ManagedProcess) Wait(timeout time.Duration) error {
	m.mu.Lock()
	if m.waited {
		err := m.waitEr
		m.mu.Unlock()
		return err
	}
	m.mu.Unlock()

	if timeout <= 0 {
		err := <-m.doneCh
		m.mu.Lock()
		m.waited = true
		m.waitEr = err
		m.mu.Unlock()
		m.job.Close()
		return err
	}

	select {
	case err := <-m.doneCh:
		m.mu.Lock()
		m.waited = true
		m.waitEr = err
		m.mu.Unlock()
		m.job.Close()
		return err
	case <-time.After(timeout):
		return fmt.Errorf("process %d wait timeout after %s", m.PID, timeout)
	}
}

func (m *ManagedProcess) KillAndWait() {
	m.mu.Lock()
	alreadyWaited := m.waited
	m.mu.Unlock()
	if !alreadyWaited {
		killProcessTree(m.PID)
		m.job.Close()
		select {
		case err := <-m.doneCh:
			m.mu.Lock()
			m.waited = true
			m.waitEr = err
			m.mu.Unlock()
		case <-time.After(3 * time.Second):
		}
	} else {
		m.job.Close()
	}
}

// --- 4. CLI 驱动 ---

type CLIResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
	Duration time.Duration
	Err      error
}

func RunCLI(t *testing.T, env []string, timeout time.Duration, args ...string) CLIResult {
	t.Helper()
	bin := ensureProxyBin(t)
	return RunBinary(t, bin, env, timeout, args...)
}

func RunBinary(t *testing.T, exePath string, env []string, timeout time.Duration, args ...string) CLIResult {
	t.Helper()
	cmd := exec.Command(exePath, args...)
	if env != nil {
		cmd.Env = env
	}
	return runBinaryCmd(t, cmd, timeout)
}

// RunBinaryWithCmdLine 使用原始 Windows 命令行（SysProcAttr.CmdLine）启动进程，
// 避免 syscall.EscapeArg 对含 & 等 cmd.exe 元字符但无空格的参数漏加双引号及 cmd /c 首尾引号剥离。
func RunBinaryWithCmdLine(t *testing.T, exePath string, env []string, timeout time.Duration, cmdLine string) CLIResult {
	t.Helper()
	cmd := exec.Command(exePath)
	if env != nil {
		cmd.Env = env
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine: cmdLine,
	}
	return runBinaryCmd(t, cmd, timeout)
}

func runBinaryCmd(t *testing.T, cmd *exec.Cmd, timeout time.Duration) CLIResult {
	t.Helper()
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	job, err := newProcessJob()
	if err != nil {
		t.Fatalf("RunBinary newProcessJob: %v", err)
	}
	defer job.Close()

	start := time.Now()
	var stdout, stderr safeBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return CLIResult{
			ExitCode: -1,
			Err:      err,
			Duration: time.Since(start),
		}
	}
	pid := cmd.Process.Pid
	_ = job.assignPID(pid)

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-time.After(timeout):
		killProcessTree(pid)
		job.Close()
		<-waitCh
		waitErr = fmt.Errorf("command timed out after %s", timeout)
	}

	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return CLIResult{
		ExitCode: exitCode,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		Duration: time.Since(start),
		Err:      waitErr,
	}
}

func MustUnmarshalJSON[T any](t *testing.T, raw string) T {
	t.Helper()
	var out T
	trimmed := strings.TrimSpace(raw)
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		t.Fatalf("json.Unmarshal failed: %v\nraw: %s", err, trimmed)
	}
	return out
}

// --- 5. serve --headless 生命周期管理 ---

type ServeOptions struct {
	ListenAddr string
	WebUIAddr  string
	Token      string
	NoRegistry bool
}

type ServeHandle struct {
	Ready      ServeReadyDTO
	Cmd        *exec.Cmd
	PID        int
	Stdout     *safeBuffer
	Stderr     *safeBuffer
	ReadyFile  string
	ConfigDir  string
	Client     *WebUIClient
	job        *processJob
	doneCh     chan error
	mu         sync.Mutex
	stopped    bool
	waitResult error
}

func StartServe(t *testing.T, sb *Sandbox, extraEnv []string, opts ServeOptions) *ServeHandle {
	t.Helper()
	bin := ensureProxyBin(t)
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	if opts.WebUIAddr == "" {
		opts.WebUIAddr = "127.0.0.1:0"
	}

	readyFile := filepath.Join(t.TempDir(), "serve-ready.json")
	args := []string{
		"serve",
		"--headless",
		"--listen", opts.ListenAddr,
		"--webui-addr", opts.WebUIAddr,
		"--ready-file", readyFile,
	}
	if opts.Token != "" {
		args = append(args, "--token", opts.Token)
	}
	if opts.NoRegistry {
		args = append(args, "--no-registry")
	}

	var env []string
	if sb != nil {
		env = sb.Env(extraEnv...)
	} else if len(extraEnv) > 0 {
		env = append(os.Environ(), extraEnv...)
	}

	job, err := newProcessJob()
	if err != nil {
		t.Fatalf("StartServe newProcessJob: %v", err)
	}

	cmd := exec.Command(bin, args...)
	if env != nil {
		cmd.Env = env
	}
	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		job.Close()
		t.Fatalf("start serve: %v", err)
	}
	pid := cmd.Process.Pid
	_ = job.assignPID(pid)

	sh := &ServeHandle{
		Cmd:       cmd,
		PID:       pid,
		Stdout:    stdout,
		Stderr:    stderr,
		ReadyFile: readyFile,
		job:       job,
		doneCh:    make(chan error, 1),
	}
	if sb != nil {
		sh.ConfigDir = sb.ConfigDir
	}
	go func() {
		sh.doneCh <- cmd.Wait()
	}()

	t.Cleanup(func() {
		sh.forceCleanup()
	})

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case wErr := <-sh.doneCh:
			sh.mu.Lock()
			sh.stopped = true
			sh.waitResult = wErr
			sh.mu.Unlock()
			job.Close()
			t.Fatalf("agy-proxy serve exited prematurely (%v)\nstdout:\n%s\nstderr:\n%s", wErr, stdout.String(), stderr.String())
		default:
		}

		if ready, ok := tryParseServeReady(readyFile, stdout.String()); ok {
			sh.Ready = ready
			sh.Client = NewWebUIClient(ready.WebUIAddr, ready.Token)
			return sh
		}
		time.Sleep(25 * time.Millisecond)
	}

	sh.forceCleanup()
	t.Fatalf("timeout waiting for serve ready (readyFile=%s)\nstdout:\n%s\nstderr:\n%s", readyFile, stdout.String(), stderr.String())
	return nil
}

func tryParseServeReady(readyFile, stdoutText string) (ServeReadyDTO, bool) {
	var ready ServeReadyDTO
	if data, err := os.ReadFile(readyFile); err == nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, &ready); err == nil && ready.ListenAddr != "" && ready.WebUIAddr != "" {
			return ready, true
		}
	}
	if line, _, ok := strings.Cut(stdoutText, "\n"); ok {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "{") {
			if err := json.Unmarshal([]byte(line), &ready); err == nil && ready.ListenAddr != "" && ready.WebUIAddr != "" {
				return ready, true
			}
		}
	}
	return ServeReadyDTO{}, false
}

func (s *ServeHandle) Stop(t *testing.T) int {
	t.Helper()
	s.mu.Lock()
	if s.stopped {
		err := s.waitResult
		s.mu.Unlock()
		return exitCodeFromErr(err)
	}
	s.mu.Unlock()

	if s.Client != nil {
		_, _, _ = s.Client.Do(t, http.MethodPost, "/api/v1/shutdown", map[string]any{})
	}

	select {
	case err := <-s.doneCh:
		s.mu.Lock()
		s.stopped = true
		s.waitResult = err
		s.mu.Unlock()
		s.job.Close()
		return exitCodeFromErr(err)
	case <-time.After(3 * time.Second):
		s.forceCleanup()
		t.Fatalf("serve failed to stop gracefully within 3s\nstdout:\n%s\nstderr:\n%s", s.Stdout.String(), s.Stderr.String())
		return -1
	}
}

func (s *ServeHandle) forceCleanup() {
	s.mu.Lock()
	alreadyStopped := s.stopped
	s.mu.Unlock()
	if !alreadyStopped {
		killProcessTree(s.PID)
		s.job.Close()
		select {
		case err := <-s.doneCh:
			s.mu.Lock()
			s.stopped = true
			s.waitResult = err
			s.mu.Unlock()
		case <-time.After(3 * time.Second):
		}
	} else {
		s.job.Close()
	}
}

func exitCodeFromErr(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// --- 6. WebUIClient (强制 Proxy: nil) ---

type WebUIClient struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

type WebUIReqOption func(*webUIReqConfig)

type webUIReqConfig struct {
	token       string
	hasToken    bool
	origin      string
	hasOrigin   bool
	rawBody     []byte
	hasRawBody  bool
	extraHeader map[string]string
}

func WithToken(tok string) WebUIReqOption {
	return func(c *webUIReqConfig) {
		c.token = tok
		c.hasToken = true
	}
}

func WithOrigin(origin string) WebUIReqOption {
	return func(c *webUIReqConfig) {
		c.origin = origin
		c.hasOrigin = true
	}
}

func WithRawBody(body []byte) WebUIReqOption {
	return func(c *webUIReqConfig) {
		c.rawBody = body
		c.hasRawBody = true
	}
}

func WithHeader(k, v string) WebUIReqOption {
	return func(c *webUIReqConfig) {
		if c.extraHeader == nil {
			c.extraHeader = make(map[string]string)
		}
		c.extraHeader[k] = v
	}
}

func NewWebUIClient(webuiAddr, token string) *WebUIClient {
	base := webuiAddr
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	return &WebUIClient{
		BaseURL: strings.TrimRight(base, "/"),
		Token:   token,
		HTTP: &http.Client{
			Transport: &http.Transport{
				Proxy: nil, // 严格禁用系统与环境变量代理
			},
			Timeout: 10 * time.Second,
		},
	}
}

func (c *WebUIClient) Do(t *testing.T, method, path string, body any, opts ...WebUIReqOption) (int, []byte, http.Header) {
	t.Helper()
	cfg := webUIReqConfig{
		token:     c.Token,
		hasToken:  c.Token != "",
		origin:    c.BaseURL,
		hasOrigin: method != http.MethodGet && method != http.MethodHead,
	}
	for _, opt := range opts {
		opt(&cfg)
	}

	var bodyReader io.Reader
	if cfg.hasRawBody {
		bodyReader = bytes.NewReader(cfg.rawBody)
	} else if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal webui request body: %v", err)
		}
		bodyReader = bytes.NewReader(b)
	}

	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	req, err := http.NewRequestWithContext(context.Background(), method, c.BaseURL+path, bodyReader)
	if err != nil {
		t.Fatalf("new webui request: %v", err)
	}
	if body != nil || cfg.hasRawBody {
		req.Header.Set("Content-Type", "application/json")
	}
	if cfg.hasToken && cfg.token != "" {
		req.Header.Set("X-AGY-Token", cfg.token)
	}
	if cfg.hasOrigin && cfg.origin != "" {
		req.Header.Set("Origin", cfg.origin)
	}
	for k, v := range cfg.extraHeader {
		req.Header.Set(k, v)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, nil
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, respBytes, resp.Header
}

func (c *WebUIClient) Health(t *testing.T) (int, []byte) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodGet, "/api/v1/health", nil)
	return code, data
}

func (c *WebUIClient) GetConfig(t *testing.T) (int, ConfigDTO) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodGet, "/api/v1/config", nil)
	var dto ConfigDTO
	if len(data) > 0 && code == http.StatusOK {
		_ = json.Unmarshal(data, &dto)
	}
	return code, dto
}

func (c *WebUIClient) SetConfig(t *testing.T, cfg any, opts ...WebUIReqOption) (int, []byte) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodPost, "/api/v1/config", cfg, opts...)
	return code, data
}

func (c *WebUIClient) Targets(t *testing.T) (int, DetectResponseDTO) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodGet, "/api/v1/targets", nil)
	var dto DetectResponseDTO
	if len(data) > 0 && code == http.StatusOK {
		_ = json.Unmarshal(data, &dto)
	}
	return code, dto
}

func (c *WebUIClient) SnapshotIntegrity(t *testing.T, reqBody any, opts ...WebUIReqOption) (int, SnapshotResponseDTO, []byte) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodPost, "/api/v1/integrity/snapshot", reqBody, opts...)
	var dto SnapshotResponseDTO
	if len(data) > 0 && code == http.StatusOK {
		_ = json.Unmarshal(data, &dto)
	}
	return code, dto, data
}

func (c *WebUIClient) VerifyIntegrity(t *testing.T, reqBody any, opts ...WebUIReqOption) (int, VerifyResponseDTO, []byte) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodPost, "/api/v1/integrity/verify", reqBody, opts...)
	var dto VerifyResponseDTO
	if len(data) > 0 && code == http.StatusOK {
		_ = json.Unmarshal(data, &dto)
	}
	return code, dto, data
}

func (c *WebUIClient) ProxyStats(t *testing.T) (int, ProxyStatsDTO) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodGet, "/api/v1/proxy/stats", nil)
	var dto ProxyStatsDTO
	if len(data) > 0 && code == http.StatusOK {
		_ = json.Unmarshal(data, &dto)
	}
	return code, dto
}

func (c *WebUIClient) ProxyLogs(t *testing.T, limit int) (int, []ProxyLogEntryDTO, []byte) {
	t.Helper()
	path := fmt.Sprintf("/api/v1/proxy/logs?limit=%d", limit)
	code, data, _ := c.Do(t, http.MethodGet, path, nil)
	var logs []ProxyLogEntryDTO
	if len(data) > 0 && code == http.StatusOK {
		if err := json.Unmarshal(data, &logs); err != nil {
			var wrapper struct {
				Logs []ProxyLogEntryDTO `json:"logs"`
			}
			if json.Unmarshal(data, &wrapper) == nil {
				logs = wrapper.Logs
			}
		}
	}
	return code, logs, data
}

func (c *WebUIClient) DiagRun(t *testing.T, reqBody any, opts ...WebUIReqOption) (int, DiagReportDTO, []byte) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodPost, "/api/v1/diag/run", reqBody, opts...)
	var dto DiagReportDTO
	if len(data) > 0 && code == http.StatusOK {
		_ = json.Unmarshal(data, &dto)
	}
	return code, dto, data
}

func (c *WebUIClient) Launch(t *testing.T, reqBody any, opts ...WebUIReqOption) (int, LaunchResultDTO, []byte) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodPost, "/api/v1/launch", reqBody, opts...)
	var dto LaunchResultDTO
	if len(data) > 0 && code == http.StatusOK {
		_ = json.Unmarshal(data, &dto)
	}
	return code, dto, data
}

func (c *WebUIClient) I18nApply(t *testing.T, reqBody any, opts ...WebUIReqOption) (int, I18nActionDTO, []byte) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodPost, "/api/v1/i18n/apply", reqBody, opts...)
	var dto I18nActionDTO
	if len(data) > 0 && code == http.StatusOK {
		_ = json.Unmarshal(data, &dto)
	}
	return code, dto, data
}

func (c *WebUIClient) I18nRevert(t *testing.T, reqBody any, opts ...WebUIReqOption) (int, I18nActionDTO, []byte) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodPost, "/api/v1/i18n/revert", reqBody, opts...)
	var dto I18nActionDTO
	if len(data) > 0 && code == http.StatusOK {
		_ = json.Unmarshal(data, &dto)
	}
	return code, dto, data
}

func (c *WebUIClient) I18nBoundaries(t *testing.T) (int, I18nBoundariesResponseDTO) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodGet, "/api/v1/i18n/boundaries", nil)
	var dto I18nBoundariesResponseDTO
	if len(data) > 0 && code == http.StatusOK {
		_ = json.Unmarshal(data, &dto)
	}
	return code, dto
}

func (c *WebUIClient) Shutdown(t *testing.T, opts ...WebUIReqOption) (int, []byte) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodPost, "/api/v1/shutdown", map[string]any{}, opts...)
	return code, data
}

func (c *WebUIClient) ListProfiles(t *testing.T) (int, []ProfileDTO, []byte) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodGet, "/api/v1/profiles", nil)
	var profiles []ProfileDTO
	if len(data) > 0 && code == http.StatusOK {
		if err := json.Unmarshal(data, &profiles); err != nil {
			var wrapper ProfileListDTO
			if json.Unmarshal(data, &wrapper) == nil {
				profiles = wrapper.Profiles
			}
		}
	}
	return code, profiles, data
}

func (c *WebUIClient) CreateProfile(t *testing.T, reqBody any, opts ...WebUIReqOption) (int, ProfileDTO, []byte) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodPost, "/api/v1/profiles", reqBody, opts...)
	var dto ProfileDTO
	if len(data) > 0 && (code == http.StatusOK || code == http.StatusCreated) {
		_ = json.Unmarshal(data, &dto)
		if dto.ID == "" {
			var wrapper struct {
				Profile ProfileDTO `json:"profile"`
			}
			if json.Unmarshal(data, &wrapper) == nil && wrapper.Profile.ID != "" {
				dto = wrapper.Profile
			}
		}
	}
	return code, dto, data
}

func (c *WebUIClient) DeleteProfile(t *testing.T, id string, opts ...WebUIReqOption) (int, []byte) {
	t.Helper()
	code, data, _ := c.Do(t, http.MethodDelete, "/api/v1/profiles/"+id, nil, opts...)
	return code, data
}
