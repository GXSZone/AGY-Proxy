package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/detector"
	"github.com/agy-proxy/agy-proxy/internal/proxy"
)

// LaunchOptions 控制定向进程隔离启动及多开 Profile 行为。
// CDPPort 约定：小于 0 表示不附加 --remote-debugging-port；>= 0（如 0）表示附加。
type LaunchOptions struct {
	ProxyAddr            string
	CDPPort              int
	ExtraArgs            []string
	DryRun               bool
	Wait                 bool
	NoRegistry           bool
	ProfileID            string
	ConfigDir            string
	HostCLIPath          string
	HostHomeDir          string
	Stdout               io.Writer
	Stderr               io.Writer
	OnStarted            func(pid int)
	CustomGatewayFactory func(up config.UpstreamConfig) (*proxy.Gateway, error)
}

// DefaultLaunchOptions 返回安全默认启动选项（CDPPort = -1）。
func DefaultLaunchOptions() LaunchOptions {
	return LaunchOptions{
		CDPPort: -1,
	}
}

// LaunchResult 对齐 LaunchResultDTO，并附带退出码、告警与可选托管网关句柄。
type LaunchResult struct {
	TargetID             detector.TargetID `json:"target_id"`
	PID                  int               `json:"pid"`
	Executable           string            `json:"executable"`
	ProxyAddr            string            `json:"proxy_addr"`
	InjectedEnvKeys      []string          `json:"injected_env_keys"`
	Args                 []string          `json:"args"`
	SystemProxyUntouched bool              `json:"system_proxy_untouched"`
	ProfileID            string            `json:"profile_id,omitempty"`
	ListenAddr           string            `json:"listen_addr,omitempty"`
	ExitCode             int               `json:"exit_code,omitempty"`
	Warnings             []string          `json:"warnings,omitempty"`
	OwnedGateway         *proxy.Gateway    `json:"-"`
}

// Close 关闭由此次启动创建的托管 Profile 专属本地网关（如有）。
func (r *LaunchResult) Close(ctx context.Context) error {
	if r == nil || r.OwnedGateway == nil {
		return nil
	}
	gw := r.OwnedGateway
	r.OwnedGateway = nil
	return gw.Stop(ctx)
}

// LaunchTarget 构造进程级隔离环境块、启动参数与多开沙盒并拉起目标程序（绝不修改安装目录或全局系统代理）。
func LaunchTarget(ctx context.Context, target detector.TargetStatus, cfg *config.Config, opts LaunchOptions) (*LaunchResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	exePath := strings.TrimSpace(target.ExecutablePath)
	if !target.Installed || exePath == "" {
		return nil, fmt.Errorf("target %s is not installed (未安装)", target.ID)
	}
	if runtime.GOOS == "darwin" {
		resolvedExe, rErr := resolveMacOSAppBundleExecutable(exePath)
		if rErr != nil {
			return nil, fmt.Errorf("target %s executable resolve failed at %s: %w", target.ID, exePath, rErr)
		}
		exePath = resolvedExe
	}
	if st, err := os.Stat(exePath); err != nil || st.IsDir() {
		return nil, fmt.Errorf("target %s executable not found at %s: %w", target.ID, exePath, err)
	}

	cfgDir := strings.TrimSpace(opts.ConfigDir)
	if cfgDir == "" {
		resolved, err := config.ResolveConfigDir()
		if err != nil {
			return nil, err
		}
		cfgDir = resolved
	}

	var profile *Profile
	var profileDirs ProfileDirs
	if strings.TrimSpace(opts.ProfileID) != "" {
		loaded, err := GetProfile(cfgDir, opts.ProfileID)
		if err != nil {
			return nil, err
		}
		var dirs ProfileDirs
		if opts.DryRun {
			dirs, err = ResolveProfileDirs(cfgDir, loaded.ID)
		} else {
			dirs, err = EnsureProfileDirs(cfgDir, loaded.ID)
		}
		if err != nil {
			return nil, err
		}
		profile = loaded
		profileDirs = dirs
	}

	// 若调用方显式传入 opts.ProxyAddr 但格式非法，立即拒绝。
	if strings.TrimSpace(opts.ProxyAddr) != "" {
		if _, err := normalizeProxyAddr(opts.ProxyAddr); err != nil {
			return nil, err
		}
	}

	gwAddr, ownedGW, err := resolveLaunchGatewayAddr(cfgDir, cfg, opts, profile)
	if err != nil {
		return nil, err
	}
	cleanupOwnedGW := func() {
		if ownedGW != nil {
			stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = ownedGW.Stop(stopCtx)
			cancel()
		}
	}

	hostHome := strings.TrimSpace(opts.HostHomeDir)
	if hostHome == "" {
		hostHome = resolveHostHomeDir()
	}

	var warnings []string
	var profileArgs []string
	if profile != nil {
		pArgs, pWarns, prepErr := prepareProfileTargetLaunch(ctx, target.ID, cfg, opts, cfgDir, hostHome, profile, profileDirs, gwAddr)
		if prepErr != nil {
			cleanupOwnedGW()
			return nil, prepErr
		}
		profileArgs = pArgs
		warnings = append(warnings, pWarns...)
	}

	proxyURL := "http://" + gwAddr
	noProxy := buildNoProxyValue(cfg.BypassHosts)

	args := make([]string, 0, 4+len(profileArgs)+len(opts.ExtraArgs))
	args = append(args, "--proxy-server="+proxyURL)
	if opts.CDPPort >= 0 && (target.ID == detector.TargetDesktop || target.ID == detector.TargetIDE) {
		args = append(args, "--remote-debugging-port="+strconv.Itoa(opts.CDPPort))
	}
	args = append(args, profileArgs...)
	args = append(args, opts.ExtraArgs...)

	envBlock, injectedKeys := buildIsolatedEnvBlock(proxyURL, noProxy, hostHome, profile, profileDirs)

	res := &LaunchResult{
		TargetID:             target.ID,
		Executable:           exePath,
		ProxyAddr:            gwAddr,
		InjectedEnvKeys:      injectedKeys,
		Args:                 args,
		SystemProxyUntouched: true,
		Warnings:             warnings,
		OwnedGateway:         ownedGW,
	}
	if profile != nil {
		res.ProfileID = profile.ID
		res.ListenAddr = gwAddr
	}

	if opts.DryRun {
		res.OwnedGateway = nil
		return res, nil
	}

	var cmd *exec.Cmd
	if opts.Wait {
		cmd = exec.CommandContext(ctx, exePath, args...)
		cmd.WaitDelay = 2 * time.Second
	} else {
		cmd = exec.Command(exePath, args...)
	}
	cmd.Env = envBlock
	if opts.Stdout != nil {
		cmd.Stdout = opts.Stdout
	}
	if opts.Stderr != nil {
		cmd.Stderr = opts.Stderr
	}

	if err := cmd.Start(); err != nil {
		cleanupOwnedGW()
		return nil, fmt.Errorf("start %s: %w", exePath, err)
	}
	res.PID = cmd.Process.Pid
	if opts.OnStarted != nil {
		opts.OnStarted(res.PID)
	}

	if !opts.Wait {
		// 异步回收 Process 句柄避免僵尸资源泄露，同时不阻塞启动返回
		go func() {
			_ = cmd.Wait()
		}()
		return res, nil
	}

	waitErr := cmd.Wait()
	cleanupOwnedGW()
	res.OwnedGateway = nil

	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = 1
		}
		if ctx.Err() != nil && !errors.Is(waitErr, ctx.Err()) {
			return res, errors.Join(ctx.Err(), waitErr)
		}
		return res, waitErr
	}
	res.ExitCode = 0
	return res, nil
}

func resolveLaunchGatewayAddr(cfgDir string, cfg *config.Config, opts LaunchOptions, profile *Profile) (string, *proxy.Gateway, error) {
	// 1. 显式 ProxyAddr (--proxy-addr) 始终作为最高优先级覆盖（即使 Profile 为 custom 模式）
	if strings.TrimSpace(opts.ProxyAddr) != "" {
		norm, err := normalizeProxyAddr(opts.ProxyAddr)
		if err != nil {
			return "", nil, err
		}
		return norm, nil, nil
	}

	// 2. 未传显式 ProxyAddr 且为 custom Profile：复用活跃专属端口或托管临时专属本地网关（绝不回退全局或直连）
	if profile != nil && profile.UpstreamMode == UpstreamModeCustom {
		if profile.CustomUpstream == nil || strings.TrimSpace(profile.CustomUpstream.Type) == "" {
			return "", nil, ErrMissingCustomUpstream
		}
		if err := proxy.ValidateUpstream(profile.CustomUpstream); err != nil {
			return "", nil, fmt.Errorf("invalid custom_upstream for profile %s: %w", profile.ID, err)
		}
		if rt, _ := LoadActiveRuntimeState(cfgDir); rt != nil && rt.ProfileListeners != nil {
			if addr, ok := lookupProfileListener(rt.ProfileListeners, profile.ID); ok && strings.TrimSpace(addr) != "" {
				if norm, err := normalizeProxyAddr(addr); err == nil && isTCPAlive(norm, 300*time.Millisecond) {
					return norm, nil, nil
				}
			}
		}
		if strings.TrimSpace(profile.ListenAddr) != "" {
			if norm, err := normalizeProxyAddr(profile.ListenAddr); err == nil && isTCPAlive(norm, 300*time.Millisecond) {
				return norm, nil, nil
			}
		}

		// DryRun 下绝不启动/关闭临时网关返回死端口，返回配置占位地址 127.0.0.1:0 且 OwnedGateway=nil
		if opts.DryRun {
			return "127.0.0.1:0", nil, nil
		}

		factory := opts.CustomGatewayFactory
		if factory == nil {
			factory = func(up config.UpstreamConfig) (*proxy.Gateway, error) {
				return proxy.NewGateway("127.0.0.1:0", up)
			}
		}
		gw, err := factory(*profile.CustomUpstream)
		if err != nil {
			return "", nil, fmt.Errorf("create custom gateway for profile %s: %w", profile.ID, err)
		}
		if err := gw.Start(); err != nil {
			return "", nil, fmt.Errorf("start custom gateway for profile %s: %w", profile.ID, err)
		}
		return gw.ListenAddr(), gw, nil
	}

	// 3. 全局模式（未传 ProxyAddr）：优先活跃 runtime.json -> cfg.ListenAddr
	if rt, _ := LoadActiveRuntimeState(cfgDir); rt != nil && strings.TrimSpace(rt.ListenAddr) != "" {
		if norm, err := normalizeProxyAddr(rt.ListenAddr); err == nil {
			return norm, nil, nil
		}
	}
	if cfg != nil && strings.TrimSpace(cfg.ListenAddr) != "" {
		if norm, err := normalizeProxyAddr(cfg.ListenAddr); err == nil {
			return norm, nil, nil
		}
		// 检查是否为 :0 占位但没有运行中的 serve
		host, portStr, splitErr := net.SplitHostPort(strings.TrimSpace(cfg.ListenAddr))
		if splitErr == nil && host != "" && portStr == "0" {
			return "", nil, errors.New("gateway listen_addr is 127.0.0.1:0 and no active serve runtime found; pass --proxy-addr or start serve")
		}
		return "", nil, fmt.Errorf("invalid config listen_addr: %q", cfg.ListenAddr)
	}
	return "", nil, errors.New("no proxy address available")
}

func prepareProfileTargetLaunch(
	ctx context.Context,
	targetID detector.TargetID,
	cfg *config.Config,
	opts LaunchOptions,
	cfgDir string,
	hostHome string,
	profile *Profile,
	dirs ProfileDirs,
	gwAddr string,
) (args []string, warnings []string, err error) {
	switch targetID {
	case detector.TargetDesktop:
		args = append(args, "--user-data-dir="+dirs.DesktopData)
		return args, nil, nil

	case detector.TargetIDE:
		args = append(args, "--user-data-dir="+dirs.IDEData)
		if hostHome != "" {
			extDir := filepath.Join(hostHome, ".antigravity-ide", "extensions")
			args = append(args, "--extensions-dir="+extDir)
		}

		// 1. 预同步宿主 agy/agy.exe 至 <P>\home\.gemini\bin\（同盘硬链接 / 跨盘 SHA-256 校验复制）
		cliName := cliExecutableName()
		hostCLI := resolveHostCLIExecutable(ctx, cfg, opts.HostCLIPath, opts.NoRegistry)
		dstCLI := filepath.Join(dirs.Home, ".gemini", "bin", cliName)
		if hostCLI == "" {
			// DryRun 下严禁任何磁盘写入或删除操作
			if !opts.DryRun {
				// 绝不写出 0 字节残缺文件；若残留过空文件也清理
				if st, statErr := os.Stat(dstCLI); statErr == nil && st.Size() == 0 {
					_ = os.Remove(dstCLI)
				}
			}
			warnings = append(warnings, fmt.Sprintf("未在宿主机找到 %s，已跳过 IDE Profile 预链接（命令行集成可能受限）", cliName))
			if opts.DryRun {
				return args, warnings, nil
			}
		} else if opts.DryRun {
			return args, warnings, nil
		} else {
			if linkErr := syncExecutableLinkOrCopy(hostCLI, dstCLI); linkErr != nil {
				warnings = append(warnings, fmt.Sprintf("预同步 %s 失败: %v", cliName, linkErr))
			} else {
				verSrc := filepath.Join(filepath.Dir(hostCLI), "agy.version.json")
				if fileExistsSimple(verSrc) {
					verDst := filepath.Join(dirs.Home, ".gemini", "bin", "agy.version.json")
					_ = syncExecutableLinkOrCopy(verSrc, verDst)
				}
			}
		}

		// 2. 同步 IDE 用户级代理设置至平台用户配置目录与 <P>\ide-data\User\settings.json
		if _, syncErr := SyncIDEProxyWithConfigDir(cfgDir, profileIDEConfigDir(dirs), gwAddr, true); syncErr != nil {
			return nil, warnings, fmt.Errorf("sync profile user settings.json: %w", syncErr)
		}
		ideUserSettingsPath := filepath.Join(dirs.IDEData, "User", "settings.json")
		if syncErr := syncStandaloneIDEProxySettings(ideUserSettingsPath, gwAddr); syncErr != nil {
			return nil, warnings, fmt.Errorf("sync profile ide-data settings.json: %w", syncErr)
		}

		// 3. 若 Profile 开启汉化或宿主已启用 zh-cn，同步 <P>\home\.antigravity-ide\argv.json
		if profile.LocalizationEnabled || isHostIDELocaleZhCN(hostHome) {
			if argvErr := syncProfileIDEArgvZhCN(dirs.Home, hostHome); argvErr != nil {
				warnings = append(warnings, fmt.Sprintf("同步 IDE Profile argv.json 失败: %v", argvErr))
			}
		}
		return args, warnings, nil

	default:
		return nil, nil, nil
	}
}

func cliExecutableName() string {
	if runtime.GOOS == "windows" {
		return "agy.exe"
	}
	return "agy"
}

func profileIDEConfigDir(dirs ProfileDirs) string {
	switch runtime.GOOS {
	case "windows":
		return dirs.Roaming
	case "darwin":
		return filepath.Join(dirs.Home, "Library", "Application Support")
	default:
		return dirs.Config
	}
}

func resolveHostHomeDir() string {
	if runtime.GOOS != "windows" {
		if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
			return h
		}
		if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
			return h
		}
		if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
			return up
		}
		return ""
	}
	if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
		return up
	}
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return h
	}
	if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
		return h
	}
	return ""
}

func resolveHostCLIExecutable(ctx context.Context, cfg *config.Config, hint string, noRegistry bool) string {
	if hint = strings.TrimSpace(hint); hint != "" && fileExistsSimple(hint) {
		return hint
	}
	targets, err := detector.DetectAll(ctx, cfg, detector.DetectOptions{NoRegistry: noRegistry})
	if err != nil {
		return ""
	}
	for _, t := range targets {
		if t.ID == detector.TargetCLI && t.Installed && t.ExecutablePath != "" && fileExistsSimple(t.ExecutablePath) {
			return t.ExecutablePath
		}
	}
	return ""
}

func syncStandaloneIDEProxySettings(settingsPath, gwAddr string) error {
	proxyURL, err := normalizeProxyURL(gwAddr)
	if err != nil {
		return err
	}
	mu := lockForPath(settingsPath)
	mu.Lock()
	defer mu.Unlock()

	m := make(map[string]any)
	if raw, err := readFileShared(settingsPath); err == nil && len(strings.TrimSpace(string(stripUTF8BOM(raw)))) > 0 {
		if pErr := parseJSONC(raw, &m); pErr != nil {
			return pErr
		}
	}
	m["http.proxy"] = proxyURL
	m["http.proxySupport"] = "override"
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	return writeFileAtomic(settingsPath, out, 0o644)
}

func isHostIDELocaleZhCN(hostHome string) bool {
	if hostHome == "" {
		return false
	}
	argvPath := filepath.Join(hostHome, ".antigravity-ide", "argv.json")
	raw, err := readFileShared(argvPath)
	if err != nil {
		return false
	}
	var m map[string]any
	if err := parseJSONC(raw, &m); err != nil {
		return false
	}
	loc, _ := m["locale"].(string)
	return strings.EqualFold(strings.TrimSpace(loc), "zh-cn")
}

func syncProfileIDEArgvZhCN(profileHome, hostHome string) error {
	dstPath := filepath.Join(profileHome, ".antigravity-ide", "argv.json")
	mu := lockForPath(dstPath)
	mu.Lock()
	defer mu.Unlock()

	m := make(map[string]any)
	if raw, err := readFileShared(dstPath); err == nil && len(strings.TrimSpace(string(stripUTF8BOM(raw)))) > 0 {
		_ = parseJSONC(raw, &m)
	} else if hostHome != "" {
		hostArgv := filepath.Join(hostHome, ".antigravity-ide", "argv.json")
		if hRaw, hErr := readFileShared(hostArgv); hErr == nil && len(strings.TrimSpace(string(stripUTF8BOM(hRaw)))) > 0 {
			_ = parseJSONC(hRaw, &m)
		}
	}
	m["locale"] = "zh-cn"
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	return writeFileAtomic(dstPath, out, 0o644)
}

func buildIsolatedEnvBlock(proxyURL, noProxy, hostHome string, profile *Profile, dirs ProfileDirs) ([]string, []string) {
	base := os.Environ()
	overrides := map[string]string{
		"HTTP_PROXY":         proxyURL,
		"HTTPS_PROXY":        proxyURL,
		"ALL_PROXY":          proxyURL,
		"NO_PROXY":           noProxy,
		"NODE_USE_ENV_PROXY": "1",
	}
	// 非 Windows 平台环境变量大小写敏感，额外写入小写副本；
	// Windows 环境变量大小写不敏感，仅写规范全大写，避免小写键在 CreateProcess 环境块中顶替大写键名。
	if runtime.GOOS != "windows" {
		overrides["http_proxy"] = proxyURL
		overrides["https_proxy"] = proxyURL
		overrides["all_proxy"] = proxyURL
		overrides["no_proxy"] = noProxy
	}
	injectedKeys := []string{
		"HTTP_PROXY",
		"HTTPS_PROXY",
		"ALL_PROXY",
		"NO_PROXY",
		"NODE_USE_ENV_PROXY",
	}

	if profile != nil {
		overrides["USERPROFILE"] = dirs.Home
		overrides["HOME"] = dirs.Home
		overrides["APPDATA"] = dirs.Roaming
		overrides["LOCALAPPDATA"] = dirs.Local
		overrides["XDG_CONFIG_HOME"] = dirs.Config
		overrides["XDG_DATA_HOME"] = dirs.Data
		overrides["XDG_CACHE_HOME"] = dirs.Cache
		overrides["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"] = "1"
		injectedKeys = append(injectedKeys,
			"USERPROFILE",
			"HOME",
			"APPDATA",
			"LOCALAPPDATA",
			"XDG_CONFIG_HOME",
			"XDG_DATA_HOME",
			"XDG_CACHE_HOME",
			"AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
		)

		if profile.InheritGitSSH && hostHome != "" {
			hostGitCfg := filepath.Join(hostHome, ".gitconfig")
			if fileExistsSimple(hostGitCfg) {
				overrides["GIT_CONFIG_GLOBAL"] = hostGitCfg
				injectedKeys = append(injectedKeys, "GIT_CONFIG_GLOBAL")
			}
			hostSSHConfig := filepath.Join(hostHome, ".ssh", "config")
			if fileExistsSimple(hostSSHConfig) && strings.TrimSpace(os.Getenv("GIT_SSH_COMMAND")) == "" {
				overrides["GIT_SSH_COMMAND"] = fmt.Sprintf("ssh -F \"%s\"", hostSSHConfig)
				injectedKeys = append(injectedKeys, "GIT_SSH_COMMAND")
			}
		}
	}

	// 大小写无关过滤掉需要覆盖的旧环境变量，保证环境块无重复键
	overrideUpper := make(map[string]bool, len(overrides))
	for k := range overrides {
		overrideUpper[strings.ToUpper(k)] = true
	}

	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			out = append(out, entry)
			continue
		}
		keyUpper := strings.ToUpper(entry[:eq])
		if overrideUpper[keyUpper] {
			continue
		}
		out = append(out, entry)
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+overrides[k])
	}
	return out, injectedKeys
}
