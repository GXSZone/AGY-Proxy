package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/desktop"
	"github.com/agy-proxy/agy-proxy/internal/detector"
	"github.com/agy-proxy/agy-proxy/internal/diag"
	"github.com/agy-proxy/agy-proxy/internal/i18n"
	"github.com/agy-proxy/agy-proxy/internal/integrity"
	"github.com/agy-proxy/agy-proxy/internal/launcher"
	"github.com/agy-proxy/agy-proxy/internal/proxy"
	"github.com/agy-proxy/agy-proxy/internal/tray"
	"github.com/agy-proxy/agy-proxy/internal/webui"
)

// 构建时可通过 -ldflags "-X main.version=... -X main.commit=... -X main.buildDate=..." 注入发布版本信息。
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

type globalFlags struct {
	JSON       bool
	ConfigDir  string
	NoRegistry bool
	Web        bool
}

type exitError struct {
	Code int
	Err  error
}

func (e *exitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

func cmdVersion(gFlags globalFlags, stdout io.Writer) error {
	if gFlags.JSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]string{
			"version":    version,
			"commit":     commit,
			"build_date": buildDate,
		})
	}
	_, err := fmt.Fprintf(stdout, "AGY-Proxy %s (commit %s, built %s)\n", version, commit, buildDate)
	return err
}

func main() {
	code := runApp(os.Args[1:], os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runApp(rawArgs []string, stdout, stderr io.Writer) int {
	gFlags, rest, err := extractGlobalFlags(rawArgs)
	if err != nil {
		fmt.Fprintf(stderr, "参数错误: %v\n", err)
		return 2
	}

	if strings.TrimSpace(gFlags.ConfigDir) != "" {
		_ = os.Setenv(config.ConfigDirEnvVar, strings.TrimSpace(gFlags.ConfigDir))
	}
	if gFlags.NoRegistry {
		_ = os.Setenv(diag.NoRegistryEnvVar, "1")
	}

	if len(rest) == 0 {
		if err := runTrayMode(gFlags, stdout, stderr); err != nil {
			var ee *exitError
			if errors.As(err, &ee) {
				if ee.Err != nil {
					fmt.Fprintln(stderr, ee.Err.Error())
				}
				return ee.Code
			}
			fmt.Fprintf(stderr, "启动桌面托盘失败: %v\n", err)
			return 1
		}
		return 0
	}

	sub := rest[0]
	subArgs := rest[1:]

	switch sub {
	case "help", "--help", "-h":
		fmt.Fprint(stdout, i18n.CLIHelpText())
		return 0
	case "version", "--version", "-v":
		err = cmdVersion(gFlags, stdout)
	case "config":
		err = cmdConfig(gFlags, subArgs, stdout, stderr)
	case "detect":
		err = cmdDetect(gFlags, subArgs, stdout, stderr)
	case "integrity":
		err = cmdIntegrity(gFlags, subArgs, stdout, stderr)
	case "serve":
		err = cmdServe(gFlags, subArgs, stdout, stderr)
	case "diag":
		err = cmdDiag(gFlags, subArgs, stdout, stderr)
	case "profile":
		err = cmdProfile(gFlags, subArgs, stdout, stderr)
	case "launch":
		err = cmdLaunch(gFlags, subArgs, stdout, stderr)
	case "ide":
		err = cmdIDE(gFlags, subArgs, stdout, stderr)
	case "cli":
		err = cmdCLI(gFlags, subArgs, stdout, stderr)
	case "i18n":
		err = cmdI18n(gFlags, subArgs, stdout, stderr)
	case "run":
		err = cmdRun(gFlags, subArgs, stdout, stderr)
	default:
		err = &exitError{
			Code: 2,
			Err:  fmt.Errorf("未知子命令 %q；请运行 agy-proxy help 查看帮助", sub),
		}
	}

	if err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			if ee.Err != nil {
				fmt.Fprintln(stderr, ee.Err.Error())
			}
			return ee.Code
		}
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	return 0
}

// extractGlobalFlags 在遇到 "--" 前提取通用标志，允许全局标志出现在子命令前或子命令后。
func extractGlobalFlags(args []string) (globalFlags, []string, error) {
	var gf globalFlags
	rest := make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		switch {
		case a == "--json" || a == "-json":
			gf.JSON = true
		case a == "--no-registry" || a == "-no-registry":
			gf.NoRegistry = true
		case a == "--web" || a == "-web":
			gf.Web = true
		case a == "--config-dir" || a == "-config-dir":
			if i+1 >= len(args) || args[i+1] == "--" {
				return gf, nil, errors.New("--config-dir 缺少目录参数")
			}
			i++
			gf.ConfigDir = args[i]
		case strings.HasPrefix(a, "--config-dir="):
			gf.ConfigDir = strings.TrimPrefix(a, "--config-dir=")
		case strings.HasPrefix(a, "-config-dir="):
			gf.ConfigDir = strings.TrimPrefix(a, "-config-dir=")
		default:
			rest = append(rest, a)
		}
	}
	return gf, rest, nil
}

func resolvePaths(gf globalFlags) (cfgDir, cfgPath string, noReg bool, err error) {
	if strings.TrimSpace(gf.ConfigDir) != "" {
		cfgDir = filepath.Clean(strings.TrimSpace(gf.ConfigDir))
	} else {
		cfgDir, err = config.ResolveConfigDir()
		if err != nil {
			return "", "", false, err
		}
	}
	cfgPath = filepath.Join(cfgDir, config.ConfigFileName)
	noReg = gf.NoRegistry || os.Getenv(diag.NoRegistryEnvVar) == "1"
	return cfgDir, cfgPath, noReg, nil
}

func newSubFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return &exitError{Code: 2, Err: err}
	}
	return nil
}

func printJSON(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

// --- 桌面托盘模式（无子命令入口） ---

func runTrayMode(gf globalFlags, stdout, stderr io.Writer) error {
	cfgDir, cfgPath, noReg, err := resolvePaths(gf)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("加载配置失败 (%s): %w", cfgPath, err)
	}
	if _, statErr := os.Stat(cfgPath); errors.Is(statErr, os.ErrNotExist) {
		_ = config.Save(cfgPath, cfg)
	}

	gw, err := proxy.NewGateway(cfg.ListenAddr, cfg.Upstream)
	if err != nil {
		return err
	}
	if err := gw.Start(); err != nil {
		// 若默认固定端口被占用，回退随机回环端口保障托盘可用
		gwFallback, fbErr := proxy.NewGateway("127.0.0.1:0", cfg.Upstream)
		if fbErr != nil {
			return err
		}
		if startErr := gwFallback.Start(); startErr != nil {
			return err
		}
		gw = gwFallback
	}

	token, err := webui.GenerateToken()
	if err != nil {
		_ = gw.Stop(context.Background())
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	srv, err := webui.NewServer(webui.Options{
		ListenAddr: "127.0.0.1:0",
		ConfigDir:  cfgDir,
		ConfigPath: cfgPath,
		Token:      token,
		NoRegistry: noReg,
		Gateway:    gw,
		Config:     cfg,
		OnShutdown: func() {
			cancel()
		},
	})
	if err != nil {
		_ = gw.Stop(context.Background())
		return err
	}
	if err := srv.Start(); err != nil {
		_ = gw.Stop(context.Background())
		return err
	}

	_ = launcher.SaveRuntimeState(cfgDir, &launcher.RuntimeState{
		PID:        os.Getpid(),
		ListenAddr: gw.ListenAddr(),
		WebUIAddr:  srv.Addr(),
	})

	dashURL := tray.BuildDashboardURL(srv.Addr(), srv.Token())
	if gf.Web {
		if openErr := tray.OpenDashboard(dashURL, cfgDir); openErr != nil {
			fmt.Fprintf(stderr, "提示: 无法自动打开浏览器 (%v)，请手动访问控制面板: %s\n", openErr, dashURL)
		}
		fmt.Fprintf(stdout, "AGY-Proxy Web 控制台与托盘已就绪: %s\n", dashURL)
	} else {
		fmt.Fprintf(stdout, "AGY-Proxy 原生桌面与托盘已就绪 (API: %s)\n", dashURL)
	}

	launchOne := func(tid detector.TargetID) error {
		curCfg, lErr := config.Load(cfgPath)
		if lErr != nil {
			curCfg = cfg
		}
		targets, dErr := detector.DetectAll(context.Background(), curCfg, detector.DetectOptions{NoRegistry: noReg})
		if dErr != nil {
			return dErr
		}
		for _, t := range targets {
			if t.ID == tid {
				opts := launcher.DefaultLaunchOptions()
				opts.ConfigDir = cfgDir
				opts.NoRegistry = noReg
				if addr := gw.ListenAddr(); addr != "" {
					opts.ProxyAddr = addr
				}
				if tid == detector.TargetDesktop && curCfg.Localization.AutoAttachDesktopCDP {
					opts.CDPPort = curCfg.Localization.DesktopCDPPort
				}
				_, err := launcher.LaunchTarget(context.Background(), t, curCfg, opts)
				return err
			}
		}
		return fmt.Errorf("未找到目标程序 %s", tid)
	}

	var desktopCtrl desktop.Controller
	if !gf.Web {
		desktopCtrl = newDesktopAdapter(srv, cfgDir, cfgPath, noReg)
	}

	trayErr := tray.Run(ctx, tray.Options{
		Tooltip: "AGY-Proxy — Antigravity 定向代理与汉化助手",
		Desktop: desktopCtrl,
		CloseToTray: func() bool {
			cur, lErr := config.Load(cfgPath)
			if lErr != nil {
				return true
			}
			return cur.UI.CloseToTray
		},
		Callbacks: tray.Callbacks{
			OnOpenDashboard: func() {
				_ = tray.OpenDashboard(dashURL, cfgDir)
			},
			IsGatewayActive: func() bool {
				return srv.IsGatewayRunning()
			},
			OnToggleGateway: func() (bool, error) {
				running, _, err := srv.ToggleGateway(context.Background(), "toggle")
				return running, err
			},
			OnLaunchDesktop: func() error { return launchOne(detector.TargetDesktop) },
			OnLaunchIDE:     func() error { return launchOne(detector.TargetIDE) },
			OnRunDiag: func() (string, error) {
				curCfg, lErr := config.Load(cfgPath)
				if lErr != nil {
					curCfg = cfg
				}
				rep := diag.RunDiagnosticsWithOptions(context.Background(), gw, curCfg, diag.DiagOptions{
					ScanUpstreams: true,
					NoRegistry:    noReg,
					Timeout:       4 * time.Second,
				})
				return fmt.Sprintf("总体状态: %s", rep.OverallStatus), nil
			},
			OnExit: func() {
				cancel()
			},
		},
	})

	stopCtx, stopCancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer stopCancel()
	_ = srv.Stop(stopCtx)
	_ = gw.Stop(stopCtx)
	_ = launcher.ClearRuntimeState(cfgDir)

	if errors.Is(trayErr, context.Canceled) {
		return nil
	}
	return trayErr
}

// --- 1. config init|show|set ---

func cmdConfig(gf globalFlags, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return &exitError{Code: 2, Err: errors.New("config 需要子命令: init | show | set")}
	}
	_, cfgPath, _, err := resolvePaths(gf)
	if err != nil {
		return err
	}

	switch args[0] {
	case "init":
		fs := newSubFlagSet("config init", stderr)
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		cfg := config.DefaultConfig()
		if err := config.Save(cfgPath, cfg); err != nil {
			return fmt.Errorf("初始化配置失败: %w", err)
		}
		if gf.JSON {
			return printJSON(stdout, cfg.Redacted())
		}
		fmt.Fprintf(stdout, "已初始化默认配置: %s\n", cfgPath)
		return nil

	case "show":
		fs := newSubFlagSet("config show", stderr)
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		cfg, err := config.Load(cfgPath)
		if err != nil {
			return fmt.Errorf("读取配置失败 (%s): %w", cfgPath, err)
		}
		red := cfg.Redacted()
		if gf.JSON {
			return printJSON(stdout, red)
		}
		b, _ := json.MarshalIndent(red, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return nil

	case "set":
		fs := newSubFlagSet("config set", stderr)
		listenAddr := fs.String("listen", "", "本地代理监听地址")
		upType := fs.String("upstream-type", "", "上游代理类型 (http|socks5|空)")
		upHost := fs.String("upstream-host", "", "上游代理主机")
		upPort := fs.Int("upstream-port", 0, "上游代理端口")
		upUser := fs.String("upstream-user", "", "上游代理用户名")
		upPass := fs.String("upstream-pass", "", "上游代理密码")
		bypassCSV := fs.String("bypass-hosts", "", "直连绕过列表（逗号分隔）")
		cdpPort := fs.Int("cdp-port", 0, "桌面端 CDP 调试端口")
		customDict := fs.String("custom-dict", "", "自定义中文词典路径")
		var targetOverrides stringSliceFlag
		fs.Var(&targetOverrides, "target-override", "目标路径覆盖 (<id>=<path>)")

		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}

		setFlags := make(map[string]bool)
		fs.Visit(func(f *flag.Flag) {
			setFlags[f.Name] = true
		})

		cfg, err := config.Load(cfgPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				cfg = config.DefaultConfig()
			} else {
				return fmt.Errorf("加载现有配置失败: %w", err)
			}
		}

		if setFlags["listen"] {
			cfg.ListenAddr = *listenAddr
		}
		if setFlags["upstream-type"] {
			cfg.Upstream.Type = *upType
		}
		if setFlags["upstream-host"] {
			cfg.Upstream.Host = *upHost
		}
		if setFlags["upstream-port"] {
			cfg.Upstream.Port = *upPort
		}
		if setFlags["upstream-user"] {
			cfg.Upstream.Username = *upUser
		}
		if setFlags["upstream-pass"] {
			cfg.Upstream.Password = *upPass
		}
		if setFlags["bypass-hosts"] {
			parts := strings.Split(*bypassCSV, ",")
			cleaned := make([]string, 0, len(parts))
			for _, p := range parts {
				if t := strings.TrimSpace(p); t != "" {
					cleaned = append(cleaned, t)
				}
			}
			cfg.BypassHosts = cleaned
		}
		if setFlags["cdp-port"] {
			cfg.Localization.DesktopCDPPort = *cdpPort
		}
		if setFlags["custom-dict"] {
			cfg.Localization.CustomDictPath = *customDict
		}
		if len(targetOverrides) > 0 {
			if cfg.TargetOverrides == nil {
				cfg.TargetOverrides = make(map[string]string)
			}
			for _, item := range targetOverrides {
				eq := strings.IndexByte(item, '=')
				if eq <= 0 {
					return &exitError{Code: 2, Err: fmt.Errorf("无效 --target-override 参数 %q，格式应为 <target_id>=<path>", item)}
				}
				tid := strings.TrimSpace(item[:eq])
				val := strings.TrimSpace(item[eq+1:])
				if val == "" {
					delete(cfg.TargetOverrides, tid)
				} else {
					cfg.TargetOverrides[tid] = val
				}
			}
		}

		if err := cfg.Validate(); err != nil {
			return &exitError{Code: 2, Err: fmt.Errorf("配置参数校验失败: %w", err)}
		}
		if err := config.Save(cfgPath, cfg); err != nil {
			return fmt.Errorf("保存配置失败: %w", err)
		}
		red := cfg.Redacted()
		if gf.JSON {
			return printJSON(stdout, red)
		}
		b, _ := json.MarshalIndent(red, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return nil

	default:
		return &exitError{Code: 2, Err: fmt.Errorf("未知 config 子命令 %q", args[0])}
	}
}

// --- 2. detect ---

func cmdDetect(gf globalFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("detect", stderr)
	targetFilter := fs.String("target", "", "仅输出指定目标 (antigravity|antigravity_ide|agy)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	tid := strings.TrimSpace(*targetFilter)
	if tid != "" && !isValidTarget(tid) {
		return &exitError{Code: 2, Err: invalidTargetErr(tid)}
	}

	_, cfgPath, noReg, err := resolvePaths(gf)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("加载配置失败: %w", err)
	}

	targets, err := detector.DetectAll(context.Background(), cfg, detector.DetectOptions{NoRegistry: noReg})
	if err != nil {
		return err
	}
	if tid != "" {
		var filtered []detector.TargetStatus
		for _, t := range targets {
			if string(t.ID) == tid {
				filtered = append(filtered, t)
			}
		}
		targets = filtered
	}
	if targets == nil {
		targets = []detector.TargetStatus{}
	}

	if gf.JSON {
		return printJSON(stdout, map[string]any{"targets": targets})
	}
	for _, t := range targets {
		fmt.Fprintf(stdout, "[%s] %s | 已安装=%v | 运行中=%v | 版本=%s | 路径=%s\n",
			t.ID, t.DisplayName, t.Installed, t.Running, t.Version, t.ExecutablePath)
	}
	return nil
}

// --- 3. integrity snapshot|verify ---

type cliSnapshotSummary struct {
	TargetID        detector.TargetID `json:"target_id"`
	RootDir         string            `json:"root_dir"`
	FileCount       int               `json:"file_count"`
	CoreBinaryCount int               `json:"core_binary_count"`
}

type cliSnapshotResponse struct {
	CapturedAt time.Time            `json:"captured_at"`
	Snapshots  []cliSnapshotSummary `json:"snapshots"`
}

func cmdIntegrity(gf globalFlags, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return &exitError{Code: 2, Err: errors.New("integrity 需要子命令: snapshot | verify")}
	}
	cfgDir, cfgPath, noReg, err := resolvePaths(gf)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("加载配置失败: %w", err)
	}

	switch args[0] {
	case "snapshot":
		fs := newSubFlagSet("integrity snapshot", stderr)
		outPath := fs.String("out", "", "基线输出文件路径")
		targetFilter := fs.String("target", "", "仅采集指定目标")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		tid := strings.TrimSpace(*targetFilter)
		if tid != "" && !isValidTarget(tid) {
			return &exitError{Code: 2, Err: invalidTargetErr(tid)}
		}
		targets, err := detector.DetectAll(context.Background(), cfg, detector.DetectOptions{NoRegistry: noReg})
		if err != nil {
			return err
		}
		if tid != "" {
			var sub []detector.TargetStatus
			for _, t := range targets {
				if string(t.ID) == tid {
					sub = append(sub, t)
				}
			}
			targets = sub
		}
		bundle, err := integrity.CaptureAll(context.Background(), targets)
		if err != nil {
			return err
		}

		dst := strings.TrimSpace(*outPath)
		if dst == "" {
			dst = filepath.Join(cfgDir, "baseline.json")
		}
		if err := writeJSONAtomic(dst, bundle); err != nil {
			return fmt.Errorf("写入基线文件失败: %w", err)
		}

		resp := cliSnapshotResponse{
			CapturedAt: bundle.CapturedAt,
			Snapshots:  make([]cliSnapshotSummary, 0, len(bundle.Snapshots)),
		}
		for _, snap := range bundle.Snapshots {
			coreCount := 0
			for _, e := range snap.Entries {
				if e.IsCoreBinary {
					coreCount++
				}
			}
			resp.Snapshots = append(resp.Snapshots, cliSnapshotSummary{
				TargetID:        snap.TargetID,
				RootDir:         snap.RootDir,
				FileCount:       snap.TotalFiles,
				CoreBinaryCount: coreCount,
			})
		}
		if gf.JSON {
			return printJSON(stdout, resp)
		}
		fmt.Fprintf(stdout, "已采集 %d 个目标 SHA-256 基线至 %s\n", len(resp.Snapshots), dst)
		return nil

	case "verify":
		fs := newSubFlagSet("integrity verify", stderr)
		basePath := fs.String("baseline", "", "基线文件路径")
		targetFilter := fs.String("target", "", "仅校验指定目标")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		tid := strings.TrimSpace(*targetFilter)
		if tid != "" && !isValidTarget(tid) {
			return &exitError{Code: 2, Err: invalidTargetErr(tid)}
		}
		src := strings.TrimSpace(*basePath)
		if src == "" {
			src = filepath.Join(cfgDir, "baseline.json")
		}
		bundle, err := readBaselineBundle(src)
		if err != nil {
			return fmt.Errorf("读取基线文件失败 (%s): %w", src, err)
		}
		if tid != "" {
			var sub []*integrity.Snapshot
			for _, s := range bundle.Snapshots {
				if s != nil && string(s.TargetID) == tid {
					sub = append(sub, s)
				}
			}
			bundle.Snapshots = sub
			if len(sub) == 0 {
				return fmt.Errorf("基线中不包含目标 %s 的快照", tid)
			}
		}

		targets, err := detector.DetectAll(context.Background(), cfg, detector.DetectOptions{NoRegistry: noReg})
		if err != nil {
			return err
		}
		report, err := integrity.VerifyAll(context.Background(), bundle, targets)
		if err != nil {
			return err
		}
		if gf.JSON {
			_ = printJSON(stdout, report)
		} else {
			fmt.Fprintf(stdout, "完整性校验完成: all_intact=%v all_core_intact=%v\n", report.AllIntact, report.AllCoreIntact)
		}
		if !report.AllIntact {
			return &exitError{Code: 1, Err: errors.New("检测到软件安装目录文件与基线存在差异")}
		}
		return nil

	default:
		return &exitError{Code: 2, Err: fmt.Errorf("未知 integrity 子命令 %q", args[0])}
	}
}

// --- 4. serve ---

type serveReadyDTO struct {
	ListenAddr string `json:"listen_addr"`
	WebUIAddr  string `json:"webui_addr"`
	Token      string `json:"token"`
	PID        int    `json:"pid"`
}

func cmdServe(gf globalFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("serve", stderr)
	headless := fs.Bool("headless", false, "无界面守护运行（不弹出托盘或浏览器）")
	listenFlag := fs.String("listen", "", "本地代理网关监听地址")
	webuiAddr := fs.String("webui-addr", "127.0.0.1:0", "WebUI 控制面板监听地址")
	tokenFlag := fs.String("token", "", "API 控制令牌")
	readyFile := fs.String("ready-file", "", "就绪元数据输出路径")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	cfgDir, cfgPath, noReg, err := resolvePaths(gf)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("加载配置失败 (%s): %w", cfgPath, err)
	}

	listenAddr := strings.TrimSpace(*listenFlag)
	if listenAddr == "" {
		listenAddr = cfg.ListenAddr
	}
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = config.DefaultListenAddr
	}

	gw, err := proxy.NewGateway(listenAddr, cfg.Upstream)
	if err != nil {
		return err
	}
	if err := gw.Start(); err != nil {
		return fmt.Errorf("启动本地代理网关失败: %w", err)
	}

	token := strings.TrimSpace(*tokenFlag)
	if token == "" {
		token, err = webui.GenerateToken()
		if err != nil {
			_ = gw.Stop(context.Background())
			return err
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	srv, err := webui.NewServer(webui.Options{
		ListenAddr: strings.TrimSpace(*webuiAddr),
		ConfigDir:  cfgDir,
		ConfigPath: cfgPath,
		Token:      token,
		NoRegistry: noReg,
		Gateway:    gw,
		Config:     cfg,
		OnShutdown: func() {
			cancel()
		},
	})
	if err != nil {
		_ = gw.Stop(context.Background())
		return err
	}
	if err := srv.Start(); err != nil {
		_ = gw.Stop(context.Background())
		return fmt.Errorf("启动 WebUI 服务失败: %w", err)
	}

	ready := serveReadyDTO{
		ListenAddr: gw.ListenAddr(),
		WebUIAddr:  srv.Addr(),
		Token:      srv.Token(),
		PID:        os.Getpid(),
	}

	_ = launcher.SaveRuntimeState(cfgDir, &launcher.RuntimeState{
		PID:        ready.PID,
		ListenAddr: ready.ListenAddr,
		WebUIAddr:  ready.WebUIAddr,
	})

	if err := printJSON(stdout, ready); err != nil {
		stopCtx, sCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Stop(stopCtx)
		_ = gw.Stop(stopCtx)
		sCancel()
		_ = launcher.ClearRuntimeState(cfgDir)
		return err
	}
	if f, ok := stdout.(interface{ Sync() error }); ok {
		_ = f.Sync()
	}

	if rf := strings.TrimSpace(*readyFile); rf != "" {
		if wErr := writeJSONAtomic(rf, ready); wErr != nil {
			stopCtx, sCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = srv.Stop(stopCtx)
			_ = gw.Stop(stopCtx)
			sCancel()
			_ = launcher.ClearRuntimeState(cfgDir)
			return fmt.Errorf("写入 ready-file 失败: %w", wErr)
		}
	}
	_ = headless

	<-ctx.Done()

	stopCtx, stopCancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer stopCancel()
	_ = srv.Stop(stopCtx)
	_ = gw.Stop(stopCtx)
	_ = launcher.ClearRuntimeState(cfgDir)
	return nil
}

// --- 5. diag ---

func cmdDiag(gf globalFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("diag", stderr)
	probeURL := fs.String("probe-url", "", "可选 Level 3 端到端探针 URL")
	scanUpstreams := fs.Bool("scan-upstreams", true, "是否只读扫描本机候选上游端口")
	timeoutFlag := fs.Duration("timeout", 8*time.Second, "诊断总超时时间")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *timeoutFlag <= 0 {
		return &exitError{Code: 2, Err: errors.New("--timeout 必须大于 0")}
	}

	cfgDir, cfgPath, noReg, err := resolvePaths(gf)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("加载配置失败: %w", err)
	}

	// 只要存在有效的活跃 runtime.json（serve 仍在运行且 ListenAddr 存活），优先使用 rt.ListenAddr 进行 Level 1 探测；无活跃态时回退 cfg.ListenAddr
	if rt, _ := launcher.LoadActiveRuntimeState(cfgDir); rt != nil && strings.TrimSpace(rt.ListenAddr) != "" {
		cfg.ListenAddr = strings.TrimSpace(rt.ListenAddr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeoutFlag)
	defer cancel()

	report := diag.RunDiagnosticsWithOptions(ctx, nil, cfg, diag.DiagOptions{
		ProbeURL:      strings.TrimSpace(*probeURL),
		ScanUpstreams: *scanUpstreams,
		NoRegistry:    noReg,
		Timeout:       *timeoutFlag,
	})

	if gf.JSON {
		_ = printJSON(stdout, report)
	} else {
		fmt.Fprintf(stdout, "诊断总体状态: %s\n", report.OverallStatus)
		for _, c := range report.Checks {
			fmt.Fprintf(stdout, "  - %-20s [%s] (%dms): %s\n", c.Name, c.Status, c.LatencyMs, c.Detail)
		}
	}

	if report.OverallStatus != diag.OverallHealthy {
		return &exitError{Code: 1, Err: fmt.Errorf("诊断未通过: overall_status=%s", report.OverallStatus)}
	}
	return nil
}

// --- 6. profile list|create|update|delete|show ---

func cmdProfile(gf globalFlags, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return &exitError{Code: 2, Err: errors.New("profile 需要子命令: list | create | update | delete | show")}
	}
	cfgDir, _, noReg, err := resolvePaths(gf)
	if err != nil {
		return err
	}

	switch args[0] {
	case "list":
		fs := newSubFlagSet("profile list", stderr)
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		list, err := launcher.ListProfiles(cfgDir)
		if err != nil {
			return err
		}
		redacted := make([]launcher.Profile, 0, len(list))
		for i := range list {
			redacted = append(redacted, *list[i].Redacted())
		}
		if gf.JSON {
			return printJSON(stdout, map[string]any{"profiles": redacted})
		}
		for _, p := range redacted {
			fmt.Fprintf(stdout, "%s\t%s\tmode=%s\troot=%s\n", p.ID, p.Name, p.UpstreamMode, p.RootDir)
		}
		return nil

	case "create":
		fs := newSubFlagSet("profile create", stderr)
		id := fs.String("id", "", "Profile ID")
		name := fs.String("name", "", "显示名称")
		note := fs.String("note", "", "备注")
		upMode := fs.String("upstream-mode", launcher.UpstreamModeGlobal, "上游模式 (global|custom)")
		upType := fs.String("upstream-type", "", "专属上游类型 (http|socks5)")
		upHost := fs.String("upstream-host", "", "专属上游主机")
		upPort := fs.Int("upstream-port", 0, "专属上游端口")
		upUser := fs.String("upstream-user", "", "专属上游用户名")
		upPass := fs.String("upstream-pass", "", "专属上游密码")
		inheritGit := fs.Bool("inherit-git-ssh", false, "继承宿主 Git/SSH 配置")
		localization := fs.Bool("localization", false, "继承中文汉化")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}

		prof := launcher.Profile{
			ID:                  *id,
			Name:                *name,
			Note:                *note,
			UpstreamMode:        *upMode,
			InheritGitSSH:       *inheritGit,
			LocalizationEnabled: *localization,
		}
		if strings.EqualFold(strings.TrimSpace(*upMode), launcher.UpstreamModeCustom) || strings.TrimSpace(*upType) != "" {
			prof.CustomUpstream = &config.UpstreamConfig{
				Type:     *upType,
				Host:     *upHost,
				Port:     *upPort,
				Username: *upUser,
				Password: *upPass,
			}
		}

		created, err := launcher.CreateProfile(cfgDir, prof)
		if err != nil {
			return err
		}
		red := created.Redacted()
		if gf.JSON {
			return printJSON(stdout, red)
		}
		fmt.Fprintf(stdout, "已创建 Profile %s (%s)\n", red.ID, red.RootDir)
		return nil

	case "update":
		fs := newSubFlagSet("profile update", stderr)
		id := fs.String("id", "", "Profile ID")
		name := fs.String("name", "", "显示名称")
		note := fs.String("note", "", "备注")
		upMode := fs.String("upstream-mode", "", "上游模式 (global|custom)")
		upType := fs.String("upstream-type", "", "专属上游类型 (http|socks5)")
		upHost := fs.String("upstream-host", "", "专属上游主机")
		upPort := fs.Int("upstream-port", 0, "专属上游端口")
		upUser := fs.String("upstream-user", "", "专属上游用户名")
		upPass := fs.String("upstream-pass", "", "专属上游密码")
		clearPass := fs.Bool("clear-upstream-pass", false, "清空已存专属上游密码")
		inheritGit := fs.Bool("inherit-git-ssh", false, "继承宿主 Git/SSH 配置")
		localization := fs.Bool("localization", false, "继承中文汉化")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		targetID := strings.TrimSpace(*id)
		if targetID == "" && fs.NArg() > 0 {
			targetID = strings.TrimSpace(fs.Arg(0))
		}
		if targetID == "" {
			return &exitError{Code: 2, Err: errors.New("profile update 需要 --id")}
		}
		existing, err := launcher.GetProfile(cfgDir, targetID)
		if err != nil {
			return err
		}

		setFlags := make(map[string]bool)
		fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

		next := *existing.Clone()
		if setFlags["name"] {
			next.Name = *name
		}
		if setFlags["note"] {
			next.Note = *note
		}
		if setFlags["inherit-git-ssh"] {
			next.InheritGitSSH = *inheritGit
		}
		if setFlags["localization"] {
			next.LocalizationEnabled = *localization
		}
		if setFlags["upstream-mode"] {
			next.UpstreamMode = *upMode
		}
		if strings.EqualFold(strings.TrimSpace(next.UpstreamMode), launcher.UpstreamModeCustom) {
			var prevUp config.UpstreamConfig
			if existing.CustomUpstream != nil {
				prevUp = *existing.CustomUpstream
			}
			nextUp := prevUp
			if setFlags["upstream-type"] {
				nextUp.Type = *upType
			}
			if setFlags["upstream-host"] {
				nextUp.Host = *upHost
			}
			if setFlags["upstream-port"] {
				nextUp.Port = *upPort
			}
			if setFlags["upstream-user"] {
				nextUp.Username = *upUser
			}
			switch {
			case setFlags["upstream-pass"]:
				nextUp.Password = *upPass
				nextUp.PasswordSet = *upPass != ""
			case *clearPass:
				nextUp.Password = ""
				nextUp.PasswordSet = false
			case existing.CustomUpstream != nil &&
				strings.EqualFold(strings.TrimSpace(prevUp.Type), strings.TrimSpace(nextUp.Type)) &&
				strings.EqualFold(strings.TrimSpace(prevUp.Host), strings.TrimSpace(nextUp.Host)) &&
				prevUp.Port == nextUp.Port &&
				(prevUp.PasswordSet || prevUp.Password != ""):
				nextUp.Password = ""
				nextUp.PasswordSet = true
			default:
				nextUp.Password = ""
				nextUp.PasswordSet = false
			}
			next.CustomUpstream = &nextUp
		} else {
			next.CustomUpstream = nil
		}

		updated, err := launcher.UpdateProfile(cfgDir, next)
		if err != nil {
			return err
		}
		red := updated.Redacted()
		if gf.JSON {
			return printJSON(stdout, red)
		}
		fmt.Fprintf(stdout, "已更新 Profile %s (%s)\n", red.ID, red.Name)
		return nil

	case "show":
		fs := newSubFlagSet("profile show", stderr)
		id := fs.String("id", "", "Profile ID")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		targetID := strings.TrimSpace(*id)
		if targetID == "" && fs.NArg() > 0 {
			targetID = strings.TrimSpace(fs.Arg(0))
		}
		if targetID == "" {
			return &exitError{Code: 2, Err: errors.New("profile show 需要 --id")}
		}
		prof, err := launcher.GetProfile(cfgDir, targetID)
		if err != nil {
			return err
		}
		red := prof.Redacted()
		if gf.JSON {
			return printJSON(stdout, red)
		}
		b, _ := json.MarshalIndent(red, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return nil

	case "delete":
		fs := newSubFlagSet("profile delete", stderr)
		id := fs.String("id", "", "Profile ID")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		targetID := strings.TrimSpace(*id)
		if targetID == "" && fs.NArg() > 0 {
			targetID = strings.TrimSpace(fs.Arg(0))
		}
		if targetID == "" {
			return &exitError{Code: 2, Err: errors.New("profile delete 需要 --id")}
		}
		if err := launcher.DeleteProfile(context.Background(), cfgDir, targetID, launcher.ProfileActiveOptions{NoRegistry: noReg}); err != nil {
			return err
		}
		if gf.JSON {
			return printJSON(stdout, map[string]any{"deleted": targetID})
		}
		fmt.Fprintf(stdout, "已删除 Profile %s\n", targetID)
		return nil

	default:
		return &exitError{Code: 2, Err: fmt.Errorf("未知 profile 子命令 %q", args[0])}
	}
}

// --- 7. launch ---

func cmdLaunch(gf globalFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("launch", stderr)
	targetFlag := fs.String("target", "", "目标程序 (antigravity|antigravity_ide|agy)")
	profileFlag := fs.String("profile", "", "多开账号 Profile ID")
	proxyAddr := fs.String("proxy-addr", "", "显式指定本地代理地址")
	cdpPort := fs.Int("cdp-port", -1, "桌面端 CDP 调试端口")
	dryRun := fs.Bool("dry-run", false, "仅输出构造的启动环境与参数，不拉起进程")
	wait := fs.Bool("wait", false, "等待目标进程退出")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	tid := strings.TrimSpace(*targetFlag)
	if !isValidTarget(tid) {
		return &exitError{Code: 2, Err: invalidTargetErr(tid)}
	}

	cfgDir, cfgPath, noReg, err := resolvePaths(gf)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("加载配置失败: %w", err)
	}

	targets, err := detector.DetectAll(context.Background(), cfg, detector.DetectOptions{NoRegistry: noReg})
	if err != nil {
		return err
	}
	var target detector.TargetStatus
	var found bool
	for _, t := range targets {
		if string(t.ID) == tid {
			target = t
			found = true
			break
		}
	}
	if !found || !target.Installed {
		return fmt.Errorf("目标 %s 未安装或无法定位可执行文件", tid)
	}

	opts := launcher.DefaultLaunchOptions()
	opts.ConfigDir = cfgDir
	opts.NoRegistry = noReg
	opts.ProfileID = strings.TrimSpace(*profileFlag)
	opts.ProxyAddr = strings.TrimSpace(*proxyAddr)
	opts.DryRun = *dryRun
	opts.Wait = *wait
	opts.ExtraArgs = fs.Args()

	cdpExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "cdp-port" {
			cdpExplicit = true
		}
	})
	if cdpExplicit {
		opts.CDPPort = *cdpPort
	}

	res, launchErr := launcher.LaunchTarget(context.Background(), target, cfg, opts)
	if res != nil {
		if res.Args == nil {
			res.Args = []string{}
		}
		if res.InjectedEnvKeys == nil {
			res.InjectedEnvKeys = []string{}
		}
		if gf.JSON {
			_ = printJSON(stdout, res)
		} else {
			for _, w := range res.Warnings {
				if strings.TrimSpace(w) != "" {
					fmt.Fprintf(stderr, "警告: %s\n", w)
				}
			}
			if launchErr == nil {
				fmt.Fprintf(stdout, "已启动 %s (PID=%d, 代理=%s)\n", res.TargetID, res.PID, res.ProxyAddr)
			}
		}
	}

	if launchErr != nil {
		if res != nil && opts.Wait && res.ExitCode != 0 {
			return &exitError{Code: res.ExitCode, Err: launchErr}
		}
		return launchErr
	}
	return nil
}

// --- 8. ide sync-proxy ---

func cmdIDE(gf globalFlags, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "sync-proxy" {
		return &exitError{Code: 2, Err: errors.New("ide 仅支持子命令: sync-proxy")}
	}
	fs := newSubFlagSet("ide sync-proxy", stderr)
	enable := fs.Bool("enable", false, "启用 IDE 用户级代理设置并备份原文件")
	disable := fs.Bool("disable", false, "禁用并还原 IDE 用户级代理设置")
	proxyAddr := fs.String("proxy-addr", "", "代理地址")
	if err := parseFlags(fs, args[1:]); err != nil {
		return err
	}
	if *enable == *disable {
		return &exitError{Code: 2, Err: errors.New("必须且只能指定 --enable 或 --disable 之一")}
	}

	cfgDir, cfgPath, _, err := resolvePaths(gf)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("加载配置失败: %w", err)
	}

	addr := strings.TrimSpace(*proxyAddr)
	if *enable && addr == "" {
		if rt, _ := launcher.LoadActiveRuntimeState(cfgDir); rt != nil && strings.TrimSpace(rt.ListenAddr) != "" {
			addr = rt.ListenAddr
		} else {
			addr = cfg.ListenAddr
		}
	}

	res, err := launcher.SyncIDEProxyWithConfigDir(cfgDir, "", addr, *enable)
	if err != nil {
		return err
	}
	if gf.JSON {
		return printJSON(stdout, res)
	}
	fmt.Fprintf(stdout, "IDE 代理配置已更新: settings=%s restored=%v\n", res.SettingsPath, res.Restored)
	return nil
}

// --- 9. cli shim ---

func cmdCLI(gf globalFlags, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "shim" {
		return &exitError{Code: 2, Err: errors.New("cli 仅支持子命令: shim")}
	}
	fs := newSubFlagSet("cli shim", stderr)
	install := fs.Bool("install", false, "安装用户级 CLI 隔离包装器 ("+launcher.DefaultCLIShimFileName+")")
	remove := fs.Bool("remove", false, "移除用户级 CLI shim ("+launcher.DefaultCLIShimFileName+")")
	checkEscape := fs.Bool("check-escape", false, "检测未走代理的逃逸 Antigravity CLI (agy) 进程")
	shimDir := fs.String("shim-dir", "", "自定义用户级 shim 目录")
	proxyAddr := fs.String("proxy-addr", "", "代理地址")
	if err := parseFlags(fs, args[1:]); err != nil {
		return err
	}

	modeCount := 0
	for _, b := range []bool{*install, *remove, *checkEscape} {
		if b {
			modeCount++
		}
	}
	if modeCount != 1 {
		return &exitError{Code: 2, Err: errors.New("cli shim 必须且只能指定 --install、--remove 或 --check-escape 之一")}
	}

	cfgDir, cfgPath, noReg, err := resolvePaths(gf)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("加载配置失败: %w", err)
	}

	switch {
	case *install:
		targets, err := detector.DetectAll(context.Background(), cfg, detector.DetectOptions{NoRegistry: noReg})
		if err != nil {
			return err
		}
		var agyExe string
		for _, t := range targets {
			if t.ID == detector.TargetCLI && t.Installed {
				agyExe = t.ExecutablePath
				break
			}
		}
		if agyExe == "" {
			return errors.New("未检测到 Antigravity CLI (agy)，无法安装用户级 CLI shim")
		}
		addr := strings.TrimSpace(*proxyAddr)
		if addr == "" {
			if rt, _ := launcher.LoadActiveRuntimeState(cfgDir); rt != nil && strings.TrimSpace(rt.ListenAddr) != "" {
				addr = rt.ListenAddr
			} else {
				addr = cfg.ListenAddr
			}
		}
		res, err := launcher.EnsureCLIShim(*shimDir, agyExe, addr, cfg.BypassHosts)
		if err != nil {
			return err
		}
		if gf.JSON {
			return printJSON(stdout, res)
		}
		fmt.Fprintf(stdout, "已生成用户级 CLI 隔离包装器 (%s): %s -> %s\n", launcher.DefaultCLIShimFileName, res.ShimPath, res.ProxyAddr)
		return nil

	case *remove:
		if err := launcher.RemoveCLIShim(*shimDir); err != nil {
			return err
		}
		resolvedDir := strings.TrimSpace(*shimDir)
		if resolvedDir == "" {
			if d, dErr := launcher.DefaultShimDir(); dErr == nil {
				resolvedDir = d
			}
		}
		res := launcher.CLIShimResult{
			ShimPath:         filepath.Join(resolvedDir, launcher.DefaultCLIShimFileName),
			EscapedProcesses: []detector.ProcessInfo{},
		}
		if gf.JSON {
			return printJSON(stdout, res)
		}
		fmt.Fprintf(stdout, "已移除用户级 shim: %s\n", res.ShimPath)
		return nil

	case *checkEscape:
		res, err := launcher.CheckEscape(context.Background(), cfg, detector.DetectOptions{NoRegistry: noReg})
		if err != nil {
			return err
		}
		if gf.JSON {
			return printJSON(stdout, res)
		}
		if len(res.EscapedProcesses) == 0 {
			fmt.Fprintln(stdout, "未发现未走代理的独立 Antigravity CLI (agy) 逃逸进程。")
		} else {
			fmt.Fprintf(stdout, "警告: 检测到 %d 个未配置代理的 Antigravity CLI (agy) 逃逸进程！\n", len(res.EscapedProcesses))
		}
		return nil
	}
	return nil
}

// --- 10. i18n apply|revert|status|boundaries ---

func cmdI18n(gf globalFlags, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return &exitError{Code: 2, Err: errors.New("i18n 需要子命令: apply | revert | status | boundaries")}
	}
	if args[0] == "boundaries" {
		fs := newSubFlagSet("i18n boundaries", stderr)
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		list := i18n.BoundaryMatrix()
		if gf.JSON {
			return printJSON(stdout, map[string]any{"targets": list})
		}
		for _, item := range list {
			fmt.Fprintf(stdout, "[%s] (%s) %s\n", item.TargetID, item.ModificationLevel, item.Mechanism)
		}
		return nil
	}

	action := args[0]
	if action != "apply" && action != "revert" && action != "status" {
		return &exitError{Code: 2, Err: fmt.Errorf("未知 i18n 子命令 %q", action)}
	}

	fs := newSubFlagSet("i18n "+action, stderr)
	targetFlag := fs.String("target", "", "目标程序 (antigravity|antigravity_ide|agy)")
	cdpPort := fs.Int("cdp-port", 0, "桌面端 CDP 调试端口")
	profileFlag := fs.String("profile", "", "可选隔离 Profile ID")
	if err := parseFlags(fs, args[1:]); err != nil {
		return err
	}

	tid := strings.TrimSpace(*targetFlag)
	if !isValidTarget(tid) {
		return &exitError{Code: 2, Err: invalidTargetErr(tid)}
	}

	cfgDir, cfgPath, _, err := resolvePaths(gf)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("加载配置失败: %w", err)
	}

	var dirs launcher.ProfileDirs
	if pid := strings.TrimSpace(*profileFlag); pid != "" {
		if _, pErr := launcher.GetProfile(cfgDir, pid); pErr != nil {
			return pErr
		}
		d, dErr := launcher.ResolveProfileDirs(cfgDir, pid)
		if dErr != nil {
			return dErr
		}
		dirs = d
	}

	var res *i18n.I18nActionResult
	switch detector.TargetID(tid) {
	case detector.TargetDesktop:
		port := *cdpPort
		if port == 0 && strings.TrimSpace(*profileFlag) == "" && cfg.Localization.DesktopCDPPort > 0 {
			port = cfg.Localization.DesktopCDPPort
		}
		dt := i18n.NewDesktopTranslator()
		switch action {
		case "apply":
			res, err = dt.Apply(context.Background(), dirs.DesktopData, port, cfg.Localization.CustomDictPath)
		case "revert":
			res, err = dt.Revert(context.Background(), dirs.DesktopData, port)
		case "status":
			res, err = dt.Status(context.Background(), dirs.DesktopData, port)
		}
	case detector.TargetIDE:
		switch action {
		case "apply":
			res, err = i18n.ApplyIDELocalization(dirs.Home, true)
		case "revert":
			res, err = i18n.RevertIDELocalization(dirs.Home)
		case "status":
			res, err = i18n.IDELocalizationStatus(dirs.Home)
		}
	case detector.TargetCLI:
		res = &i18n.I18nActionResult{
			TargetID:            "agy",
			Applied:             false,
			Mode:                i18n.ModeWrapperOnly,
			InstallDirUntouched: true,
			Detail:              fmt.Sprintf("Antigravity CLI (agy) 为静态编译 Go 二进制，严禁修改原程序；请通过 agy-proxy run 或用户级 %s 中文引导包装器使用", launcher.DefaultCLIShimFileName),
		}
	}

	if err != nil {
		return err
	}
	if gf.JSON {
		return printJSON(stdout, res)
	}
	fmt.Fprintf(stdout, "[%s] applied=%v mode=%s: %s\n", res.TargetID, res.Applied, res.Mode, res.Detail)
	return nil
}

// --- 11. run ---

func cmdRun(gf globalFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("run", stderr)
	profileFlag := fs.String("profile", "", "账号隔离 Profile ID")
	proxyAddr := fs.String("proxy-addr", "", "显式指定代理地址")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	cfgDir, cfgPath, noReg, err := resolvePaths(gf)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("加载配置失败: %w", err)
	}

	targets, err := detector.DetectAll(context.Background(), cfg, detector.DetectOptions{NoRegistry: noReg})
	if err != nil {
		return err
	}
	var cliTarget detector.TargetStatus
	found := false
	for _, t := range targets {
		if t.ID == detector.TargetCLI {
			cliTarget = t
			found = true
			break
		}
	}
	if !found || !cliTarget.Installed {
		return errors.New("未检测到本机安装的 Antigravity CLI (agy)，请确认已安装或配置 --target-override agy=<路径>")
	}

	opts := launcher.DefaultLaunchOptions()
	opts.ConfigDir = cfgDir
	opts.NoRegistry = noReg
	opts.ProfileID = strings.TrimSpace(*profileFlag)
	opts.ProxyAddr = strings.TrimSpace(*proxyAddr)
	opts.Wait = true
	opts.ExtraArgs = fs.Args()
	opts.Stdout = stdout
	opts.Stderr = stderr

	rt, _ := launcher.LoadActiveRuntimeState(cfgDir)

	upSummary := ""
	if cfg.Upstream.Type != "" {
		upSummary = fmt.Sprintf("%s://%s:%d", cfg.Upstream.Type, cfg.Upstream.Host, cfg.Upstream.Port)
	}
	var prof *launcher.Profile
	if opts.ProfileID != "" {
		loaded, pErr := launcher.GetProfile(cfgDir, opts.ProfileID)
		if pErr != nil {
			return fmt.Errorf("加载账号隔离 Profile 失败: %w", pErr)
		}
		prof = loaded
		if prof.UpstreamMode == launcher.UpstreamModeCustom && prof.CustomUpstream != nil {
			upSummary = fmt.Sprintf("%s://%s:%d (Profile 专属)", prof.CustomUpstream.Type, prof.CustomUpstream.Host, prof.CustomUpstream.Port)
		}
	}

	effectiveProxy := opts.ProxyAddr
	if effectiveProxy == "" {
		if prof != nil && prof.UpstreamMode == launcher.UpstreamModeCustom {
			if rt != nil && len(rt.ProfileListeners) > 0 {
				if addr, ok := lookupMapCaseFold(rt.ProfileListeners, prof.ID); ok && strings.TrimSpace(addr) != "" {
					effectiveProxy = addr
				}
			}
			if effectiveProxy == "" && strings.TrimSpace(prof.ListenAddr) != "" {
				effectiveProxy = strings.TrimSpace(prof.ListenAddr)
			}
			if effectiveProxy == "" {
				effectiveProxy = "按需专属本地网关"
			}
		} else if rt != nil && strings.TrimSpace(rt.ListenAddr) != "" {
			effectiveProxy = rt.ListenAddr
		} else {
			effectiveProxy = cfg.ListenAddr
		}
	}

	fmt.Fprint(stderr, i18n.RunWrapperBanner(opts.ProfileID, effectiveProxy, upSummary))

	res, launchErr := launcher.LaunchTarget(context.Background(), cliTarget, cfg, opts)
	if launchErr != nil {
		if res != nil && res.ExitCode != 0 {
			return &exitError{Code: res.ExitCode}
		}
		return fmt.Errorf("启动 agy CLI 失败: %w", launchErr)
	}
	return nil
}

// --- 辅助函数 ---

func lookupMapCaseFold(m map[string]string, key string) (string, bool) {
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

func isValidTarget(id string) bool {
	switch detector.TargetID(id) {
	case detector.TargetDesktop, detector.TargetIDE, detector.TargetCLI:
		return true
	default:
		return false
	}
}

func invalidTargetErr(id string) error {
	return fmt.Errorf("未知目标程序 %q；有效值: %q, %q, %q",
		id, string(detector.TargetDesktop), string(detector.TargetIDE), string(detector.TargetCLI))
}

func writeJSONAtomic(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(path)
		if err2 := os.Rename(tmpName, path); err2 != nil {
			return err2
		}
	}
	cleanup = false
	return nil
}

func readBaselineBundle(path string) (*integrity.BaselineBundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var bundle integrity.BaselineBundle
	if err := json.Unmarshal(raw, &bundle); err == nil && len(bundle.Snapshots) > 0 {
		return &bundle, nil
	}
	var single integrity.Snapshot
	if err := json.Unmarshal(raw, &single); err == nil && single.TargetID != "" {
		return &integrity.BaselineBundle{
			CapturedAt: single.CapturedAt,
			Snapshots:  []*integrity.Snapshot{&single},
		}, nil
	}
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, err
	}
	if bundle.Snapshots == nil {
		return nil, errors.New("baseline has no snapshots")
	}
	return &bundle, nil
}
