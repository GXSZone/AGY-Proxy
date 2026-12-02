package tray

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/agy-proxy/agy-proxy/internal/appicon"
	"github.com/agy-proxy/agy-proxy/internal/desktop"
)

// MenuID 标识托盘右键菜单项命令编号。
type MenuID uint32

const (
	MenuOpenDashboard MenuID = 1001
	MenuToggleGateway MenuID = 1002
	MenuLaunchDesktop MenuID = 1003
	MenuLaunchIDE     MenuID = 1004
	MenuRunDiag       MenuID = 1005
	MenuExit          MenuID = 1006
)

// MenuItemSpec 描述托盘菜单条目规格。
type MenuItemSpec struct {
	ID    MenuID
	Label string
}

// Callbacks 定义托盘用户交互事件处理回调。
type Callbacks struct {
	OnOpenDashboard func()
	OnToggleGateway func() (running bool, err error)
	OnLaunchDesktop func() error
	OnLaunchIDE     func() error
	OnRunDiag       func() (string, error)
	OnExit          func()
	IsGatewayActive func() bool
}

// Options 配置系统托盘与原生桌面窗口行为。
type Options struct {
	Tooltip     string
	Callbacks   Callbacks
	Desktop     desktop.Controller
	InitialTab  desktop.TabIndex
	OnOpenMain  func()
	CloseToTray func() bool
}

// trayIconPNG 返回内嵌 64×64 品牌彩色 PNG 图标字节。
func trayIconPNG() []byte {
	return appicon.TrayColorPNG()
}

// DefaultMenuItems 返回托盘右键菜单中文条目清单。
func DefaultMenuItems(gatewayRunning bool) []MenuItemSpec {
	toggleLabel := "启动/停止代理网关（当前：已停止）"
	if gatewayRunning {
		toggleLabel = "启动/停止代理网关（当前：运行中）"
	}
	return []MenuItemSpec{
		{ID: MenuOpenDashboard, Label: "打开控制面板"},
		{ID: MenuToggleGateway, Label: toggleLabel},
		{ID: MenuLaunchDesktop, Label: "以代理启动 Antigravity"},
		{ID: MenuLaunchIDE, Label: "以代理启动 Antigravity IDE"},
		{ID: MenuRunDiag, Label: "运行四级诊断"},
		{ID: MenuExit, Label: "退出"},
	}
}

// BuildDashboardURL 构造携带令牌的本地控制台 URL（仅限回环地址）。
func BuildDashboardURL(listenAddr, token string) string {
	addr := strings.TrimSpace(listenAddr)
	addr = strings.TrimPrefix(addr, "http://")
	addr = strings.TrimPrefix(addr, "https://")
	addr = strings.TrimRight(addr, "/")
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	base := "http://" + addr + "/"
	if strings.TrimSpace(token) == "" {
		return base
	}
	return base + "#token=" + url.QueryEscape(strings.TrimSpace(token))
}

// ValidateDashboardURL 校验控制台 URL 仅指向本地回环 HTTP 端点。
func ValidateDashboardURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return err
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return fmt.Errorf("unsupported dashboard scheme %q", u.Scheme)
	}
	h := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	if h != "127.0.0.1" && h != "localhost" && h != "::1" {
		return fmt.Errorf("dashboard url must point to loopback host, got %q", h)
	}
	return nil
}

// EdgeCandidatePaths 收集本机 Microsoft Edge 候选可执行文件路径（含外部传入的注册表路径）。
func EdgeCandidatePaths(envLookup func(string) string, registryPaths ...string) []string {
	var raw []string
	for _, rp := range registryPaths {
		if trimmed := strings.TrimSpace(rp); trimmed != "" {
			raw = append(raw, trimmed)
		}
	}
	if envLookup != nil {
		if pf86 := strings.TrimSpace(envLookup("ProgramFiles(x86)")); pf86 != "" {
			raw = append(raw, filepath.Join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"))
		}
		if pf := strings.TrimSpace(envLookup("ProgramFiles")); pf != "" {
			raw = append(raw, filepath.Join(pf, "Microsoft", "Edge", "Application", "msedge.exe"))
		}
		if lad := strings.TrimSpace(envLookup("LOCALAPPDATA")); lad != "" {
			raw = append(raw, filepath.Join(lad, "Microsoft", "Edge", "Application", "msedge.exe"))
		}
	}

	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		clean := filepath.Clean(p)
		key := strings.ToLower(strings.ReplaceAll(clean, "\\", "/"))
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, clean)
	}
	return out
}

// OpenDashboard 优先以 Microsoft Edge 独立应用窗口模式打开本地控制面板，否则回退至系统默认浏览器。
func OpenDashboard(rawURL, configDir string) error {
	if err := ValidateDashboardURL(rawURL); err != nil {
		return err
	}
	return openDashboardPlatform(rawURL, configDir)
}

func buildDashboardOpenCommand(goos, rawURL string, hasDisplay bool, lookPath func(string) (string, error)) (string, []string, error) {
	if lookPath == nil {
		return "", nil, errors.New("lookPath function is nil")
	}
	switch goos {
	case "darwin":
		p, err := lookPath("open")
		if err != nil || strings.TrimSpace(p) == "" {
			return "", nil, errors.New("未找到 macOS `open` 命令，请手动在浏览器打开控制台 URL")
		}
		return p, []string{rawURL}, nil
	case "linux":
		if !hasDisplay {
			return "", nil, errors.New("当前无可用图形会话 (DISPLAY/WAYLAND_DISPLAY 为空)，请手动在浏览器打开控制台 URL")
		}
		p, err := lookPath("xdg-open")
		if err != nil || strings.TrimSpace(p) == "" {
			return "", nil, errors.New("未找到 `xdg-open` 命令，请手动在浏览器打开控制台 URL")
		}
		return p, []string{rawURL}, nil
	default:
		return "", nil, fmt.Errorf("desktop dashboard opener is not supported on %s", goos)
	}
}

// Run 启动系统托盘图标与消息循环，直至收到退出菜单指令或 ctx 取消。
func Run(ctx context.Context, opts Options) error {
	if ctx == nil {
		return errors.New("context is nil")
	}
	if strings.TrimSpace(opts.Tooltip) == "" {
		opts.Tooltip = "AGY-Proxy — Antigravity 定向代理与汉化助手"
	}
	return runTrayPlatform(ctx, opts)
}
