package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

const (
	DefaultListenAddr  = "127.0.0.1:17890"
	ConfigDirEnvVar    = "AGY_PROXY_CONFIG_DIR"
	AppDirName         = "agy-proxy"
	ConfigFileName     = "config.json"
	UpstreamTypeNone   = ""
	UpstreamTypeHTTP   = "http"
	UpstreamTypeSOCKS5 = "socks5"
)

var (
	// ErrEmptyConfigFile 表示配置文件为空或仅包含空白字符。
	ErrEmptyConfigFile = errors.New("config file is empty")
	// ErrTrailingJSONData 表示配置文件包含尾随非空白 JSON 数据。
	ErrTrailingJSONData = errors.New("unexpected trailing data after JSON object")
	// ErrInvalidConfigRoot 表示配置文件根节点不是 JSON 对象。
	ErrInvalidConfigRoot = errors.New("config root JSON value must be an object")

	pathLocksMu sync.Mutex
	pathLocks   = make(map[string]*sync.RWMutex)
)

func lockForPath(path string) *sync.RWMutex {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = filepath.Clean(path)
	} else {
		abs = filepath.Clean(abs)
	}
	key := abs
	if runtime.GOOS == "windows" {
		key = strings.ToLower(abs)
	}

	pathLocksMu.Lock()
	defer pathLocksMu.Unlock()
	mu, ok := pathLocks[key]
	if !ok {
		mu = &sync.RWMutex{}
		pathLocks[key] = mu
	}
	return mu
}

// Config 定义 AGY-Proxy 的全局配置结构。
type Config struct {
	ListenAddr      string             `json:"listen_addr"`
	Upstream        UpstreamConfig     `json:"upstream"`
	TargetOverrides map[string]string  `json:"target_overrides,omitempty"`
	Localization    LocalizationConfig `json:"localization"`
	BypassHosts     []string           `json:"bypass_hosts"`
	UI              UIConfig           `json:"ui"`
}

// UIConfig 定义桌面客户端与托盘交互偏好。
type UIConfig struct {
	AutoStart   bool `json:"auto_start"`
	CloseToTray bool `json:"close_to_tray"`
}

// UpstreamConfig 定义上游代理转发配置。
type UpstreamConfig struct {
	Type        string `json:"type"` // "", "http", "socks5"
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
	PasswordSet bool   `json:"password_set,omitempty"` // 脱敏视图只读标志；序列化/反序列化兼容
}

// LocalizationConfig 定义三端合规汉化配置。
type LocalizationConfig struct {
	DesktopCDPPort       int    `json:"desktop_cdp_port"`
	AutoAttachDesktopCDP bool   `json:"auto_attach_desktop_cdp"`
	ManageIDELocale      bool   `json:"manage_ide_locale"`
	CustomDictPath       string `json:"custom_dict_path,omitempty"`
}

// DefaultConfig 返回全新的安全默认配置副本（零硬编码个人路径、代理端口或凭据）。
func DefaultConfig() *Config {
	return &Config{
		ListenAddr: DefaultListenAddr,
		Upstream: UpstreamConfig{
			Type: UpstreamTypeNone,
		},
		TargetOverrides: map[string]string{},
		Localization: LocalizationConfig{
			DesktopCDPPort:       0,
			AutoAttachDesktopCDP: true,
			ManageIDELocale:      true,
		},
		BypassHosts: []string{"localhost", "127.0.0.1", "::1"},
		UI: UIConfig{
			AutoStart:   false,
			CloseToTray: true,
		},
	}
}

// Clone 返回配置的深拷贝。
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	cp := *c
	if c.TargetOverrides != nil {
		cp.TargetOverrides = make(map[string]string, len(c.TargetOverrides))
		for k, v := range c.TargetOverrides {
			cp.TargetOverrides[k] = v
		}
	}
	if c.BypassHosts != nil {
		cp.BypassHosts = make([]string, len(c.BypassHosts))
		copy(cp.BypassHosts, c.BypassHosts)
	}
	return &cp
}

// Redacted 返回脱敏副本：清空 Upstream.Password 并通过 Upstream.PasswordSet 反映是否已设置密码。
func (c *Config) Redacted() *Config {
	if c == nil {
		return nil
	}
	cp := c.Clone()
	cp.Upstream.PasswordSet = cp.Upstream.Password != "" || cp.Upstream.PasswordSet
	cp.Upstream.Password = ""
	return cp
}

// ResolveConfigDir 解析配置/基线/备份存储目录。
// 优先使用环境变量 AGY_PROXY_CONFIG_DIR，否则按平台使用系统用户配置目录（Windows %APPDATA%、macOS ~/Library/Application Support、Linux XDG_CONFIG_HOME 或 ~/.config）。
func ResolveConfigDir() (string, error) {
	return resolveConfigDirForOS(runtime.GOOS, os.Getenv, os.UserConfigDir, os.UserHomeDir)
}

func resolveConfigDirForOS(
	goos string,
	getenv func(string) string,
	userConfigDir func() (string, error),
	userHomeDir func() (string, error),
) (string, error) {
	if getenv != nil {
		if envDir := strings.TrimSpace(getenv(ConfigDirEnvVar)); envDir != "" {
			if strings.ContainsRune(envDir, '\x00') {
				return "", fmt.Errorf("invalid %s: contains NUL byte", ConfigDirEnvVar)
			}
			return filepath.Clean(envDir), nil
		}
	}

	if userConfigDir != nil {
		if cfgRoot, err := userConfigDir(); err == nil && strings.TrimSpace(cfgRoot) != "" {
			if strings.ContainsRune(cfgRoot, '\x00') {
				return "", errors.New("invalid user config directory: contains NUL byte")
			}
			return filepath.Join(filepath.Clean(cfgRoot), AppDirName), nil
		}
	}

	switch goos {
	case "windows":
		if getenv != nil {
			if appData := strings.TrimSpace(getenv("APPDATA")); appData != "" {
				if strings.ContainsRune(appData, '\x00') {
					return "", errors.New("invalid APPDATA: contains NUL byte")
				}
				return filepath.Join(filepath.Clean(appData), AppDirName), nil
			}
		}
		if userHomeDir != nil {
			if home, err := userHomeDir(); err == nil && strings.TrimSpace(home) != "" {
				return filepath.Join(filepath.Clean(home), "AppData", "Roaming", AppDirName), nil
			}
		}
	case "darwin":
		if userHomeDir != nil {
			if home, err := userHomeDir(); err == nil && strings.TrimSpace(home) != "" {
				return filepath.Join(filepath.Clean(home), "Library", "Application Support", AppDirName), nil
			}
		}
	default:
		if getenv != nil {
			if xdg := strings.TrimSpace(getenv("XDG_CONFIG_HOME")); xdg != "" {
				if strings.ContainsRune(xdg, '\x00') {
					return "", errors.New("invalid XDG_CONFIG_HOME: contains NUL byte")
				}
				return filepath.Join(filepath.Clean(xdg), AppDirName), nil
			}
		}
		if userHomeDir != nil {
			if home, err := userHomeDir(); err == nil && strings.TrimSpace(home) != "" {
				return filepath.Join(filepath.Clean(home), ".config", AppDirName), nil
			}
		}
	}

	return "", errors.New("unable to resolve configuration directory")
}

// DefaultConfigPath 返回默认 config.json 完整路径。
func DefaultConfigPath() (string, error) {
	dir, err := ResolveConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, ConfigFileName), nil
}

// Validate 校验配置合法性，并在必要时规范化枚举字段。
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config is nil")
	}

	if err := validateListenAddr(c.ListenAddr); err != nil {
		return fmt.Errorf("invalid listen_addr: %w", err)
	}

	c.Upstream.Type = strings.ToLower(strings.TrimSpace(c.Upstream.Type))
	switch c.Upstream.Type {
	case UpstreamTypeNone, UpstreamTypeHTTP, UpstreamTypeSOCKS5:
	default:
		return fmt.Errorf("invalid upstream.type %q: must be empty, %q, or %q", c.Upstream.Type, UpstreamTypeHTTP, UpstreamTypeSOCKS5)
	}

	if hasControlOrSpace(c.Upstream.Host) {
		return errors.New("invalid upstream.host: contains whitespace or control characters")
	}
	if hasHeaderControl(c.Upstream.Username) {
		return errors.New("invalid upstream.username: contains control characters")
	}
	if hasHeaderControl(c.Upstream.Password) {
		return errors.New("invalid upstream.password: contains control characters")
	}

	if c.Upstream.Type != UpstreamTypeNone {
		if strings.TrimSpace(c.Upstream.Host) == "" {
			return errors.New("invalid upstream.host: required when upstream.type is set")
		}
		if c.Upstream.Port < 1 || c.Upstream.Port > 65535 {
			return fmt.Errorf("invalid upstream.port %d: must be between 1 and 65535", c.Upstream.Port)
		}
		if isSelfLoopAddress(c.ListenAddr, c.Upstream.Host, c.Upstream.Port) {
			return fmt.Errorf("invalid upstream: %s:%d points to gateway listen_addr %q (self-loop rejected)", strings.TrimSpace(c.Upstream.Host), c.Upstream.Port, c.ListenAddr)
		}
	} else if c.Upstream.Port != 0 && (c.Upstream.Port < 1 || c.Upstream.Port > 65535) {
		return fmt.Errorf("invalid upstream.port %d: must be 0 or between 1 and 65535", c.Upstream.Port)
	}

	for targetID, overridePath := range c.TargetOverrides {
		switch targetID {
		case "antigravity", "antigravity_ide", "agy":
		default:
			return fmt.Errorf("invalid target_overrides key %q", targetID)
		}
		if strings.TrimSpace(overridePath) == "" {
			return fmt.Errorf("invalid target_overrides[%q]: value cannot be empty", targetID)
		}
		if hasHeaderControl(overridePath) {
			return fmt.Errorf("invalid target_overrides[%q]: contains control characters", targetID)
		}
	}

	if c.Localization.DesktopCDPPort < 0 || c.Localization.DesktopCDPPort > 65535 {
		return fmt.Errorf("invalid localization.desktop_cdp_port %d: must be between 0 and 65535", c.Localization.DesktopCDPPort)
	}
	if hasHeaderControl(c.Localization.CustomDictPath) {
		return errors.New("invalid localization.custom_dict_path: contains control characters")
	}

	for i, host := range c.BypassHosts {
		if err := ValidateBypassHost(host); err != nil {
			return fmt.Errorf("invalid bypass_hosts[%d]: %w", i, err)
		}
	}

	return nil
}

// Load 只读加载配置文件；若文件不存在，返回默认配置而不写盘。
func Load(path string) (*Config, error) {
	if path == "" {
		var err error
		path, err = DefaultConfigPath()
		if err != nil {
			return nil, err
		}
	}

	mu := lockForPath(path)
	mu.RLock()
	defer mu.RUnlock()

	data, err := readConfigFileOS(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultConfig(), nil
		}
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	// 剥离常见于 Windows 记事本 / PowerShell 5.1 的 UTF-8 BOM (0xEF 0xBB 0xBF)。
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("parse config %q: %w", path, ErrEmptyConfigFile)
	}
	if trimmed[0] != '{' {
		return nil, fmt.Errorf("parse config %q: %w", path, ErrInvalidConfigRoot)
	}

	cfg := DefaultConfig()
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}

	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("parse config %q: %w", path, ErrTrailingJSONData)
	}

	if cfg.TargetOverrides == nil {
		cfg.TargetOverrides = map[string]string{}
	}
	if cfg.BypassHosts == nil {
		cfg.BypassHosts = []string{}
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// Save 校验配置并使用同目录临时文件原子写入磁盘。
func Save(path string, cfg *Config) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	toSave := cfg.Clone()
	if err := toSave.Validate(); err != nil {
		return err
	}
	// 不持久化衍生脱敏标志。
	toSave.Upstream.PasswordSet = false

	if path == "" {
		var err error
		path, err = DefaultConfigPath()
		if err != nil {
			return err
		}
	}

	mu := lockForPath(path)
	mu.Lock()
	defer mu.Unlock()

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory %q: %w", dir, err)
	}

	payload, err := json.MarshalIndent(toSave, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config file: %w", err)
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config file: %w", err)
	}

	if err := renameConfigFileOS(tmpName, path); err != nil {
		return fmt.Errorf("rename temp config file to %q: %w", path, err)
	}
	cleanupTmp = false
	return nil
}

func validateListenAddr(addr string) error {
	if strings.TrimSpace(addr) == "" {
		return errors.New("cannot be empty")
	}
	if hasControlOrSpace(addr) {
		return errors.New("contains whitespace or control characters")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if portStr == "" {
		return errors.New("port is required")
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return fmt.Errorf("invalid port %q", portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("port %q out of range [0, 65535]", portStr)
	}
	if host != "" && !strings.EqualFold(host, "localhost") && net.ParseIP(host) == nil {
		return fmt.Errorf("invalid host %q: must be IP, localhost, or empty", host)
	}
	return nil
}

func hasHeaderControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' || s[i] == '\n' || s[i] == '\x00' {
			return true
		}
	}
	return false
}

func hasControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b <= 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

// ValidateBypassHost 校验单个 bypass_hosts 条目：严禁空白、控制字符及批处理/Shell 注入元字符。
func ValidateBypassHost(host string) error {
	if strings.TrimSpace(host) == "" {
		return errors.New("empty entry")
	}
	for i := 0; i < len(host); i++ {
		b := host[i]
		if b <= 0x20 || b == 0x7f {
			return errors.New("contains whitespace or control characters")
		}
		if !isAllowedBypassHostChar(b) {
			return fmt.Errorf("contains disallowed character %q", b)
		}
	}
	return nil
}

func isAllowedBypassHostChar(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z',
		b >= 'A' && b <= 'Z',
		b >= '0' && b <= '9':
		return true
	case b == '.' || b == '-' || b == '_' || b == '*' || b == ':' || b == '/' || b == '[' || b == ']':
		return true
	default:
		return false
	}
}

func normalizeSelfLoopHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimRight(h, ".")
	h = strings.Trim(h, "[]")
	h = strings.TrimRight(h, ".")
	return h
}

func parseSelfLoopIP(host string) net.IP {
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		base := host[:idx]
		// 仅 IPv6 语法（含 IPv4-mapped IPv6 如 ::ffff:0.0.0.0）才允许附带 %zone 标识符
		if !strings.Contains(base, ":") {
			return nil
		}
		return net.ParseIP(base)
	}
	return net.ParseIP(host)
}

func isSelfLoopAddress(listenAddr, upHost string, upPort int) bool {
	if upPort < 1 || upPort > 65535 {
		return false
	}
	lHost, lPortStr, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return false
	}
	lPort, err := strconv.Atoi(lPortStr)
	if err != nil || lPort <= 0 || lPort != upPort {
		return false
	}

	lh := normalizeSelfLoopHost(lHost)
	uh := normalizeSelfLoopHost(upHost)
	if uh == "" {
		return false
	}

	lIP := parseSelfLoopIP(lh)
	uIP := parseSelfLoopIP(uh)

	lLoop := lh == "localhost" || (lIP != nil && lIP.IsLoopback())
	uLoop := uh == "localhost" || (uIP != nil && uIP.IsLoopback())
	lWild := lh == "" || (lIP != nil && (lIP.IsUnspecified() || (lIP.To4() != nil && lIP.To4().IsUnspecified())))
	uWild := uIP != nil && (uIP.IsUnspecified() || (uIP.To4() != nil && uIP.To4().IsUnspecified()))

	if (lWild || lLoop) && (uLoop || uWild) {
		return true
	}
	if lh != "" && lh == uh {
		return true
	}
	if lIP != nil && uIP != nil && lIP.Equal(uIP) {
		return true
	}
	return false
}
