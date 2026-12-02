package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestDefaultConfig_SafeDefaultsAndIndependence(t *testing.T) {
	c1 := DefaultConfig()
	if c1.ListenAddr != "127.0.0.1:17890" {
		t.Fatalf("unexpected default listen_addr: %q", c1.ListenAddr)
	}
	if c1.Upstream.Type != "" || c1.Upstream.Host != "" || c1.Upstream.Port != 0 ||
		c1.Upstream.Username != "" || c1.Upstream.Password != "" || c1.Upstream.PasswordSet {
		t.Fatalf("default upstream must be empty, got %+v", c1.Upstream)
	}
	expectedBypass := []string{"localhost", "127.0.0.1", "::1"}
	if !reflect.DeepEqual(c1.BypassHosts, expectedBypass) {
		t.Fatalf("unexpected default bypass_hosts: %v", c1.BypassHosts)
	}

	c1.BypassHosts[0] = "mutated"
	c1.TargetOverrides["agy"] = "override"

	c2 := DefaultConfig()
	if c2.BypassHosts[0] != "localhost" {
		t.Fatalf("DefaultConfig returned shared slice")
	}
	if len(c2.TargetOverrides) != 0 {
		t.Fatalf("DefaultConfig returned shared map")
	}
}

func TestDefaultConfigPath_EnvOverrideAndAppDataFallback(t *testing.T) {
	overrideDir := t.TempDir()
	t.Setenv(ConfigDirEnvVar, overrideDir)

	p, err := DefaultConfigPath()
	if err != nil {
		t.Fatalf("DefaultConfigPath failed: %v", err)
	}
	want := filepath.Join(overrideDir, ConfigFileName)
	if p != want {
		t.Fatalf("got %q, want %q", p, want)
	}

	t.Setenv(ConfigDirEnvVar, "")
	baseDir := t.TempDir()
	var wantFallback string
	switch runtime.GOOS {
	case "windows":
		t.Setenv("APPDATA", baseDir)
		wantFallback = filepath.Join(baseDir, AppDirName, ConfigFileName)
	case "darwin":
		t.Setenv("HOME", baseDir)
		wantFallback = filepath.Join(baseDir, "Library", "Application Support", AppDirName, ConfigFileName)
	default:
		t.Setenv("XDG_CONFIG_HOME", baseDir)
		wantFallback = filepath.Join(baseDir, AppDirName, ConfigFileName)
	}

	pFallback, err := DefaultConfigPath()
	if err != nil {
		t.Fatalf("DefaultConfigPath fallback failed: %v", err)
	}
	if pFallback != wantFallback {
		t.Fatalf("fallback got %q, want %q", pFallback, wantFallback)
	}

	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		homeDir := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", "")
		t.Setenv("HOME", homeDir)
		pHomeFallback, err := DefaultConfigPath()
		if err != nil {
			t.Fatalf("DefaultConfigPath linux HOME fallback failed: %v", err)
		}
		wantHomeFallback := filepath.Join(homeDir, ".config", AppDirName, ConfigFileName)
		if pHomeFallback != wantHomeFallback {
			t.Fatalf("linux HOME fallback got %q, want %q", pHomeFallback, wantHomeFallback)
		}
	}
}

func TestResolveConfigDirForOS_AllPlatforms(t *testing.T) {
	errBoom := errors.New("not available")

	// 1. 环境变量 AGY_PROXY_CONFIG_DIR 在所有平台优先级最高
	for _, goos := range []string{"windows", "darwin", "linux"} {
		customDir := filepath.Join(t.TempDir(), "custom-cfg")
		got, err := resolveConfigDirForOS(
			goos,
			func(k string) string {
				if k == ConfigDirEnvVar {
					return customDir
				}
				return ""
			},
			func() (string, error) { return "", errBoom },
			func() (string, error) { return "", errBoom },
		)
		if err != nil || got != filepath.Clean(customDir) {
			t.Fatalf("goos=%s override got=(%q,%v), want=%q", goos, got, err, customDir)
		}
	}

	// 2. userConfigDir 可用时直接拼接 AppDirName
	gotUserCfg, err := resolveConfigDirForOS(
		"darwin",
		func(string) string { return "" },
		func() (string, error) { return filepath.Join("/Users/example", "Library", "Application Support"), nil },
		func() (string, error) { return "/Users/example", nil },
	)
	if err != nil || gotUserCfg != filepath.Join("/Users/example", "Library", "Application Support", AppDirName) {
		t.Fatalf("darwin userConfigDir got=(%q,%v)", gotUserCfg, err)
	}

	// 3. userConfigDir 失败时按 OS 兜底，且 APPDATA 绝不污染 darwin/linux
	gotWinAppData, err := resolveConfigDirForOS(
		"windows",
		func(k string) string {
			if k == "APPDATA" {
				return `C:\Users\example\AppData\Roaming`
			}
			return ""
		},
		func() (string, error) { return "", errBoom },
		func() (string, error) { return `C:\Users\example`, nil },
	)
	if err != nil || gotWinAppData != filepath.Join(`C:\Users\example\AppData\Roaming`, AppDirName) {
		t.Fatalf("windows APPDATA fallback got=(%q,%v)", gotWinAppData, err)
	}

	gotWinHome, err := resolveConfigDirForOS(
		"windows",
		func(string) string { return "" },
		func() (string, error) { return "", errBoom },
		func() (string, error) { return filepath.Join("home", "winuser"), nil },
	)
	if err != nil || gotWinHome != filepath.Join("home", "winuser", "AppData", "Roaming", AppDirName) {
		t.Fatalf("windows home fallback got=(%q,%v)", gotWinHome, err)
	}

	gotDarwinHome, err := resolveConfigDirForOS(
		"darwin",
		func(k string) string {
			if k == "APPDATA" {
				return `C:\should-be-ignored`
			}
			return ""
		},
		func() (string, error) { return "", errBoom },
		func() (string, error) { return filepath.Join("Users", "macuser"), nil },
	)
	if err != nil || gotDarwinHome != filepath.Join("Users", "macuser", "Library", "Application Support", AppDirName) {
		t.Fatalf("darwin home fallback got=(%q,%v)", gotDarwinHome, err)
	}

	gotLinuxXDG, err := resolveConfigDirForOS(
		"linux",
		func(k string) string {
			switch k {
			case "APPDATA":
				return `C:\should-be-ignored`
			case "XDG_CONFIG_HOME":
				return filepath.Join("home", "linuser", "xdgcfg")
			default:
				return ""
			}
		},
		func() (string, error) { return "", errBoom },
		func() (string, error) { return filepath.Join("home", "linuser"), nil },
	)
	if err != nil || gotLinuxXDG != filepath.Join("home", "linuser", "xdgcfg", AppDirName) {
		t.Fatalf("linux XDG_CONFIG_HOME fallback got=(%q,%v)", gotLinuxXDG, err)
	}

	gotLinuxHome, err := resolveConfigDirForOS(
		"linux",
		func(k string) string {
			if k == "APPDATA" {
				return `C:\should-be-ignored`
			}
			return ""
		},
		func() (string, error) { return "", errBoom },
		func() (string, error) { return filepath.Join("home", "linuser"), nil },
	)
	if err != nil || gotLinuxHome != filepath.Join("home", "linuser", ".config", AppDirName) {
		t.Fatalf("linux .config fallback got=(%q,%v)", gotLinuxHome, err)
	}

	// 4. NUL 字节拒绝
	for _, envKey := range []string{ConfigDirEnvVar, "XDG_CONFIG_HOME"} {
		goos := "linux"
		if envKey == ConfigDirEnvVar {
			goos = "darwin"
		}
		if _, err := resolveConfigDirForOS(
			goos,
			func(k string) string {
				if k == envKey {
					return "/tmp/bad\x00dir"
				}
				return ""
			},
			func() (string, error) { return "", errBoom },
			func() (string, error) { return "/home/user", nil },
		); err == nil {
			t.Fatalf("expected NUL byte rejection for %s", envKey)
		}
	}

	// 5. 全部失败返回错误
	if _, err := resolveConfigDirForOS(
		"darwin",
		func(string) string { return "" },
		func() (string, error) { return "", errBoom },
		func() (string, error) { return "", errBoom },
	); err == nil {
		t.Fatal("expected error when all config dir sources fail")
	}
}

func TestLoad_MissingEmptyMalformedAndPartialMerge(t *testing.T) {
	dir := t.TempDir()

	// 1. 文件不存在：返回默认值且不写盘
	missingPath := filepath.Join(dir, "missing", "config.json")
	cfg, err := Load(missingPath)
	if err != nil {
		t.Fatalf("Load missing file failed: %v", err)
	}
	if cfg.ListenAddr != DefaultListenAddr {
		t.Fatalf("unexpected listen_addr: %q", cfg.ListenAddr)
	}
	if _, statErr := os.Stat(missingPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("Load must not create missing file, statErr=%v", statErr)
	}

	// 2. 空文件：必须报错
	emptyPath := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(emptyPath, []byte("   \n\t "), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(emptyPath); !errors.Is(err, ErrEmptyConfigFile) {
		t.Fatalf("expected ErrEmptyConfigFile, got %v", err)
	}

	// 3. 非法 JSON 语法：必须报错
	badJSONPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badJSONPath, []byte(`{"listen_addr":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badJSONPath); err == nil {
		t.Fatal("expected parse error for malformed JSON")
	}

	// 4. 尾随垃圾 JSON：必须报错
	trailingPath := filepath.Join(dir, "trailing.json")
	if err := os.WriteFile(trailingPath, []byte(`{"listen_addr":"127.0.0.1:17890"} {"extra":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(trailingPath); !errors.Is(err, ErrTrailingJSONData) {
		t.Fatalf("expected ErrTrailingJSONData, got %v", err)
	}

	// 5. 部分字段覆盖合并默认值 + 类型大小写规范化
	partialPath := filepath.Join(dir, "partial.json")
	if err := os.WriteFile(partialPath, []byte(`{"upstream":{"type":"SOCKS5","host":"127.0.0.1","port":18080}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(partialPath)
	if err != nil {
		t.Fatalf("Load partial failed: %v", err)
	}
	if loaded.ListenAddr != DefaultListenAddr {
		t.Fatalf("expected default listen_addr preserved, got %q", loaded.ListenAddr)
	}
	if loaded.Upstream.Type != "socks5" || loaded.Upstream.Port != 18080 {
		t.Fatalf("unexpected upstream after load: %+v", loaded.Upstream)
	}
	if len(loaded.BypassHosts) != 3 {
		t.Fatalf("expected default bypass_hosts preserved, got %v", loaded.BypassHosts)
	}
}

func TestValidate_Boundaries(t *testing.T) {
	var nilCfg *Config
	if err := nilCfg.Validate(); err == nil {
		t.Fatal("expected error for nil config")
	}

	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr bool
	}{
		{
			name:    "valid default",
			mutate:  func(c *Config) {},
			wantErr: false,
		},
		{
			name:    "dynamic port 0 listen_addr",
			mutate:  func(c *Config) { c.ListenAddr = "127.0.0.1:0" },
			wantErr: false,
		},
		{
			name:    "localhost listen_addr",
			mutate:  func(c *Config) { c.ListenAddr = "localhost:17891" },
			wantErr: false,
		},
		{
			name:    "empty listen_addr",
			mutate:  func(c *Config) { c.ListenAddr = "" },
			wantErr: true,
		},
		{
			name:    "missing port in listen_addr",
			mutate:  func(c *Config) { c.ListenAddr = "127.0.0.1" },
			wantErr: true,
		},
		{
			name:    "port out of range",
			mutate:  func(c *Config) { c.ListenAddr = "127.0.0.1:70000" },
			wantErr: true,
		},
		{
			name:    "negative port",
			mutate:  func(c *Config) { c.ListenAddr = "127.0.0.1:-1" },
			wantErr: true,
		},
		{
			name:    "non numeric port",
			mutate:  func(c *Config) { c.ListenAddr = "127.0.0.1:abc" },
			wantErr: true,
		},
		{
			name:    "unsupported upstream type",
			mutate:  func(c *Config) { c.Upstream.Type = "https" },
			wantErr: true,
		},
		{
			name: "http upstream missing host",
			mutate: func(c *Config) {
				c.Upstream.Type = "http"
				c.Upstream.Host = ""
				c.Upstream.Port = 8080
			},
			wantErr: true,
		},
		{
			name: "socks5 upstream zero port",
			mutate: func(c *Config) {
				c.Upstream.Type = "socks5"
				c.Upstream.Host = "127.0.0.1"
				c.Upstream.Port = 0
			},
			wantErr: true,
		},
		{
			name: "upstream credential newline injection",
			mutate: func(c *Config) {
				c.Upstream.Username = "user\r\nX-Test: 1"
			},
			wantErr: true,
		},
		{
			name: "unknown target_overrides key",
			mutate: func(c *Config) {
				c.TargetOverrides["unknown"] = `C:\example`
			},
			wantErr: true,
		},
		{
			name: "empty target_overrides value",
			mutate: func(c *Config) {
				c.TargetOverrides["agy"] = "   "
			},
			wantErr: true,
		},
		{
			name: "cdp port out of range",
			mutate: func(c *Config) {
				c.Localization.DesktopCDPPort = 65536
			},
			wantErr: true,
		},
		{
			name: "cdp port valid 9222",
			mutate: func(c *Config) {
				c.Localization.DesktopCDPPort = 9222
			},
			wantErr: false,
		},
		{
			name: "empty bypass host",
			mutate: func(c *Config) {
				c.BypassHosts = []string{"localhost", ""}
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultConfig()
			tc.mutate(c)
			err := c.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() err=%v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestSave_AtomicAndRedactedJSON(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "nested", "config.json")

	// 非法配置禁止落盘
	invalid := DefaultConfig()
	invalid.ListenAddr = "invalid"
	if err := Save(cfgPath, invalid); err == nil {
		t.Fatal("Save must reject invalid config")
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid config must not create file, err=%v", err)
	}

	cfg := DefaultConfig()
	cfg.Upstream = UpstreamConfig{
		Type:     "http",
		Host:     "127.0.0.1",
		Port:     18081,
		Username: "alice",
		Password: "secret-value",
	}
	cfg.TargetOverrides["agy"] = filepath.Join(dir, "bin", "agy.exe")

	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	// 二次覆盖保存，确认无 .tmp 残留
	cfg.Upstream.Port = 18082
	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("second Save failed: %v", err)
	}

	entries, err := os.ReadDir(filepath.Dir(cfgPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".config-") || strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file found: %s", e.Name())
		}
	}

	// 验证落盘 JSON 字段为 snake_case 且不包含 password_set
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"listen_addr", "upstream", "target_overrides", "localization", "bypass_hosts"} {
		if _, ok := rawMap[key]; !ok {
			t.Fatalf("missing snake_case key %q in JSON: %s", key, string(raw))
		}
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load after Save failed: %v", err)
	}
	if loaded.Upstream.Port != 18082 || loaded.Upstream.Password != "secret-value" {
		t.Fatalf("unexpected loaded upstream: %+v", loaded.Upstream)
	}

	// 验证 Redacted() 掩码且不修改原对象
	redacted := loaded.Redacted()
	if redacted.Upstream.Password != "" || !redacted.Upstream.PasswordSet {
		t.Fatalf("Redacted() failed: %+v", redacted.Upstream)
	}
	if loaded.Upstream.Password != "secret-value" {
		t.Fatalf("Redacted() mutated original config")
	}

	// 验证脱敏视图序列化 JSON 可被 Load 兼容反序列化
	redactedBytes, err := json.Marshal(redacted)
	if err != nil {
		t.Fatal(err)
	}
	redactedPath := filepath.Join(dir, "redacted.json")
	if err := os.WriteFile(redactedPath, redactedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(redactedPath)
	if err != nil {
		t.Fatalf("Load redacted JSON failed: %v", err)
	}
	if !reloaded.Upstream.PasswordSet || reloaded.Upstream.Password != "" {
		t.Fatalf("expected password_set=true and empty password, got %+v", reloaded.Upstream)
	}
}

func TestLoad_NullRootAndUTF8BOM(t *testing.T) {
	dir := t.TempDir()

	// 1. 非对象 JSON 根节点（null、数组、数字、字符串）必须明确报错
	nonObjectCases := []struct {
		name    string
		content string
	}{
		{name: "null", content: "null"},
		{name: "null_with_whitespace", content: "  \n\t null \r\n "},
		{name: "array", content: "[]"},
		{name: "number", content: "42"},
		{name: "string", content: `"hello"`},
		{name: "bool", content: "true"},
	}
	for _, tc := range nonObjectCases {
		t.Run("non_object_"+tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".json")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(p)
			if !errors.Is(err, ErrInvalidConfigRoot) {
				t.Fatalf("Load(%q) expected ErrInvalidConfigRoot, got %v", tc.content, err)
			}
		})
	}

	// 2. 带 UTF-8 BOM (0xEF 0xBB 0xBF) 的合法配置文件应正常加载
	bom := []byte{0xEF, 0xBB, 0xBF}
	bomPath := filepath.Join(dir, "bom_valid.json")
	bomPayload := append(append([]byte(nil), bom...), []byte(`{"listen_addr":"127.0.0.1:17999","upstream":{"type":"http","host":"127.0.0.1","port":18080}}`)...)
	if err := os.WriteFile(bomPath, bomPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(bomPath)
	if err != nil {
		t.Fatalf("Load with UTF-8 BOM failed: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:17999" || cfg.Upstream.Type != "http" || cfg.Upstream.Port != 18080 {
		t.Fatalf("unexpected config loaded with BOM: %+v", cfg)
	}

	// 3. 仅包含 UTF-8 BOM 与空白的文件应报 ErrEmptyConfigFile
	bomEmptyPath := filepath.Join(dir, "bom_empty.json")
	if err := os.WriteFile(bomEmptyPath, append(append([]byte(nil), bom...), []byte("  \r\n\t")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bomEmptyPath); !errors.Is(err, ErrEmptyConfigFile) {
		t.Fatalf("expected ErrEmptyConfigFile for BOM-only file, got %v", err)
	}

	// 4. UTF-8 BOM + null 仍应拒绝
	bomNullPath := filepath.Join(dir, "bom_null.json")
	if err := os.WriteFile(bomNullPath, append(append([]byte(nil), bom...), []byte("null")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bomNullPath); !errors.Is(err, ErrInvalidConfigRoot) {
		t.Fatalf("expected ErrInvalidConfigRoot for BOM+null, got %v", err)
	}
}

func TestConfig_ConcurrentSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	// 先写入初始配置，随后由 8 写协程 + 8 读协程各循环 25 次并发操作同一 config.json
	initCfg := DefaultConfig()
	initCfg.Upstream = UpstreamConfig{
		Type: "http",
		Host: "127.0.0.1",
		Port: 18080,
	}
	if err := Save(cfgPath, initCfg); err != nil {
		t.Fatalf("initial Save failed: %v", err)
	}

	const (
		writers    = 8
		readers    = 8
		iterations = 25
	)

	errCh := make(chan error, (writers+readers)*iterations)
	var wg sync.WaitGroup

	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				cfg := DefaultConfig()
				cfg.Upstream = UpstreamConfig{
					Type:     "http",
					Host:     "127.0.0.1",
					Port:     18000 + workerID*100 + i,
					Username: fmt.Sprintf("user-%d", workerID),
				}
				if err := Save(cfgPath, cfg); err != nil {
					errCh <- fmt.Errorf("writer %d iter %d: %w", workerID, i, err)
					return
				}
			}
		}(w)
	}

	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func(readerID int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				cfg, err := Load(cfgPath)
				if err != nil {
					errCh <- fmt.Errorf("reader %d iter %d: %w", readerID, i, err)
					return
				}
				if cfg.ListenAddr == "" || cfg.Upstream.Port < 18000 {
					errCh <- fmt.Errorf("reader %d iter %d: loaded inconsistent config: %+v", readerID, i, cfg)
					return
				}
			}
		}(r)
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatal(err)
	}
}

func TestUIConfig_DefaultsBackwardCompatibilityAndNoRegistryGuard(t *testing.T) {
	def := DefaultConfig()
	if def.UI.AutoStart || !def.UI.CloseToTray {
		t.Fatalf("unexpected default UI config: %+v", def.UI)
	}

	dir := t.TempDir()
	// 1. 旧版 config.json 不含 "ui" 字段时，加载后 CloseToTray 应保持 true
	legacyPath := filepath.Join(dir, "legacy.json")
	if err := os.WriteFile(legacyPath, []byte(`{"listen_addr":"127.0.0.1:17890"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedLegacy, err := Load(legacyPath)
	if err != nil {
		t.Fatalf("Load legacy config failed: %v", err)
	}
	if loadedLegacy.UI.AutoStart || !loadedLegacy.UI.CloseToTray {
		t.Fatalf("legacy config UI fallback mismatch: %+v", loadedLegacy.UI)
	}

	// 2. 部分覆盖 ui.auto_start=true 时，close_to_tray 保持默认 true
	partialUIPath := filepath.Join(dir, "partial_ui.json")
	if err := os.WriteFile(partialUIPath, []byte(`{"listen_addr":"127.0.0.1:17890","ui":{"auto_start":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedPartial, err := Load(partialUIPath)
	if err != nil {
		t.Fatalf("Load partial UI config failed: %v", err)
	}
	if !loadedPartial.UI.AutoStart || !loadedPartial.UI.CloseToTray {
		t.Fatalf("partial UI config merge mismatch: %+v", loadedPartial.UI)
	}

	// 3. noRegistry=true 与 AGY_PROXY_NO_REGISTRY=1 时绝不触碰注册表
	if err := SyncAutoStart(true, filepath.Join(dir, "agy-proxy.exe"), true); err != nil {
		t.Fatalf("SyncAutoStart with noRegistry=true failed: %v", err)
	}
	t.Setenv("AGY_PROXY_NO_REGISTRY", "1")
	if err := SyncAutoStart(true, filepath.Join(dir, "agy-proxy.exe"), false); err != nil {
		t.Fatalf("SyncAutoStart with AGY_PROXY_NO_REGISTRY=1 failed: %v", err)
	}
}

func TestValidate_SelfLoopAndBypassHostInjectionGuards(t *testing.T) {
	loopCases := []struct {
		name   string
		listen string
		upHost string
		upPort int
	}{
		{"ipv4_exact", "127.0.0.1:17890", "127.0.0.1", 17890},
		{"localhost_to_ipv4", "localhost:17890", "127.0.0.1", 17890},
		{"ipv4_to_localhost", "127.0.0.1:17890", "localhost", 17890},
		{"localhost_trailing_dot", "127.0.0.1:17890", "localhost.", 17890},
		{"localhost_trailing_dot_upper", "127.0.0.1:17890", "LOCALHOST.", 17890},
		{"ipv4_trailing_dot", "127.0.0.1:17890", "127.0.0.1.", 17890},
		{"ipv6_loopback", "[::1]:17890", "127.0.0.1", 17890},
		{"wildcard_ipv4", "0.0.0.0:17890", "127.0.0.1", 17890},
		{"wildcard_ipv6", "[::]:17890", "localhost", 17890},
		{"wildcard_ipv6_colon_zero", "127.0.0.1:17890", "::0", 17890},
		{"wildcard_ipv6_bracket_colon_zero", "localhost:17890", "[::0]", 17890},
		{"wildcard_ipv6_full_zero", "[::1]:17890", "0:0:0:0:0:0:0:0", 17890},
		{"wildcard_ipv4_mapped_ipv6_zero", "127.0.0.1:17890", "::ffff:0.0.0.0", 17890},
		{"wildcard_ipv4_mapped_ipv6_bracket_zero", "localhost:17890", "[::ffff:0.0.0.0]", 17890},
		{"listen_colon_zero_to_loopback", "[::0]:17890", "::1", 17890},
		{"listen_full_zero_to_localhost", "[0:0:0:0:0:0:0:0]:17890", "localhost", 17890},
		{"listen_mapped_zero_to_colon_zero", "[::ffff:0.0.0.0]:17890", "::0", 17890},
		{"empty_host_listen", ":17890", "127.0.0.1", 17890},
		// IPv6 Zone ID 变体（127.0.0.1 与 [::] 监听）
		{"127_zone_unspec", "127.0.0.1:17890", "::%1", 17890},
		{"127_zone_bracket_unspec", "127.0.0.1:17890", "[::%1]", 17890},
		{"127_zone_colon_zero", "127.0.0.1:17890", "::0%1", 17890},
		{"127_zone_full_zero", "127.0.0.1:17890", "0:0:0:0:0:0:0:0%1", 17890},
		{"127_zone_loopback_lo0", "127.0.0.1:17890", "::1%lo0", 17890},
		{"127_zone_loopback_1", "127.0.0.1:17890", "::1%1", 17890},
		{"127_zone_bracket_loopback_lo0", "127.0.0.1:17890", "[::1%lo0]", 17890},
		{"127_zone_mapped_zero", "127.0.0.1:17890", "::ffff:0.0.0.0%1", 17890},
		{"127_zone_mapped_loopback", "127.0.0.1:17890", "::ffff:127.0.0.1%1", 17890},
		{"any6_zone_unspec", "[::]:17890", "::%1", 17890},
		{"any6_zone_bracket_unspec", "[::]:17890", "[::%1]", 17890},
		{"any6_zone_colon_zero", "[::]:17890", "::0%1", 17890},
		{"any6_zone_full_zero", "[::]:17890", "0:0:0:0:0:0:0:0%1", 17890},
		{"any6_zone_loopback_lo0", "[::]:17890", "::1%lo0", 17890},
		{"any6_zone_loopback_1", "[::]:17890", "::1%1", 17890},
		{"any6_zone_bracket_loopback_lo0", "[::]:17890", "[::1%lo0]", 17890},
		{"any6_zone_mapped_zero", "[::]:17890", "::ffff:0.0.0.0%1", 17890},
		{"any6_zone_mapped_loopback", "[::]:17890", "::ffff:127.0.0.1%1", 17890},
	}
	for _, tc := range loopCases {
		t.Run("self_loop_"+tc.name, func(t *testing.T) {
			c := DefaultConfig()
			c.ListenAddr = tc.listen
			c.Upstream = UpstreamConfig{Type: UpstreamTypeHTTP, Host: tc.upHost, Port: tc.upPort}
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "self-loop") {
				t.Fatalf("expected self-loop validation error for %+v, got %v", tc, err)
			}
		})
	}
	for _, z := range []string{"::%1", "[::%1]", "::0%1", "0:0:0:0:0:0:0:0%1", "::1%lo0", "::1%1", "::ffff:0.0.0.0%1", "::ffff:127.0.0.1%1", "[::1%lo0]"} {
		for _, listen := range []string{"127.0.0.1:17890", "[::]:17890"} {
			if !isSelfLoopAddress(listen, z, 17890) {
				t.Fatalf("expected isSelfLoopAddress(%q, %q, 17890) to be true", listen, z)
			}
		}
	}
	if !isSelfLoopAddress("localhost.:17890", "127.0.0.1", 17890) {
		t.Fatalf("expected isSelfLoopAddress(localhost.:17890, 127.0.0.1, 17890) to be true")
	}

	// 非自环链路本地 IPv6（含 Zone ID）同端口允许通过 Validate
	linkLocalOK := DefaultConfig()
	linkLocalOK.ListenAddr = "127.0.0.1:17890"
	linkLocalOK.Upstream = UpstreamConfig{Type: UpstreamTypeHTTP, Host: "fe80::1%eth0", Port: 17890}
	if err := linkLocalOK.Validate(); err != nil {
		t.Fatalf("non-loopback link-local IPv6 with Zone ID must pass Validate: %v", err)
	}

	// 不同端口合法
	okCfg := DefaultConfig()
	okCfg.ListenAddr = "127.0.0.1:17890"
	okCfg.Upstream = UpstreamConfig{Type: UpstreamTypeHTTP, Host: "127.0.0.1", Port: 17891}
	if err := okCfg.Validate(); err != nil {
		t.Fatalf("different port must pass Validate: %v", err)
	}

	// BypassHosts 拒绝引号与批处理/Shell 注入元字符
	badBypass := []string{
		`foo"&echo INJECTED`,
		`foo'bar`,
		`foo|calc`,
		`foo>out.txt`,
		`foo<in.txt`,
		`foo^bar`,
		`%APPDATA%`,
		`$(whoami)`,
		"foo;ls",
		"foo`id`",
		"foo bar",
		"foo\tbar",
	}
	for _, b := range badBypass {
		c := DefaultConfig()
		c.BypassHosts = []string{"localhost", b}
		if err := c.Validate(); err == nil {
			t.Fatalf("expected BypassHosts entry %q to be rejected by Validate", b)
		}
	}

	// 合法 BypassHosts 字符集（域名、通配、IPv4/IPv6、CIDR、端口）
	cGood := DefaultConfig()
	cGood.BypassHosts = []string{"localhost", "127.0.0.1", "::1", "[::1]:8080", "*.internal.local", ".corp.net", "10.0.0.0/8", "fe80::1/64"}
	if err := cGood.Validate(); err != nil {
		t.Fatalf("expected valid BypassHosts to pass, got %v", err)
	}
}
