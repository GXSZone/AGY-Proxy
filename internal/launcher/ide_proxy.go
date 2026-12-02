package launcher

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

// IDESyncProxyResult 对齐 IDESyncProxyDTO。
type IDESyncProxyResult struct {
	SettingsPath     string `json:"settings_path"`
	BackupPath       string `json:"backup_path"`
	HTTPProxy        string `json:"http_proxy"`
	HTTPProxySupport string `json:"http_proxy_support"`
	Restored         bool   `json:"restored"`
}

// SyncIDEProxy 安全协同用户级 Antigravity IDE settings.json 代理设置并执行逐字节备份与还原。
func SyncIDEProxy(appDataDir, gwAddr string, enable bool) (*IDESyncProxyResult, error) {
	cfgDir, err := config.ResolveConfigDir()
	if err != nil {
		return nil, err
	}
	return SyncIDEProxyWithConfigDir(cfgDir, appDataDir, gwAddr, enable)
}

// RestoreIDEProxy 还原用户级 Antigravity IDE settings.json。
func RestoreIDEProxy(appDataDir string) (*IDESyncProxyResult, error) {
	return SyncIDEProxy(appDataDir, "", false)
}

// SyncIDEProxyWithConfigDir 允许显式指定备份根目录（<configDir>/backups/）。
func SyncIDEProxyWithConfigDir(configDir, appDataDir, gwAddr string, enable bool) (*IDESyncProxyResult, error) {
	if strings.TrimSpace(configDir) == "" {
		resolved, err := config.ResolveConfigDir()
		if err != nil {
			return nil, err
		}
		configDir = resolved
	}
	settingsPath := resolveIDESettingsPath(appDataDir)
	backupPath, absentMarkerPath := ideBackupPaths(configDir, settingsPath)

	mu := lockForPath(settingsPath)
	mu.Lock()
	defer mu.Unlock()

	if enable {
		proxyURL, err := normalizeProxyURL(gwAddr)
		if err != nil {
			return nil, err
		}
		return enableIDEProxyLocked(settingsPath, backupPath, absentMarkerPath, proxyURL)
	}
	return disableIDEProxyLocked(settingsPath, backupPath, absentMarkerPath)
}

func resolveIDESettingsPath(appDataDir string) string {
	base := strings.TrimSpace(appDataDir)
	if base == "" {
		switch runtime.GOOS {
		case "windows":
			base = strings.TrimSpace(os.Getenv("APPDATA"))
			if base == "" {
				if uc, err := os.UserConfigDir(); err == nil {
					base = uc
				}
			}
			if base == "" {
				if home, err := os.UserHomeDir(); err == nil {
					base = filepath.Join(home, "AppData", "Roaming")
				}
			}
		case "darwin":
			if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
				base = filepath.Join(h, "Library", "Application Support")
			} else if uc, err := os.UserConfigDir(); err == nil && strings.TrimSpace(uc) != "" {
				base = uc
			} else if home, err := os.UserHomeDir(); err == nil {
				base = filepath.Join(home, "Library", "Application Support")
			}
		default:
			if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" && filepath.IsAbs(xdg) {
				base = xdg
			} else if uc, err := os.UserConfigDir(); err == nil && strings.TrimSpace(uc) != "" {
				base = uc
			} else if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
				base = filepath.Join(h, ".config")
			} else if home, err := os.UserHomeDir(); err == nil {
				base = filepath.Join(home, ".config")
			}
		}
	}
	return filepath.Join(base, "Antigravity IDE", "User", "settings.json")
}

func ideBackupPaths(configDir, settingsPath string) (backupPath, absentMarkerPath string) {
	key := filepath.Clean(settingsPath)
	if abs, err := filepath.Abs(key); err == nil {
		key = abs
	}
	key = strings.ToLower(key)
	sum := sha256.Sum256([]byte(key))
	tag := hex.EncodeToString(sum[:6])
	backupsDir := filepath.Join(configDir, "backups")
	return filepath.Join(backupsDir, "ide_settings_"+tag+".json.bak"),
		filepath.Join(backupsDir, "ide_settings_"+tag+".absent")
}

func enableIDEProxyLocked(settingsPath, backupPath, absentMarkerPath, proxyURL string) (*IDESyncProxyResult, error) {
	settingsMap := make(map[string]any)
	raw, readErr := readFileShared(settingsPath)
	fileExists := true
	if readErr != nil {
		if !errors.Is(readErr, os.ErrNotExist) {
			return nil, fmt.Errorf("read %s: %w", settingsPath, readErr)
		}
		fileExists = false
	}

	if fileExists {
		// 先校验 JSONC 合法性；若损坏立即报错且绝不写备份或覆盖原文件！
		if len(strings.TrimSpace(string(stripUTF8BOM(raw)))) > 0 {
			if err := parseJSONC(raw, &settingsMap); err != nil {
				return nil, fmt.Errorf("invalid JSONC in %s (file preserved untouched): %w", settingsPath, err)
			}
		}
		if settingsMap == nil {
			settingsMap = make(map[string]any)
		}
		// 首次备份：仅当既无备份也无缺失标记时逐字节原样拷贝，重复 enable 绝不覆写首次备份
		if !fileExistsSimple(backupPath) && !fileExistsSimple(absentMarkerPath) {
			if err := writeFileAtomic(backupPath, raw, 0o600); err != nil {
				return nil, fmt.Errorf("write backup %s: %w", backupPath, err)
			}
		}
	} else {
		if !fileExistsSimple(backupPath) && !fileExistsSimple(absentMarkerPath) {
			if err := writeFileAtomic(absentMarkerPath, []byte("absent\n"), 0o600); err != nil {
				return nil, fmt.Errorf("write absent marker %s: %w", absentMarkerPath, err)
			}
		}
	}

	settingsMap["http.proxy"] = proxyURL
	settingsMap["http.proxySupport"] = "override"

	out, err := json.MarshalIndent(settingsMap, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal settings.json: %w", err)
	}
	out = append(out, '\n')
	if err := writeFileAtomic(settingsPath, out, 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", settingsPath, err)
	}

	reportedBackup := ""
	if fileExistsSimple(backupPath) {
		reportedBackup = backupPath
	} else if fileExistsSimple(absentMarkerPath) {
		reportedBackup = absentMarkerPath
	}
	return &IDESyncProxyResult{
		SettingsPath:     settingsPath,
		BackupPath:       reportedBackup,
		HTTPProxy:        proxyURL,
		HTTPProxySupport: "override",
		Restored:         false,
	}, nil
}

func disableIDEProxyLocked(settingsPath, backupPath, absentMarkerPath string) (*IDESyncProxyResult, error) {
	// 1. 优先从逐字节原始备份精确还原，并清理本次周期的备份/缺失标记，以免影响后续启用周期的新快照
	if origBytes, err := readFileShared(backupPath); err == nil {
		if err := writeFileAtomic(settingsPath, origBytes, 0o644); err != nil {
			return nil, fmt.Errorf("restore %s from backup: %w", settingsPath, err)
		}
		_ = os.Remove(backupPath)
		_ = os.Remove(absentMarkerPath)
		return &IDESyncProxyResult{
			SettingsPath: settingsPath,
			BackupPath:   backupPath,
			Restored:     true,
		}, nil
	}

	// 2. 原先不存在文件的情况：安全清理代理键或移除仅包含代理键的文件，随后清理缺失标记
	if fileExistsSimple(absentMarkerPath) {
		if raw, err := readFileShared(settingsPath); err == nil {
			var m map[string]any
			if len(strings.TrimSpace(string(stripUTF8BOM(raw)))) > 0 {
				if pErr := parseJSONC(raw, &m); pErr != nil {
					return nil, fmt.Errorf("invalid JSONC in %s: %w", settingsPath, pErr)
				}
			}
			delete(m, "http.proxy")
			delete(m, "http.proxySupport")
			if len(m) == 0 {
				_ = os.Remove(settingsPath)
			} else {
				out, _ := json.MarshalIndent(m, "", "  ")
				out = append(out, '\n')
				if wErr := writeFileAtomic(settingsPath, out, 0o644); wErr != nil {
					return nil, wErr
				}
			}
		}
		_ = os.Remove(absentMarkerPath)
		_ = os.Remove(backupPath)
		return &IDESyncProxyResult{
			SettingsPath: settingsPath,
			BackupPath:   absentMarkerPath,
			Restored:     true,
		}, nil
	}

	// 3. 无备份的幂等清理：若文件不存在直接返回成功；若存在则仅删除代理键并保留其他键
	raw, err := readFileShared(settingsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &IDESyncProxyResult{
				SettingsPath: settingsPath,
				Restored:     true,
			}, nil
		}
		return nil, fmt.Errorf("read %s: %w", settingsPath, err)
	}
	if len(strings.TrimSpace(string(stripUTF8BOM(raw)))) == 0 {
		return &IDESyncProxyResult{
			SettingsPath: settingsPath,
			Restored:     true,
		}, nil
	}
	var m map[string]any
	if err := parseJSONC(raw, &m); err != nil {
		return nil, fmt.Errorf("invalid JSONC in %s (file preserved untouched): %w", settingsPath, err)
	}
	_, hasProxy := m["http.proxy"]
	_, hasSupport := m["http.proxySupport"]
	if hasProxy || hasSupport {
		delete(m, "http.proxy")
		delete(m, "http.proxySupport")
		out, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return nil, err
		}
		out = append(out, '\n')
		if err := writeFileAtomic(settingsPath, out, 0o644); err != nil {
			return nil, err
		}
	}
	return &IDESyncProxyResult{
		SettingsPath: settingsPath,
		Restored:     true,
	}, nil
}

func fileExistsSimple(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func normalizeProxyAddr(addr string) (string, error) {
	trimmed := strings.TrimSpace(addr)
	trimmed = strings.TrimPrefix(trimmed, "http://")
	trimmed = strings.TrimPrefix(trimmed, "https://")
	trimmed = strings.TrimRight(trimmed, "/")
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", fmt.Errorf("invalid proxy address: %q", addr)
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid proxy address %q: %w", addr, err)
	}
	if strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("invalid proxy address %q: empty host", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid proxy address %q: port must be 1..65535", addr)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func normalizeProxyURL(addr string) (string, error) {
	norm, err := normalizeProxyAddr(addr)
	if err != nil {
		return "", err
	}
	return "http://" + norm, nil
}
