//go:build windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	windowsRunRegPath   = `Software\Microsoft\Windows\CurrentVersion\Run`
	windowsRunValueName = "AGYProxy"
)

// SyncAutoStart 在用户主动切换开机自启且非沙盒/禁用注册表模式下同步当前用户 Run 项。
// 当 noRegistry 为 true 或 AGY_PROXY_NO_REGISTRY=1 时严格跳过，不触碰宿主机注册表。
func SyncAutoStart(enable bool, exePath string, noRegistry bool) error {
	if noRegistry || os.Getenv("AGY_PROXY_NO_REGISTRY") == "1" {
		return nil
	}
	if enable {
		clean := strings.TrimSpace(exePath)
		if clean == "" {
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			clean = exe
		}
		clean = filepath.Clean(clean)
		k, _, err := registry.CreateKey(registry.CURRENT_USER, windowsRunRegPath, registry.SET_VALUE)
		if err != nil {
			return err
		}
		defer k.Close()
		return k.SetStringValue(windowsRunValueName, `"`+clean+`"`)
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, windowsRunRegPath, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(windowsRunValueName); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}
