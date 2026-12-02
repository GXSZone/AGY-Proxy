//go:build !windows

package config

// SyncAutoStart 在非 Windows 平台保持为安全无操作实现（后续按平台自启规范扩展）。
func SyncAutoStart(_ bool, _ string, _ bool) error {
	return nil
}
