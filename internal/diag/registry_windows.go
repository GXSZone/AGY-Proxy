//go:build windows

package diag

import (
	"context"
	"strings"

	"golang.org/x/sys/windows/registry"
)

func readSystemProxySettingsOS(_ context.Context) ([]UpstreamCandidate, error) {
	enabled, rawServer, err := readSystemProxySettings()
	if err != nil || !enabled || strings.TrimSpace(rawServer) == "" {
		return nil, err
	}
	parsed := parseWindowsProxyServer(rawServer)
	for i := range parsed {
		parsed[i].Source = "windows_system_proxy"
	}
	return parsed, nil
}

// readSystemProxySettings 以纯只读方式读取当前用户 Windows Internet Settings 注册表代理配置。
func readSystemProxySettings() (enabled bool, proxyServer string, err error) {
	k, err := registry.OpenKey(
		registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.READ,
	)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = k.Close() }()

	val, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || val == 0 {
		return false, "", nil
	}

	server, _, err := k.GetStringValue("ProxyServer")
	if err != nil {
		return true, "", nil
	}
	return true, server, nil
}
