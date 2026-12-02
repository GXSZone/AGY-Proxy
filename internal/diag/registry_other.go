//go:build !windows && !darwin && !linux

package diag

import "context"

// readSystemProxySettingsOS 在其他平台返回空系统代理配置。
func readSystemProxySettingsOS(_ context.Context) ([]UpstreamCandidate, error) {
	return nil, nil
}
