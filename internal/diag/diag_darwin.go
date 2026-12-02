//go:build darwin

package diag

import (
	"bytes"
	"context"
	"os/exec"
	"time"
)

// readSystemProxySettingsOS 以纯只读方式执行 scutil --proxy 获取 macOS 系统代理设置。
func readSystemProxySettingsOS(ctx context.Context) ([]UpstreamCandidate, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	subCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()

	out, err := exec.CommandContext(subCtx, "scutil", "--proxy").Output()
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		return nil, nil
	}
	return parseScutilProxyOutput(bytes.NewReader(out)), nil
}
