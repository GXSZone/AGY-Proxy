//go:build darwin

package accountauth

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
)

const macOSKeychainService = "gemini"
const macOSKeychainAccount = "antigravity"

func probeOSSystemCredentialAvailable(_ context.Context) (available bool, previewEmail string, note string) {
	_, err := exec.LookPath("security")
	avail, n := buildMacOSSecurityProbeNote(err == nil)
	// 不在列表加载阶段主动触发 Keychain 授权弹窗；仅在用户显式点击导入时读取
	return avail, "", n
}

func readOSSystemCredential(ctx context.Context) (raw []byte, available bool, note string, err error) {
	if _, lookErr := exec.LookPath("security"); lookErr != nil {
		return nil, false, "未找到 macOS security 命令", nil
	}
	cmd := exec.CommandContext(ctx, "security", "find-generic-password", "-s", macOSKeychainService, "-a", macOSKeychainAccount, "-w")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		return nil, false, "macOS Keychain 未找到凭据或用户拒绝授权", fmt.Errorf("security find-generic-password: %w", runErr)
	}
	cp, ok := parseSystemCredentialOutput(stdout.Bytes())
	clear(stdout.Bytes())
	return cp, ok, "macOS Keychain (只读)", nil
}
