//go:build linux

package accountauth

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
)

func probeOSSystemCredentialAvailable(ctx context.Context) (available bool, previewEmail string, note string) {
	if _, err := exec.LookPath("secret-tool"); err != nil {
		return false, "", buildLinuxSecretToolProbeNote(false)
	}
	raw, ok, n, err := readOSSystemCredential(ctx)
	if len(raw) > 0 {
		defer clear(raw)
	}
	if err != nil || !ok {
		return false, "", n
	}
	if tf, pErr := parseAnySandboxCredentialBytes(raw); pErr == nil && tf != nil {
		if email, eErr := DecodeIDTokenEmail(tf.IDToken); eErr == nil {
			previewEmail = email
		}
	}
	return true, previewEmail, buildLinuxSecretToolProbeNote(true)
}

func readOSSystemCredential(ctx context.Context) (raw []byte, available bool, note string, err error) {
	if _, lookErr := exec.LookPath("secret-tool"); lookErr != nil {
		return nil, false, "未安装 secret-tool，优雅跳过系统 Keyring 读取", nil
	}
	cmd := exec.CommandContext(ctx, "secret-tool", "lookup", "service", "gemini", "account", "antigravity")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if runErr := cmd.Run(); runErr != nil {
		return nil, false, "Linux Secret Service 中未找到凭据或 Keyring 未解锁", fmt.Errorf("secret-tool lookup: %w", runErr)
	}
	cp, ok := parseSystemCredentialOutput(stdout.Bytes())
	clear(stdout.Bytes())
	return cp, ok, "Linux Secret Service (只读)", nil
}
