package accountauth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	jetskiTokenRelPath = ".gemini/jetski-standalone-oauth-token"
	cliTokenRelPath    = ".gemini/antigravity-cli/antigravity-oauth-token"
)

// DecodeIDTokenEmail 使用纯标准库本地解码 JWT id_token 的 Payload 并提取 email 声明。
func DecodeIDTokenEmail(idToken string) (string, error) {
	trimmed := strings.TrimSpace(idToken)
	if trimmed == "" {
		return "", errors.New("empty id_token")
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) != 3 {
		return "", errors.New("invalid JWT segment count")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		// 兼容可能带 '=' 填充的 base64url
		if padded, pErr := base64.URLEncoding.DecodeString(parts[1]); pErr == nil {
			payloadBytes = padded
		} else {
			return "", fmt.Errorf("decode id_token payload: %w", err)
		}
	}
	defer clear(payloadBytes)

	var claims struct {
		Email string `json:"email"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return "", fmt.Errorf("parse id_token claims: %w", err)
	}
	return strings.TrimSpace(claims.Email), nil
}

// WriteSandboxTokens 将凭据以 0600 权限原子双写至隔离 Profile 的 .gemini 目录。
// 绝不修改宿主机全局凭据存储或原始软件安装目录。
func WriteSandboxTokens(profileHome string, tok *SandboxTokenFile) error {
	home := strings.TrimSpace(profileHome)
	if home == "" {
		return errors.New("profile home directory is required")
	}
	if tok == nil || strings.TrimSpace(tok.Token.RefreshToken) == "" {
		return errors.New("refresh_token is required")
	}

	normalized := SandboxTokenFile{
		Token: SandboxOAuthToken{
			AccessToken:  strings.TrimSpace(tok.Token.AccessToken),
			TokenType:    strings.TrimSpace(tok.Token.TokenType),
			RefreshToken: strings.TrimSpace(tok.Token.RefreshToken),
			Expiry:       strings.TrimSpace(tok.Token.Expiry),
		},
		AuthMethod: strings.TrimSpace(tok.AuthMethod),
		IDToken:    strings.TrimSpace(tok.IDToken),
	}
	if normalized.Token.TokenType == "" {
		normalized.Token.TokenType = DefaultTokenType
	}
	if normalized.AuthMethod == "" {
		normalized.AuthMethod = DefaultAuthMethod
	}

	payload, err := json.MarshalIndent(normalized, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal sandbox token: %w", err)
	}
	payload = append(payload, '\n')
	defer clear(payload)

	targets := []string{
		filepath.Join(home, filepath.FromSlash(jetskiTokenRelPath)),
		filepath.Join(home, filepath.FromSlash(cliTokenRelPath)),
	}
	for _, dst := range targets {
		if err := writeSensitiveFileAtomic(dst, payload); err != nil {
			return err
		}
	}
	return nil
}

// HasSandboxCredentials 检查隔离沙盒内是否存在非空主凭据文件。
func HasSandboxCredentials(profileHome string) bool {
	home := strings.TrimSpace(profileHome)
	if home == "" {
		return false
	}
	p := filepath.Join(home, filepath.FromSlash(jetskiTokenRelPath))
	st, err := os.Stat(p)
	return err == nil && !st.IsDir() && st.Size() > 0
}

// ReadSandboxMeta 仅返回沙盒凭据的脱敏摘要（邮箱与存在性），绝不向调用方返回任何 Token 明文。
func ReadSandboxMeta(profileHome string) (email string, hasCreds bool) {
	home := strings.TrimSpace(profileHome)
	if home == "" {
		return "", false
	}
	p := filepath.Join(home, filepath.FromSlash(jetskiTokenRelPath))
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) == 0 {
		return "", false
	}
	defer clear(raw)

	var tf SandboxTokenFile
	if err := json.Unmarshal(raw, &tf); err == nil {
		if e, dErr := DecodeIDTokenEmail(tf.IDToken); dErr == nil && e != "" {
			email = e
		}
	}
	return email, true
}

func writeSensitiveFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create sandbox credential dir %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tok-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp token file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp token file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp token file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp token file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp token file: %w", err)
	}
	if err := renameSensitiveFileOS(tmpName, path); err != nil {
		return fmt.Errorf("rename token file to %q: %w", path, err)
	}
	_ = os.Chmod(path, 0o600)
	cleanup = false
	return nil
}
