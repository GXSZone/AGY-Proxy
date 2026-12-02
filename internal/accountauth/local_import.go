package accountauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	LocalSourceJetski = "file_jetski"
	LocalSourceCLI    = "file_cli"
	LocalSourceSys    = "sys_cred"
)

// LocalSourceInfo 描述本机单次只读探测到的凭据来源摘要（绝不含任何 Token 明文）。
type LocalSourceInfo struct {
	SourceID     string `json:"source_id"`
	Label        string `json:"label"`
	Available    bool   `json:"available"`
	AccountEmail string `json:"account_email,omitempty"`
	Warning      string `json:"warning,omitempty"`
}

// ResolveHostHome 解析当前宿主真实用户主目录。
func ResolveHostHome() string {
	if runtime.GOOS != "windows" {
		if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
			return filepath.Clean(h)
		}
		if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
			return filepath.Clean(h)
		}
		if h := strings.TrimSpace(os.Getenv("USERPROFILE")); h != "" {
			return filepath.Clean(h)
		}
		return ""
	}
	if h := strings.TrimSpace(os.Getenv("USERPROFILE")); h != "" {
		return filepath.Clean(h)
	}
	if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
		return filepath.Clean(h)
	}
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return filepath.Clean(h)
	}
	return ""
}

// ProbeLocalSources 显式单次只读探测本机通用凭据文件与系统凭据存储可用性（零后台轮询、绝不回传 Token）。
func ProbeLocalSources(ctx context.Context, hostHome string) ([]LocalSourceInfo, error) {
	if strings.TrimSpace(hostHome) == "" {
		hostHome = ResolveHostHome()
	}

	var out []LocalSourceInfo

	// 1. ~/.gemini/jetski-standalone-oauth-token
	jetskiPath := filepath.Join(hostHome, filepath.FromSlash(jetskiTokenRelPath))
	jAvail, jEmail := probeTokenFileReadOnly(jetskiPath)
	out = append(out, LocalSourceInfo{
		SourceID:     LocalSourceJetski,
		Label:        "桌面/文件令牌 (~/.gemini/jetski-standalone-oauth-token)",
		Available:    jAvail,
		AccountEmail: jEmail,
		Warning:      "100% 只读复制到新沙盒，绝不修改原文件",
	})

	// 2. ~/.gemini/antigravity-cli/antigravity-oauth-token
	cliPath := filepath.Join(hostHome, filepath.FromSlash(cliTokenRelPath))
	cAvail, cEmail := probeTokenFileReadOnly(cliPath)
	out = append(out, LocalSourceInfo{
		SourceID:     LocalSourceCLI,
		Label:        "CLI 文件令牌 (~/.gemini/antigravity-cli)",
		Available:    cAvail,
		AccountEmail: cEmail,
		Warning:      "100% 只读复制到新沙盒，绝不修改原文件",
	})

	// 3. OS 共享系统凭据（只读探测）
	sysAvail, sysEmail, sysNote := probeOSSystemCredentialAvailable(ctx)
	out = append(out, LocalSourceInfo{
		SourceID:     LocalSourceSys,
		Label:        "系统共享凭据存储",
		Available:    sysAvail,
		AccountEmail: sysEmail,
		Warning:      sysNote,
	})

	return out, nil
}

// ExtractLocalSource 从指定本机来源单次只读提取凭据，优先本地解码 id_token 邮箱；
// 仅在缺失 email 或 access_token 且提供 proxyAddr 与 clientCfg 时走绑定代理执行单次刷新。
func ExtractLocalSource(
	ctx context.Context,
	sourceID string,
	hostHome string,
	proxyAddr string,
	clientCfg *OAuthClientConfig,
	endpoints OAuthEndpoints,
) (*SandboxTokenFile, *CredentialMeta, error) {
	if strings.TrimSpace(hostHome) == "" {
		hostHome = ResolveHostHome()
	}

	var raw []byte
	var err error
	switch strings.TrimSpace(sourceID) {
	case LocalSourceJetski:
		raw, err = os.ReadFile(filepath.Join(hostHome, filepath.FromSlash(jetskiTokenRelPath)))
	case LocalSourceCLI:
		raw, err = os.ReadFile(filepath.Join(hostHome, filepath.FromSlash(cliTokenRelPath)))
	case LocalSourceSys:
		var ok bool
		var note string
		raw, ok, note, err = readOSSystemCredential(ctx)
		if err == nil && !ok {
			return nil, nil, errors.New(note)
		}
	default:
		return nil, nil, fmt.Errorf("未知本机凭据来源 %q", sourceID)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("读取本机凭据 (%s) 失败: %w", sourceID, err)
	}
	defer clear(raw)

	tf, err := parseAnySandboxCredentialBytes(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("解析本机凭据 (%s) 失败: %w", sourceID, err)
	}

	email, _ := DecodeIDTokenEmail(tf.IDToken)
	var scopeWarn string

	// 若未解出 email 或缺少 access_token 且具备完整代理和客户端配置，按需经由绑定代理刷新一次以补齐或校验
	if (email == "" || tf.Token.AccessToken == "") && strings.TrimSpace(proxyAddr) != "" && clientCfg != nil && clientCfg.ClientID != "" {
		refreshed, sw, rErr := RefreshAccessToken(ctx, endpoints, *clientCfg, tf.Token.RefreshToken, proxyAddr)
		if rErr != nil {
			if tf.Token.AccessToken == "" {
				return nil, nil, fmt.Errorf("本机凭据缺少 access_token 且刷新验证失败: %w", rErr)
			}
			scopeWarn = fmt.Sprintf("本地已有 access_token 但刷新补齐信息失败: %v", rErr)
		} else if refreshed != nil {
			if refreshed.Token.RefreshToken != "" {
				tf.Token.RefreshToken = refreshed.Token.RefreshToken
			}
			if refreshed.Token.AccessToken != "" {
				tf.Token.AccessToken = refreshed.Token.AccessToken
			}
			if refreshed.Token.Expiry != "" {
				tf.Token.Expiry = refreshed.Token.Expiry
			}
			if refreshed.IDToken != "" {
				tf.IDToken = refreshed.IDToken
			}
			scopeWarn = sw
			if e2, _ := DecodeIDTokenEmail(tf.IDToken); e2 != "" {
				email = e2
			}
			if email == "" && tf.Token.AccessToken != "" {
				if uEmail, uErr := FetchUserInfoEmail(ctx, endpoints, tf.Token.AccessToken, proxyAddr); uErr == nil {
					email = uEmail
				}
			}
		}
	}

	meta := &CredentialMeta{
		Email:          email,
		AuthSource:     AuthSourceLocalImport,
		HasCredentials: true,
		ScopeWarning:   scopeWarn,
	}
	return tf, meta, nil
}

func probeTokenFileReadOnly(path string) (available bool, email string) {
	if strings.TrimSpace(path) == "" {
		return false, ""
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return false, ""
	}
	defer clear(raw)
	tf, pErr := parseAnySandboxCredentialBytes(raw)
	if pErr != nil || tf == nil {
		return false, ""
	}
	email, _ = DecodeIDTokenEmail(tf.IDToken)
	return true, email
}

func parseAnySandboxCredentialBytes(raw []byte) (*SandboxTokenFile, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return nil, errors.New("凭据内容为空")
	}

	var obj struct {
		Token *struct {
			AccessToken  string `json:"access_token"`
			TokenType    string `json:"token_type"`
			RefreshToken string `json:"refresh_token"`
			RefreshCamel string `json:"refreshToken"`
			Expiry       string `json:"expiry"`
		} `json:"token"`
		AccessToken  string `json:"access_token"`
		AccessCamel  string `json:"accessToken"`
		TokenType    string `json:"token_type"`
		RefreshToken string `json:"refresh_token"`
		RefreshCamel string `json:"refreshToken"`
		Expiry       string `json:"expiry"`
		AuthMethod   string `json:"auth_method"`
		IDToken      string `json:"id_token"`
		IDTokenCamel string `json:"idToken"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, err
	}

	var access, tokenType, refresh, expiry, idToken string
	if obj.Token != nil {
		access = obj.Token.AccessToken
		tokenType = obj.Token.TokenType
		refresh = obj.Token.RefreshToken
		if refresh == "" {
			refresh = obj.Token.RefreshCamel
		}
		expiry = obj.Token.Expiry
	}
	if refresh == "" {
		refresh = obj.RefreshToken
	}
	if refresh == "" {
		refresh = obj.RefreshCamel
	}
	if access == "" {
		access = obj.AccessToken
	}
	if access == "" {
		access = obj.AccessCamel
	}
	if tokenType == "" {
		tokenType = obj.TokenType
	}
	if tokenType == "" {
		tokenType = DefaultTokenType
	}
	if expiry == "" {
		expiry = obj.Expiry
	}
	idToken = obj.IDToken
	if idToken == "" {
		idToken = obj.IDTokenCamel
	}
	if strings.TrimSpace(refresh) == "" {
		return nil, errors.New("凭据 JSON 中缺少 refresh_token")
	}
	if err := validateRefreshTokenFormat(strings.TrimSpace(refresh)); err != nil {
		return nil, fmt.Errorf("凭据 JSON 中 refresh_token 无效: %w", err)
	}
	if strings.HasPrefix(strings.TrimSpace(refresh), "1//") && len(strings.TrimSpace(refresh)) <= 3 {
		return nil, errors.New("凭据 JSON 中 refresh_token 载荷为空")
	}
	method := strings.TrimSpace(obj.AuthMethod)
	if method == "" {
		method = DefaultAuthMethod
	}

	return &SandboxTokenFile{
		Token: SandboxOAuthToken{
			AccessToken:  strings.TrimSpace(access),
			TokenType:    strings.TrimSpace(tokenType),
			RefreshToken: strings.TrimSpace(refresh),
			Expiry:       strings.TrimSpace(expiry),
		},
		AuthMethod: method,
		IDToken:    strings.TrimSpace(idToken),
	}, nil
}
