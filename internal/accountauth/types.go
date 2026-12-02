package accountauth

import (
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	AuthSourceOAuth       = "oauth"
	AuthSourceLocalImport = "local_import"
	AuthSourceTokenImport = "token_import"

	DefaultAuthMethod = "consumer"
	DefaultTokenType  = "Bearer"

	RequiredAICodeScope = "https://www.googleapis.com/auth/aicode"

	MaxBatchTokenLines      = 20
	TokenRefreshMinInterval = 300 * time.Millisecond
)

// StandardScopes 为官方消费者客户端使用的 7 项标准 OAuth2 权限作用域。
var StandardScopes = []string{
	"openid",
	"https://www.googleapis.com/auth/cloud-platform",
	"https://www.googleapis.com/auth/userinfo.email",
	"https://www.googleapis.com/auth/userinfo.profile",
	"https://www.googleapis.com/auth/cclog",
	"https://www.googleapis.com/auth/experimentsandconfigs",
	RequiredAICodeScope,
}

// SandboxOAuthToken 对齐官方 jetski-standalone-oauth-token 内部 token 对象。
type SandboxOAuthToken struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	Expiry       string `json:"expiry,omitempty"`
}

// SandboxTokenFile 对齐写入独立 Profile 沙盒目录的 JSON 凭据文件格式。
type SandboxTokenFile struct {
	Token      SandboxOAuthToken `json:"token"`
	AuthMethod string            `json:"auth_method"`
	IDToken    string            `json:"id_token,omitempty"`
}

// OAuthClientConfig 保存运行期提取或注入的公开 OAuth2 客户端配置（仅驻留内存，绝不写盘或硬编码）。
type OAuthClientConfig struct {
	ClientID     string
	ClientSecret string
	Source       string
}

// CredentialMeta 为对外暴露的严格脱敏账号元数据（绝不含任何 Token 明文）。
type CredentialMeta struct {
	Email          string `json:"account_email,omitempty"`
	AuthSource     string `json:"auth_source,omitempty"`
	HasCredentials bool   `json:"has_credentials"`
	ScopeWarning   string `json:"scope_warning,omitempty"`
}

// OAuthEndpoints 定义标准 Google OAuth2 端点（测试可注入本地 mock 端点）。
type OAuthEndpoints struct {
	AuthURL     string
	TokenURL    string
	UserInfoURL string
}

// DefaultOAuthEndpoints 返回标准 Google OAuth2 授权、换票与用户信息端点（支持环境变量覆盖回环测试桩或 HTTPS 端点）。
func DefaultOAuthEndpoints() OAuthEndpoints {
	return OAuthEndpoints{
		AuthURL:     resolveOAuthEndpointEnv("AGY_PROXY_OAUTH_AUTH_URL", "https://accounts.google.com/o/oauth2/v2/auth"),
		TokenURL:    resolveOAuthEndpointEnv("AGY_PROXY_OAUTH_TOKEN_URL", "https://oauth2.googleapis.com/token"),
		UserInfoURL: resolveOAuthEndpointEnv("AGY_PROXY_OAUTH_USERINFO_URL", "https://www.googleapis.com/oauth2/v2/userinfo"),
	}
}

func resolveOAuthEndpointEnv(envKey, fallback string) string {
	val := strings.TrimSpace(os.Getenv(envKey))
	if val == "" {
		return fallback
	}
	u, err := url.Parse(val)
	if err != nil || u.Hostname() == "" {
		return fallback
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme == "https" {
		return val
	}
	if scheme == "http" {
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if host == "127.0.0.1" || host == "localhost" || host == "::1" {
			return val
		}
	}
	return fallback
}
