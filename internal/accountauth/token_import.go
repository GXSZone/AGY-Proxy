package accountauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ParsedTokenInput 描述单条解析后的 Token 或 JSON 导入项。
type ParsedTokenInput struct {
	Email       string
	TokenFile   *SandboxTokenFile
	NeedsOnline bool
}

// TokenImportOptions 控制 Token / JSON 导入的代理强制与限速策略。
type TokenImportOptions struct {
	ProxyAddr    string
	Client       *OAuthClientConfig
	Endpoints    OAuthEndpoints
	VerifyOnline bool
	MinInterval  time.Duration // 默认 300ms
}

// TokenImportItemResult 为单个导入项的处理结果（Token 仅用于当次落盘，不建议序列化暴露）。
type TokenImportItemResult struct {
	TokenFile *SandboxTokenFile `json:"-"`
	Meta      CredentialMeta    `json:"meta"`
	Error     string            `json:"error,omitempty"`
}

// ParseTokenInputs 解析单条/多行 1//... Refresh Token 或单对象/数组 JSON；
// 明确拒绝包含 "----" 分隔符的号商批号格式。
func ParseTokenInputs(raw string) ([]ParsedTokenInput, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\xef\xbb\xbf"))
	if trimmed == "" {
		return nil, errors.New("输入内容不能为空")
	}
	if strings.Contains(trimmed, "----") {
		return nil, errors.New("出于安全合规限制，不支持包含 '----' 分隔符的批量账号密码格式；请使用 Refresh Token (1//...) 或官方 JSON")
	}

	// 1. JSON 对象或数组模式
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return parseJSONTokenInputs(trimmed)
	}

	// 2. 纯文本 1//... 多行模式（去重 + 硬上限防止批量滥用）
	lines := strings.Split(trimmed, "\n")
	seen := make(map[string]struct{})
	var out []ParsedTokenInput
	for _, line := range lines {
		val := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if val == "" {
			continue
		}
		if strings.Contains(val, "----") {
			return nil, errors.New("不支持包含 '----' 分隔符的批量账号密码格式")
		}
		if !strings.HasPrefix(val, "1//") || len(val) <= 3 {
			return nil, fmt.Errorf("无法识别的 Token 行（Refresh Token 应以 1// 开头且包含有效载荷，或提交标准 JSON）")
		}
		if err := validateRefreshTokenFormat(val); err != nil {
			return nil, err
		}
		if _, dup := seen[val]; dup {
			continue
		}
		seen[val] = struct{}{}
		if len(out) >= MaxBatchTokenLines {
			return nil, fmt.Errorf("单次最多导入 %d 条 Token，请分批安全操作", MaxBatchTokenLines)
		}
		out = append(out, ParsedTokenInput{
			TokenFile: &SandboxTokenFile{
				Token: SandboxOAuthToken{
					TokenType:    DefaultTokenType,
					RefreshToken: val,
				},
				AuthMethod: DefaultAuthMethod,
			},
			NeedsOnline: true,
		})
	}
	if len(out) == 0 {
		return nil, errors.New("未解析到有效的 Refresh Token")
	}
	return out, nil
}

func parseJSONTokenInputs(trimmed string) ([]ParsedTokenInput, error) {
	type jsonItem struct {
		Email        string `json:"email"`
		AccountEmail string `json:"account_email"`
		AccessToken  string `json:"access_token"`
		AccessCamel  string `json:"accessToken"`
		TokenType    string `json:"token_type"`
		RefreshToken string `json:"refresh_token"`
		RefreshCamel string `json:"refreshToken"`
		Expiry       string `json:"expiry"`
		AuthMethod   string `json:"auth_method"`
		IDToken      string `json:"id_token"`
		IDTokenCamel string `json:"idToken"`
		Token        *struct {
			AccessToken  string `json:"access_token"`
			TokenType    string `json:"token_type"`
			RefreshToken string `json:"refresh_token"`
			RefreshCamel string `json:"refreshToken"`
			Expiry       string `json:"expiry"`
		} `json:"token"`
	}

	var items []jsonItem
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
			return nil, fmt.Errorf("解析 JSON 数组失败: %w", err)
		}
	} else {
		var single jsonItem
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			return nil, fmt.Errorf("解析 JSON 对象失败: %w", err)
		}
		items = []jsonItem{single}
	}

	if len(items) == 0 {
		return nil, errors.New("JSON 中未包含任何账号记录")
	}
	if len(items) > MaxBatchTokenLines {
		return nil, fmt.Errorf("单次最多导入 %d 条 JSON 账号记录", MaxBatchTokenLines)
	}

	seen := make(map[string]struct{}, len(items))
	var out []ParsedTokenInput
	for i, it := range items {
		var access, ttype, refresh, expiry, idToken string
		if it.Token != nil {
			access = it.Token.AccessToken
			ttype = it.Token.TokenType
			refresh = it.Token.RefreshToken
			if refresh == "" {
				refresh = it.Token.RefreshCamel
			}
			expiry = it.Token.Expiry
		}
		if refresh == "" {
			refresh = it.RefreshToken
		}
		if refresh == "" {
			refresh = it.RefreshCamel
		}
		if access == "" {
			access = it.AccessToken
		}
		if access == "" {
			access = it.AccessCamel
		}
		if ttype == "" {
			ttype = it.TokenType
		}
		if ttype == "" {
			ttype = DefaultTokenType
		}
		if expiry == "" {
			expiry = it.Expiry
		}
		idToken = it.IDToken
		if idToken == "" {
			idToken = it.IDTokenCamel
		}

		refresh = strings.TrimSpace(refresh)
		if refresh == "" {
			return nil, fmt.Errorf("第 %d 条 JSON 记录缺少 refresh_token", i+1)
		}
		if strings.HasPrefix(refresh, "1//") && len(refresh) <= 3 {
			return nil, fmt.Errorf("第 %d 条 JSON 记录 refresh_token 载荷为空", i+1)
		}
		if err := validateRefreshTokenFormat(refresh); err != nil {
			return nil, fmt.Errorf("第 %d 条 JSON 记录 refresh_token 格式无效: %w", i+1, err)
		}
		if hasControlOrNewline(access) || hasControlOrNewline(idToken) {
			return nil, fmt.Errorf("第 %d 条 JSON 记录包含非法控制字符", i+1)
		}
		if _, dup := seen[refresh]; dup {
			continue
		}
		seen[refresh] = struct{}{}

		email := strings.TrimSpace(it.Email)
		if email == "" {
			email = strings.TrimSpace(it.AccountEmail)
		}
		if email == "" && idToken != "" {
			email, _ = DecodeIDTokenEmail(idToken)
		}
		method := strings.TrimSpace(it.AuthMethod)
		if method == "" {
			method = DefaultAuthMethod
		}

		tf := &SandboxTokenFile{
			Token: SandboxOAuthToken{
				AccessToken:  strings.TrimSpace(access),
				TokenType:    strings.TrimSpace(ttype),
				RefreshToken: refresh,
				Expiry:       strings.TrimSpace(expiry),
			},
			AuthMethod: method,
			IDToken:    strings.TrimSpace(idToken),
		}
		// 若缺少 access_token 或无邮箱则需要经绑定代理单次刷新补齐
		needsOnline := tf.Token.AccessToken == "" || email == ""
		out = append(out, ParsedTokenInput{
			Email:       email,
			TokenFile:   tf,
			NeedsOnline: needsOnline,
		})
	}
	return out, nil
}

// ImportParsedTokens 串行处理解析后的导入项；任何网络刷新均强制走绑定代理并保证相邻请求间隔 >= 300ms。
func ImportParsedTokens(ctx context.Context, inputs []ParsedTokenInput, opts TokenImportOptions) ([]TokenImportItemResult, error) {
	if len(inputs) == 0 {
		return nil, errors.New("没有可导入的账号凭据")
	}
	minGap := opts.MinInterval
	if minGap <= 0 {
		minGap = TokenRefreshMinInterval
	}

	results := make([]TokenImportItemResult, 0, len(inputs))
	networkCalls := 0

	for _, item := range inputs {
		if ctx.Err() != nil {
			return results, ctx.Err()
		}
		tf := item.TokenFile
		email := item.Email
		var scopeWarn string

		if item.NeedsOnline || opts.VerifyOnline {
			if strings.TrimSpace(opts.ProxyAddr) == "" {
				results = append(results, TokenImportItemResult{
					Error: "需要经绑定代理联网验证/刷新，但当前未配置或未启动代理出口",
				})
				continue
			}
			if opts.Client == nil || strings.TrimSpace(opts.Client.ClientID) == "" || strings.TrimSpace(opts.Client.ClientSecret) == "" {
				results = append(results, TokenImportItemResult{
					Error: "缺少 OAuth2 Client 配置（无法联网刷新），请确认本机已安装官方客户端或设置环境变量",
				})
				continue
			}

			if networkCalls > 0 {
				timer := time.NewTimer(minGap)
				select {
				case <-ctx.Done():
					timer.Stop()
					return results, ctx.Err()
				case <-timer.C:
				}
			}
			networkCalls++

			refreshed, sw, rErr := RefreshAccessToken(ctx, opts.Endpoints, *opts.Client, tf.Token.RefreshToken, opts.ProxyAddr)
			if rErr != nil {
				results = append(results, TokenImportItemResult{
					Error: rErr.Error(),
				})
				continue
			}
			tf = refreshed
			scopeWarn = sw
			if e2, _ := DecodeIDTokenEmail(tf.IDToken); e2 != "" {
				email = e2
			}
			if email == "" && tf.Token.AccessToken != "" {
				if uEmail, uErr := FetchUserInfoEmail(ctx, opts.Endpoints, tf.Token.AccessToken, opts.ProxyAddr); uErr == nil && uEmail != "" {
					email = uEmail
				}
			}
		}

		results = append(results, TokenImportItemResult{
			TokenFile: tf,
			Meta: CredentialMeta{
				Email:          email,
				AuthSource:     AuthSourceTokenImport,
				HasCredentials: true,
				ScopeWarning:   scopeWarn,
			},
		})
	}
	return results, nil
}

func validateRefreshTokenFormat(rt string) error {
	if strings.TrimSpace(rt) == "" {
		return errors.New("refresh_token 不能为空")
	}
	for i := 0; i < len(rt); i++ {
		b := rt[i]
		if b <= 0x20 || b == 0x7f {
			return errors.New("refresh_token 不能包含空白或控制字符")
		}
	}
	return nil
}

func hasControlOrNewline(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}
