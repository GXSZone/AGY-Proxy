package accountauth

import (
	"bytes"
	"path"
	"strings"
)

// parseSystemCredentialOutput 清洗系统凭据工具（macOS security / Linux secret-tool）标准输出前后空白并返回独立拷贝。
func parseSystemCredentialOutput(raw []byte) ([]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false
	}
	cp := make([]byte, len(trimmed))
	copy(cp, trimmed)
	return cp, true
}

func buildMacOSSecurityProbeNote(hasSecurity bool) (available bool, note string) {
	if !hasSecurity {
		return false, "未找到 macOS security 工具，无法读取 Keychain"
	}
	return true, "macOS Keychain (点击导入时将触发系统 Keychain 授权确认弹窗)"
}

func buildLinuxSecretToolProbeNote(hasSecretTool bool) string {
	if !hasSecretTool {
		return "未安装 libsecret-tools (secret-tool)，可改用 ~/.gemini 文件或 Token/JSON 导入"
	}
	return "Linux Secret Service (secret-tool 只读)"
}

// StateVSCDBCandidatePaths 按操作系统返回旧版 IDE state.vscdb 的只读候选路径列表（不引入 SQLite 依赖）。
func StateVSCDBCandidatePaths(goos, home, appData, xdgConfig string) []string {
	var roots []string
	switch goos {
	case "windows":
		base := strings.TrimSpace(appData)
		if base == "" && strings.TrimSpace(home) != "" {
			base = strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(home), "\\", "/"), "/") + "/AppData/Roaming"
		}
		if base != "" {
			norm := strings.TrimRight(strings.ReplaceAll(base, "\\", "/"), "/")
			roots = append(roots, norm+"/Antigravity IDE", norm+"/Antigravity")
		}
	case "darwin":
		h := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(home), "\\", "/"), "/")
		if h != "" {
			base := h + "/Library/Application Support"
			roots = append(roots, base+"/Antigravity IDE", base+"/Antigravity")
		}
	default:
		base := strings.TrimSpace(xdgConfig)
		if base == "" && strings.TrimSpace(home) != "" {
			base = strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(home), "\\", "/"), "/") + "/.config"
		}
		if base != "" {
			norm := strings.TrimRight(strings.ReplaceAll(base, "\\", "/"), "/")
			roots = append(roots, norm+"/Antigravity IDE", norm+"/Antigravity")
		}
	}

	out := make([]string, 0, len(roots))
	for _, r := range roots {
		out = append(out, path.Join(r, "User", "globalStorage", "state.vscdb"))
	}
	return out
}
