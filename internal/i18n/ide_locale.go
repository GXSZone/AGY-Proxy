package i18n

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const ideLangPackDirName = "agy-proxy.antigravity-zh-cn-1.0.0"

func resolveUserHome(userHomeDir string) (string, error) {
	if h := strings.TrimSpace(userHomeDir); h != "" {
		return h, nil
	}
	if runtime.GOOS != "windows" {
		if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
			return h, nil
		}
		if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
			return h, nil
		}
		if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
			return up, nil
		}
		return "", errors.New("resolve user home dir: empty home directory")
	}
	if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
		return up, nil
	}
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return h, nil
	}
	if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
		return h, nil
	}
	return "", errors.New("resolve user home dir: empty home directory")
}

// ApplyIDELocalization 安全管理用户级 ~/.antigravity-ide/argv.json 与用户级补充简体中文扩展。
// 绝不修改 Antigravity IDE 安装目录，绝不触碰官方 ms-ceintl.* 扩展。
func ApplyIDELocalization(userHomeDir string, enable bool) (*I18nActionResult, error) {
	home, err := resolveUserHome(userHomeDir)
	if err != nil {
		return nil, err
	}
	if !enable {
		return RevertIDELocalization(home)
	}

	ideDotDir := filepath.Join(home, ".antigravity-ide")
	argvPath := filepath.Join(ideDotDir, "argv.json")

	mu := lockForPath(argvPath)
	mu.Lock()
	defer mu.Unlock()

	argvMap := make(map[string]any)
	raw, readErr := readFileShared(argvPath)
	if readErr != nil {
		if !errors.Is(readErr, os.ErrNotExist) {
			return nil, fmt.Errorf("read %s: %w", argvPath, readErr)
		}
	} else if len(strings.TrimSpace(string(stripUTF8BOM(raw)))) > 0 {
		if err := parseJSONC(raw, &argvMap); err != nil {
			return nil, fmt.Errorf("invalid JSONC in %s (file preserved untouched): %w", argvPath, err)
		}
	}
	if argvMap == nil {
		argvMap = make(map[string]any)
	}
	argvMap["locale"] = "zh-cn"

	argvBytes, err := json.MarshalIndent(argvMap, "", "  ")
	if err != nil {
		return nil, err
	}
	argvBytes = append(argvBytes, '\n')
	if err := writeFileAtomic(argvPath, argvBytes, 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", argvPath, err)
	}

	if err := deploySupplementalLangPack(filepath.Join(ideDotDir, "extensions")); err != nil {
		return nil, err
	}

	return &I18nActionResult{
		TargetID:            "antigravity_ide",
		Applied:             true,
		Mode:                ModeUserLang,
		InstallDirUntouched: true,
		Detail:              fmt.Sprintf("已写入用户级 argv.json (locale=zh-cn) 并部署补充中文语言包至 %s", filepath.Join(ideDotDir, "extensions", ideLangPackDirName)),
	}, nil
}

// RevertIDELocalization 清理用户级 argv.json 的 locale=zh-cn 与自建 agy-proxy* 语言包，绝不触碰官方 ms-ceintl 扩展。
func RevertIDELocalization(userHomeDir string) (*I18nActionResult, error) {
	home, err := resolveUserHome(userHomeDir)
	if err != nil {
		return nil, err
	}
	ideDotDir := filepath.Join(home, ".antigravity-ide")
	argvPath := filepath.Join(ideDotDir, "argv.json")

	mu := lockForPath(argvPath)
	mu.Lock()
	defer mu.Unlock()

	raw, readErr := readFileShared(argvPath)
	if readErr != nil {
		if !errors.Is(readErr, os.ErrNotExist) {
			return nil, fmt.Errorf("read %s: %w", argvPath, readErr)
		}
	} else if len(strings.TrimSpace(string(stripUTF8BOM(raw)))) > 0 {
		var argvMap map[string]any
		if err := parseJSONC(raw, &argvMap); err != nil {
			return nil, fmt.Errorf("invalid JSONC in %s (file preserved untouched): %w", argvPath, err)
		}
		if _, hasLocale := argvMap["locale"]; hasLocale {
			delete(argvMap, "locale")
			out, err := json.MarshalIndent(argvMap, "", "  ")
			if err != nil {
				return nil, err
			}
			out = append(out, '\n')
			if err := writeFileAtomic(argvPath, out, 0o644); err != nil {
				return nil, err
			}
		}
	}

	extRoot := filepath.Join(ideDotDir, "extensions")
	if entries, err := os.ReadDir(extRoot); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			lowName := strings.ToLower(entry.Name())
			// 仅清理 agy-proxy 管理的语言包，绝对不碰 ms-ceintl.* 或其他第三方扩展
			if strings.HasPrefix(lowName, "agy-proxy") {
				_ = os.RemoveAll(filepath.Join(extRoot, entry.Name()))
			}
		}
	}

	return &I18nActionResult{
		TargetID:            "antigravity_ide",
		Applied:             false,
		Mode:                ModeUserLang,
		InstallDirUntouched: true,
		Detail:              "已还原用户级 argv.json 并移除 agy-proxy 补充中文语言包扩展",
	}, nil
}

// IDELocalizationStatus 检查用户级 IDE 汉化是否已生效。
func IDELocalizationStatus(userHomeDir string) (*I18nActionResult, error) {
	home, err := resolveUserHome(userHomeDir)
	if err != nil {
		return nil, err
	}
	ideDotDir := filepath.Join(home, ".antigravity-ide")
	argvPath := filepath.Join(ideDotDir, "argv.json")

	argvZh := false
	if raw, err := readFileShared(argvPath); err == nil && len(strings.TrimSpace(string(stripUTF8BOM(raw)))) > 0 {
		var m map[string]any
		if err := parseJSONC(raw, &m); err != nil {
			return nil, fmt.Errorf("invalid JSONC in %s: %w", argvPath, err)
		}
		if loc, ok := m["locale"].(string); ok && strings.EqualFold(strings.TrimSpace(loc), "zh-cn") {
			argvZh = true
		}
	}

	packPkg := filepath.Join(ideDotDir, "extensions", ideLangPackDirName, "package.json")
	_, packErr := os.Stat(packPkg)
	packExists := packErr == nil

	applied := argvZh && packExists
	return &I18nActionResult{
		TargetID:            "antigravity_ide",
		Applied:             applied,
		Mode:                ModeUserLang,
		InstallDirUntouched: true,
		Detail:              fmt.Sprintf("argv.json locale=zh-cn: %v, 用户级补充语言包存在: %v", argvZh, packExists),
	}, nil
}

func deploySupplementalLangPack(extRoot string) error {
	packDir := filepath.Join(extRoot, ideLangPackDirName)
	transDir := filepath.Join(packDir, "translations")
	if err := os.MkdirAll(transDir, 0o755); err != nil {
		return fmt.Errorf("create langpack dir %s: %w", transDir, err)
	}

	pkg := map[string]any{
		"name":        "antigravity-zh-cn",
		"displayName": "Antigravity 简体中文补充语言包 (AGY-Proxy)",
		"description": "Supplemental Chinese (Simplified) Language Pack for Antigravity IDE (zero install modification)",
		"version":     "1.0.0",
		"publisher":   "agy-proxy",
		"engines": map[string]string{
			"vscode": "^1.85.0",
		},
		"contributes": map[string]any{
			"localizations": []map[string]any{
				{
					"languageId":            "zh-cn",
					"languageName":          "Chinese (Simplified)",
					"localizedLanguageName": "中文(简体)",
					"translations": []map[string]string{
						{
							"id":   "antigravity",
							"path": "./translations/antigravity.zh-cn.json",
						},
					},
				},
			},
		},
	}

	pkgBytes, err := json.MarshalIndent(pkg, "", "  ")
	if err != nil {
		return err
	}
	pkgBytes = append(pkgBytes, '\n')
	if err := writeFileAtomic(filepath.Join(packDir, "package.json"), pkgBytes, 0o644); err != nil {
		return err
	}

	translations := map[string]any{
		"version": "1.0.0",
		"contents": map[string]any{
			"package": map[string]string{
				"antigravity.displayName":               "Antigravity 智能编程助手",
				"antigravity.description":               "Antigravity IDE 智能编码与多智能体协同环境",
				"antigravity.command.openSettings":      "打开 Antigravity 设置",
				"antigravity.command.newChat":           "新建 Antigravity 对话",
				"antigravity.command.openProxySettings": "配置本地定向代理",
				"antigravity.command.switchAccount":     "切换或查看当前账号隔离状态",
				"antigravity.view.agentPanel":           "智能体面板",
				"antigravity.view.contextViewer":        "上下文查看器",
				"agy.command.launchTerminal":            "启动隔离终端 (agy)",
				"agy.command.diagnostics":               "运行网络与代理诊断",
				"agy.status.connected":                  "代理隧道已连接",
				"agy.status.disconnected":               "代理隧道未连接",
			},
			"workbench": map[string]string{
				"antigravity.sidebar.title":    "Antigravity 工作台",
				"antigravity.chat.placeholder": "输入问题、指令或 @ 引用文件...",
				"antigravity.chat.send":        "发送",
				"antigravity.chat.stop":        "停止生成",
				"antigravity.model.selector":   "选择模型",
				"agy.terminal.proxyTip":        "已启用 AGY-Proxy 定向代理环境隔离",
			},
		},
	}

	transBytes, err := json.MarshalIndent(translations, "", "  ")
	if err != nil {
		return err
	}
	transBytes = append(transBytes, '\n')
	return writeFileAtomic(filepath.Join(transDir, "antigravity.zh-cn.json"), transBytes, 0o644)
}
