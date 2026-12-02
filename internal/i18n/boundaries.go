package i18n

import (
	"fmt"
	"strings"
)

// TargetBoundaryReport 对齐 BoundaryReportDTO，用于精确披露三端免改本体的汉化与隔离边界。
type TargetBoundaryReport struct {
	TargetID          string   `json:"target_id"`
	Mechanism         string   `json:"mechanism"`
	ModificationLevel string   `json:"modification_level"`
	SupportedScope    []string `json:"supported_scope"`
	UnsupportedScope  []string `json:"unsupported_scope"`
	TechnicalBasis    string   `json:"technical_basis"`
}

// BoundaryMatrix 返回三端免修改软件本体的汉化与账号隔离技术边界报告。
// 严格遵守安全红线：绝不包含任何敏感凭据 API 或谷歌域名哨兵字面量。
func BoundaryMatrix() []TargetBoundaryReport {
	return []TargetBoundaryReport{
		{
			TargetID:          "antigravity",
			Mechanism:         "CDP (Chrome DevTools Protocol) 运行时注入物理隔离 DOM 翻译引擎（基于 MIT 开源词典，仅改写叶子 TextNode）",
			ModificationLevel: "zero_install_mod",
			SupportedScope: []string{
				"Windows / macOS / Linux 三端 Chromium 渲染进程网页视图（type==page）中的菜单、设置项、按钮与导航标签实时汉化",
				"通过 MutationObserver 自动响应动态面板与新打开标签页",
				"严格物理免疫 INPUT/TEXTAREA/CODE/PRE/[contenteditable]/[data-markdown-root]/.monaco-editor，且支持一键无损还原英文原文",
				"三端多开账号隔离：--user-data-dir 独立数据目录 + HOME/USERPROFILE/XDG_* 沙盒 + AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 进程环境块隔离",
			},
			UnsupportedScope: []string{
				"Electron 主进程原生托盘菜单、标题栏系统菜单与打包在 resources/app.asar（macOS Contents/Resources/app.asar）内的主进程固定弹窗文案",
				"代码编辑器内源码、终端输出、Markdown 正文与用户输入草稿（主动物理免疫，防止破坏内容）",
				"第三方插件/MCP OAuth 凭据（antigravity.plugins:*）：由扩展进程通过 Windows 凭据管理器 (Credential Manager) / macOS Keychain / Linux Secret Service 独立维护，不受 AGY_CLI_FORCE_FILE_TOKEN_STORAGE 文件隔离开关约束",
			},
			TechnicalBasis: "Antigravity 桌面版基于 Electron 构建且受文件完整性约束（macOS 上改动 .app/Contents/Resources/app.asar 会直接破坏 Apple Code Signature 与 Electron AsarIntegrity）；因此三端均仅通过 127.0.0.1 本地 DevToolsActivePort 对 type==page 渲染页面注入纯 UI 层 TextNode 翻译，既保持 SHA-256 与 Apple Code Signature 100% 不变，又绝不触碰网络/认证/业务协议。",
		},
		{
			TargetID:          "antigravity_ide",
			Mechanism:         "用户级 ~/.antigravity-ide/argv.json (locale=zh-cn) 与用户级补充 Language Pack 扩展挂载（三端通用）",
			ModificationLevel: "zero_install_mod",
			SupportedScope: []string{
				"Windows / macOS / Linux 三端 VS Code / IDE 工作台核心菜单、命令面板、侧栏视图与基础设置界面的简体中文化",
				"用户级补充扩展（agy-proxy.antigravity-zh-cn-1.0.0）覆盖 antigravity.* / agy.* 专有 NLS 词条",
				"支持完整撤销（移除 locale=zh-cn 与自建补充扩展目录，绝不触碰官方 ms-ceintl 语言包）",
				"三端多开账号隔离：--user-data-dir 独立工作区状态 + --extensions-dir 共享扩展 + 预链接 agy / agy.exe + AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1",
			},
			UnsupportedScope: []string{
				"安装目录内置 google.google-antigravity 扩展中未接入 NLS 国际化的硬编码英文字符串与动态服务端下发文案",
				"第三方插件/MCP OAuth 凭据（antigravity.plugins:*）：仍可能由插件自身调用 Windows 凭据管理器 (Credential Manager) / macOS Keychain / Linux Secret Service 存储，与客户端主账号登录态隔离边界相互独立",
			},
			TechnicalBasis: "Antigravity IDE 在 Windows / macOS / Linux 均原生支持用户家目录 .antigravity-ide/argv.json 与用户级 extensions 目录挂载语言包；免改安装目录（macOS 100% 保持 .app Apple Code Signature）即可安全生效。对于内置扩展 google.google-antigravity 中未提取至 package.nls.json 的硬编码英文，若强行汉化必须改动安装目录内文件，违反免改本体原则，故明确列为边界。",
		},
		{
			TargetID:          "agy",
			Mechanism:         "免改 Go 单文件二进制，通过 AGY-Proxy 中文交互包装器 (agy-proxy run)、用户级 agy / agy.cmd 及中文诊断输出提供中文引导",
			ModificationLevel: ModeWrapperOnly,
			SupportedScope: []string{
				"agy-proxy run / cli shim 提供的中文启动引导、代理状态提示、逃逸进程检测告警与错误诊断",
				"用户级 ~/.agy-proxy/bin/agy (.cmd) 自动注入代理环境变量并完整透传命令行参数（含引号与特殊字符）",
				"三端多开账号隔离：通过独立 USERPROFILE/HOME/XDG_* 与 AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 实现多终端并发不同账号独立文件存储",
			},
			UnsupportedScope: []string{
				"agy / agy.exe 原生 Go 编译二进制内部硬编码的 --help / --version 与子命令自身英文标准输出",
				"第三方插件/MCP OAuth 扩展（antigravity.plugins:*）在 Windows 凭据管理器 (Credential Manager) / macOS Keychain / Linux Secret Service 中登记的独立扩展凭据",
			},
			TechnicalBasis: "经结构分析确认 agy / agy.exe 为静态编译的 Go 单文件可执行程序，无外部多语言资源包挂载机制；任何针对二进制输出文案的直接汉化均需二进制补丁或重编译，会破坏签名与文件 SHA-256 哈希，因此三端统一采用 wrapper_only 零改盘包装策略。",
		},
	}
}

// CLIHelpText 返回面向终端用户的中文交互帮助文案。
func CLIHelpText() string {
	return strings.TrimSpace(`
AGY-Proxy — Antigravity 三端（Windows / macOS / Linux）免修改本体定向代理、多开账号隔离与合规汉化工具

常用子命令（支持 --json / --config-dir <目录> / --no-registry）：
  config init|show|set       初始化、查看或修改监听端口、上游代理及目标覆盖路径（配置零硬编码）
  detect [--target <id>]     自动探测 Antigravity 桌面版、Antigravity IDE、agy CLI 安装与进程状态
  integrity snapshot|verify  生成与校验三端安装目录 SHA-256 基线快照（验证 100% 零改动）
  serve                      启动本地 HTTP/SOCKS5 混合代理网关与本地 WebUI 控制面板
  diag                       只读扫描本地可用上游端口并执行安全分级诊断（默认不探测官方 API）
  profile list|create|update|show|delete
                             管理一实例一账号隔离 Profile（支持全局/专属上游、Git/SSH 继承与汉化继承）
  launch --target <id>       以进程级隔离环境启动目标程序（支持 --profile / --cdp-port / --dry-run / --wait）
  ide sync-proxy             安全协同/还原用户级 Antigravity IDE 代理配置（settings.json 逐字节备份）
  cli shim                   安装/卸载用户级 agy / agy.cmd 隔离包装器及检测未走代理逃逸进程
  i18n apply|revert|status   执行或撤销桌面版 CDP 实时汉化、IDE 用户级汉化及状态查看
  i18n boundaries            查看三端免改本体汉化与多开账号隔离（含第三方插件/MCP）技术边界报告
  run [--profile <id>] [-- <agy 参数...>]
                             通过中文引导包装器拉起代理隔离的 agy CLI 会话
  help                       显示本中文使用说明
`) + "\n"
}

// RunWrapperBanner 生成 agy-proxy run 执行前的中文提示引导。
func RunWrapperBanner(profileID, proxyAddr, upstreamSummary string) string {
	var b strings.Builder
	b.WriteString("[AGY-Proxy 中文引导] 正在通过进程级代理隔离启动 Antigravity CLI (agy)...\n")
	if strings.TrimSpace(profileID) != "" {
		b.WriteString(fmt.Sprintf("  账号隔离 Profile : %s (已启用 AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1)\n", profileID))
	}
	if strings.TrimSpace(proxyAddr) != "" {
		b.WriteString(fmt.Sprintf("  本地定向代理网关 : http://%s\n", proxyAddr))
	}
	if strings.TrimSpace(upstreamSummary) == "" {
		b.WriteString("  告警: 当前未配置上游代理（upstream 为空），网络请求经本地网关时将显式拦截而不会私自直连。\n")
	} else {
		b.WriteString(fmt.Sprintf("  上游转发目标     : %s\n", upstreamSummary))
	}
	return b.String()
}
