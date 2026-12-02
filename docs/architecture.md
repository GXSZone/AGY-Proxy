# AGY-Proxy 技术架构与设计说明

本文档说明 AGY-Proxy 面向 **Antigravity（桌面版）**、**Antigravity IDE** 与 **Antigravity CLI (`agy`)** 的总体模块划分、前后端分离约束、三端免修改多开与汉化原理，以及安全合规与分层测试策略。

---

## 1. 设计原则与前后端严格分离

### 1.1 正交模块划分与平台窄边界
项目围绕独立职责划分后端核心包，并将平台差异收敛在极窄的 OS 适配层中：

| 核心职责 | 共享实现包 | 平台隔离边界 (`_windows` / `_darwin` / `_linux`) |
|---|---|---|
| **目标与进程发现** | `internal/detector` 分类模型与纯 Go 解析器（`Info.plist` / `.desktop` / `ps` / `/proc`） | 候选路径、PE/Plist 读取与进程快照（Win32 PEB / `ps` / `/proc`） |
| **本体 SHA-256 校验** | `internal/integrity` 流式并发哈希、ELF/Mach-O/PE 魔数识别与差异引擎 | 只读文件打开、重解析点安全处理、`.app` 根目录锚定与大小写键规则 |
| **定向代理与四级诊断** | `internal/proxy`（全 OS 通用）+ `internal/diag` 诊断流水线 | 系统代理只读探测 `readSystemProxySettingsOS(ctx)`（注册表 / `scutil` / `env+gsettings`） |
| **隔离多开与 Shim** | `internal/launcher` Profile 状态机、`XDG_*` 环境变量规范与安全引用 | `.app` Bundle 启动解析、`readProcessEnvReadOnly`、Win `.cmd`/POSIX `sh` shim |
| **免改盘汉化** | `internal/i18n` CDP WebSocket 引擎、内置词典与用户级语言包模型 | 用户主目录与 `DevToolsActivePort` 目录按 OS 优先级探测 |
| **账号认证与凭据隔离** | `internal/accountauth` 统一 OAuth2 / Token-JSON / `0600` 沙盒原子双写器 | 系统共享凭据只读探针（`CredReadW` / `security` / `secret-tool`） |
| **桌面前端与控制宿主** | `internal/desktop`（纯 Go `mygo/ui` 视图树与控制器）+ `internal/webui` | `internal/tray` 区分 `tray_mygo.go`（主流桌面）与 `tray_other.go`（`windows/386` Fallback） |

### 1.2 信息复杂度最小化与严格前后端隔离
1. **无 build tag 纯 Go 解析器**：macOS `Info.plist` XML、`ps -ax`/`ps eww`、`scutil --proxy`、Linux `.desktop`、`/proc` (`stat`/`cmdline`/`environ`) `fs.FS`、`gsettings`、`shellSingleQuote` 及 ELF/Mach-O 魔数均以平台无关纯 Go 函数实现，可在任意宿主机上完成 100% 确定性单元测试。
2. **前后端严格分离**：
   - `internal/desktop` 仅导入 Go 标准库与 `github.com/egoist/mygo/ui`，**零导入任何后端 `internal/*` 包或系统写操作**；
   - 桌面应用层仅通过窄 `Backend` 接口与脱敏 DTO 调用应用服务，并与 `internal/webui` 共用同一套后端状态真源，避免出现双份业务逻辑。

---

## 2. 三端兼容机制与多开隔离原理

### 2.1 三端目标探测与免改盘策略
1. **Antigravity（桌面版）**：
   - 识别 Windows `%LOCALAPPDATA%\Programs\antigravity\Antigravity.exe`、macOS `/Applications/Antigravity.app`（`Contents/MacOS/Antigravity`）、Linux `/opt/Antigravity/antigravity`、`.desktop` 或 `~/Applications/*.AppImage`。
   - 通过本地 `DevToolsActivePort` 建立回环 CDP WebSocket 连接，仅向 `type === "page"` 渲染页面运行时注入翻译脚本；对 `INPUT`、`TEXTAREA`、`[contenteditable]`、`CODE`、`PRE`、`KBD`、`[data-markdown-root]` 及代码编辑器容器保持物理免疫，确保安装目录及 `resources/app.asar` 字节零改动。
2. **Antigravity IDE**：
   - 识别安装目录 `resources/app/product.json`（兼容更新暂存目录 `_`）。
   - 通过用户级 `~/.antigravity-ide/argv.json`（`"locale": "zh-cn"`）与用户级补充扩展实现汉化，不修改内置目录及签名；内置扩展 `google.google-antigravity` 中未接入 NLS 的硬编码文案明确列为边界。
   - 用户级 `settings.json` 代理写入前严格保留原文件逐字节备份，退出或恢复时无损还原。
3. **Antigravity CLI (`agy` / `agy.exe`)**：
   - 探测 `~/.gemini/bin/`、`PATH` 及 IDE 内置扩展目录中的静态 Go 二进制。
   - 通过 `agy-proxy run` 与用户级 `~/.agy-proxy/bin/agy` / `agy.cmd` shim 提供启动引导与代理环境隔离，不修改原始 `agy` 可执行文件。

### 2.2 一实例一账号多开隔离
- 启动目标程序时注入 `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` 与独立的沙盒目录变量（`HOME`、`USERPROFILE`、`APPDATA`、`LOCALAPPDATA`、`XDG_CONFIG_HOME`、`XDG_DATA_HOME`、`XDG_CACHE_HOME`）以及 `--user-data-dir`、`--extensions-dir`。
- 所有沙盒凭据以 `0600` 权限原子双写至 `<ProfileHome>/.gemini/jetski-standalone-oauth-token` 与 `<ProfileHome>/.gemini/antigravity-cli/antigravity-oauth-token`，避免写入操作系统共享凭据管理器导致实例间串号。
- macOS 启动直接通过 `exec.Command` 调用 `.app/Contents/MacOS/<CFBundleExecutable>`（不通过 `open -na` 启动，也不注入 `DYLD_*`），保证隔离环境变量完整透传且不破坏苹果签名。
- **插件凭据边界**：第三方扩展/MCP OAuth 凭据（`antigravity.plugins:*`）由扩展运行时直接读写操作系统凭据库，不受文件凭据开关控制，在多开环境下使用同名 MCP 插件仍会共享插件级授权状态。

---

## 3. 原生桌面与安全边界设计

### 3.1 三端 GPU 渲染与托盘兼容
- 桌面端使用纯 Go GPU 界面框架分别对接 Windows D3D11、macOS Metal 与 Linux OpenGL；通过原生二进制内嵌窗口与托盘图标，Windows 正式包链接 `-H=windowsgui` 消除启动控制台窗口。
- Linux AppIndicator 协议不报告托盘左键单击与绝对锚点坐标，因此 Linux 下由托盘右键菜单 **“打开快捷面板”** 在主显示器居中展示快捷 Flyout。

### 3.2 账号安全与隐私保护
- **零硬编码密钥**：仓库不包含任何 `client_secret` 等敏感凭据；公开客户端标识在运行时只读提取自本机官方二进制（`debug/pe` / `debug/macho` / `debug/elf`）或通过环境变量显式指定。
- **强制经代理出站与脱敏**：用户触发的 OAuth2 授权、换票与 `userinfo` 请求严格绑定用户选择的网关或 Profile 独立上游；前端与本地 REST API 仅返回脱敏摘要（`account_email`、`auth_source`、`has_credentials`、`scope_warning`）。

---

## 4. 分层递进验证策略

1. **第 1 层 — 日常迭代快反馈**：
   - 仅运行受影响包单元测试与 `-race` 竞态检查：`CGO_ENABLED=0 go test -count=1 ./internal/<pkg>` 与 `CGO_ENABLED=1 go test -race -count=1 ./internal/<pkg>`；
   - 按需执行相关定向黑盒 E2E 子集，避免微调期间反复运行耗时过长的全量套。
2. **第 2 层 — 纯文档变更轻量核验**：
   - 运行 `gofmt -l .`、`CGO_ENABLED=0 go test -count=1 ./...` 及隐私/合规静态检查（`go test -tags=e2e -count=1 -run "TestT2_F15_|TestT4_10_" ./tests/e2e/...`）。
3. **第 3 层 — 发布前全量兜底验收（串行执行）**：
   - `gofmt -l .` 输出为空；
   - `GOOS=windows|darwin|linux`（`CGO_ENABLED=0`）下 `go vet ./...` 与 `internal/desktop` 零后端依赖检查；
   - 7 目标（`windows/{amd64,386,arm64}`、`darwin/{amd64,arm64}`、`linux/{amd64,arm64}`）`CGO_ENABLED=0 go build ./...` 通过；
   - 全仓单元测试（`CGO_ENABLED=0`）、`-race` 竞态检测（`CGO_ENABLED=1`）与无过滤 `go test -tags=e2e -count=1 -timeout 30m ./tests/e2e/...` 全部通过。
