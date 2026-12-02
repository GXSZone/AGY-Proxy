<div align="center">
  <img src="assets/icons/agy-proxy.svg" width="88" height="88" alt="AGY-Proxy Logo" />
  <h1>AGY-Proxy</h1>
  <p>面向 <strong>Windows / macOS / Linux</strong> 的纯 Go（<code>CGO_ENABLED=0</code>）反重力桌面、IDE 与 CLI 免 TUN 定向代理、多开隔离与免改盘汉化工具</p>
  <p align="center">
    <a href="https://github.com/GXSZone/AGY-Proxy/releases"><img src="https://img.shields.io/github/v/release/GXSZone/AGY-Proxy?style=flat&label=Release&color=1565D8" height="20" alt="GitHub Release" /></a>&nbsp;<a href="https://github.com/GXSZone/AGY-Proxy/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/GXSZone/AGY-Proxy/ci.yml?branch=main&style=flat&label=CI" height="20" alt="CI Status" /></a>&nbsp;<a href="go.mod"><img src="https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat&logo=go&logoColor=white" height="20" alt="Go 1.27+" /></a>&nbsp;<a href="#快速开始"><img src="https://img.shields.io/badge/OS-Win%20%7C%20macOS%20%7C%20Linux-4B5563?style=flat" height="20" alt="Platforms" /></a>&nbsp;<a href="LICENSE"><img src="https://img.shields.io/github/license/GXSZone/AGY-Proxy?style=flat&label=License&color=16A34A" height="20" alt="MIT License" /></a>&nbsp;<a href="https://linux.do"><img src="https://img.shields.io/badge/LINUX%20DO-%E7%A4%BE%E5%8C%BA-1F2937?style=flat&logo=discourse&logoColor=F97316" height="20" alt="LINUX DO 社区" /></a>
  </p>
  <p>
    <a href="https://github.com/GXSZone/AGY-Proxy/releases">下载发行版</a> ·
    <a href="docs/architecture.md">架构文档</a> ·
    <a href="CONTRIBUTING.md">贡献指南</a> ·
    <a href="SECURITY.md">安全策略</a> ·
    <a href="https://linux.do">LINUX DO</a>
  </p>
</div>

---

## 简介

**AGY-Proxy** 采用 Go `1.27.3+` 与零 CGO（`CGO_ENABLED=0`）全栈开发，在**免修改软件本体（安装目录 SHA-256 100% 不变，macOS 100% 保持 Apple Code Signature）**的前提下，自动识别本机的 **Antigravity（桌面版）**、**Antigravity IDE** 与 **Antigravity CLI (`agy`)**，提供以下核心能力：

- **免 TUN 进程级定向本地代理**：仅作用于由本工具启动或配置的 Antigravity 目标进程树，不改写全局系统代理或全局环境变量。
- **一实例一账号沙盒多开**：为每个 Profile 分配独立配置区与隔离环境块，配合官方文件态凭据隔离实现并发多开。
- **合规账号认证与导入**：支持标准 OAuth 授权登录、显式只读本机凭据导入以及 Token / JSON 串行校验导入，前端与本地 API 永不回传任何 Token 明文。
- **原生 GPU 自绘桌面与 WebUI**：内嵌纯 Go 原生 GPU 桌面控制面板（Windows D3D11 / macOS Metal / Linux OpenGL）与系统托盘，同时提供受防 CSRF 令牌保护的本地 Web 控制台与无头 CLI 模式。
- **免修改安装目录三端汉化**：基于本地 CDP 运行时注入、用户级语言包配置与交互包装器实现中文界面支持，严格保护原始程序完整性。

---

## 界面预览

<div align="center">
  <img src="assets/screenshots/overview.png" width="760" alt="AGY-Proxy 总览主界面" />
</div>

<br />

| 账号多开与进程隔离 | 合规添加账号（OAuth / 本机导入 / Token） |
| :---: | :---: |
| <img src="assets/screenshots/profiles.png" width="380" alt="账号多开界面" /> | <img src="assets/screenshots/add-account.png" width="380" alt="添加账号界面" /> |
| **三端免改盘中文汉化** | **设置与本地上游管理** |
| <img src="assets/screenshots/i18n.png" width="380" alt="三端汉化控制界面" /> | <img src="assets/screenshots/settings.png" width="380" alt="设置界面" /> |

<div align="center">
  <p><strong>系统托盘快捷面板（316×288）</strong></p>
  <img src="assets/screenshots/tray-flyout.png" width="316" alt="系统托盘快捷面板" />
</div>

---

## 核心特性

### 1. 三端自动探测与进程树识别
- **Windows**：只读扫描注册表、`LOCALAPPDATA`/`ProgramFiles`、`.lnk` 快捷方式、`PATH` 及 Win32 进程树（`CreateToolhelp32Snapshot` + 64 位 PEB）。
- **macOS (`darwin`)**：探测 `/Applications`、`~/Applications`、Spotlight `mdfind`（受 `--no-registry` 门控与 500ms 超时约束）及 `PATH` 符号链接反推；`InstallDir` 严格锚定至 `.app` 包根目录，纯 Go XML 解析 `Contents/Info.plist` 获取 `CFBundleExecutable`，结合 `ps` 识别进程树（含 SIP 权限受限容错）。
- **Linux (`linux`)**：探测 `/opt`、`/usr/lib`、`/usr/share`、`.desktop` 桌面入口、`~/Applications/*.AppImage`、`PATH` 与 `~/.gemini/bin/agy`（自动过滤自建 `~/.agy-proxy/bin/agy` shim），通过纯 Go 零外部进程读取 `/proc/<pid>/{stat,cmdline,environ}`（含 `starttime` PID 复用防护）。
- 精确区分主窗口进程与派生子进程（`language_server`、`agy --hub`、`node`、`agy_acp_server`、`localharness_external`），并只读提示历史遗留扩展或 DLL 文件。

### 2. 免 TUN 进程级定向本地代理网关
- 内置纯 Go 本地混合代理网关（默认监听 `127.0.0.1:17890`），同一端口基于首字节自动识别 **HTTP/HTTPS CONNECT** 与 **SOCKS5**，转发至用户配置的上游代理（支持 HTTP / SOCKS5 及用户名密码认证）。
- **绝不污染系统环境**：不修改操作系统全局系统代理或全局用户环境变量；通过子进程隔离环境块（`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` / `NODE_USE_ENV_PROXY=1`）与 `--proxy-server` 启动目标程序（macOS 直启 `.app/Contents/MacOS/<CFBundleExecutable>`，禁用 `open -na` 且不注入 `DYLD_*`）。
- 协同 IDE 用户级 `settings.json` 代理配置（逐字节备份与还原）及用户级 `agy` / `agy.cmd` CLI shim。
- 严格拒绝静默直连降级：上游未配置或不可达时返回明确结构化错误（HTTP `502` / SOCKS5 Error），便于及时排查连接问题。

### 3. 四级安全诊断与本体完整性校验
- **默认保守诊断**：内置诊断默认仅执行本地网关监听（Level 1）与上游 TCP/协议握手检查（Level 2），配合三端只读候选端口与系统代理扫描；**默认不向外部服务端发起自动化探测请求**（仅在用户显式传入 `--probe-url` 时执行 Level 3 端到端探针）。
- **实时流量统计**：统计活跃连接数、累计成功/失败次数、上下行字节数及最近脱敏连接日志（不记录明文凭据）。
- **流式 SHA-256 完整性核验**：提供 `integrity snapshot` / `integrity verify` 子命令，覆盖 `.exe`/`.dll`/`.node`/`.sys`/`.dylib`/`.so`/`.so.<num>`、无扩展名 ELF / Mach-O 二进制以及 `resources/app.asar`，确保安装目录使用前后 100% 零修改。

### 4. 一实例一账号多开与账号管理
- 通过 `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` 配合独立沙盒目录（`<ConfigDir>/profiles/<id>/` 下的 `home/`、`roaming/`、`local/`、`config/`、`data/`、`cache/`、`ide-data/`、`desktop-data/`）以及 `XDG_*`、`--user-data-dir`、`--extensions-dir` 与预链接可执行入口，绕过操作系统全局凭据库共享，实现三端独立并发多开。
- 每个 Profile 支持跟随全局网关或绑定专属独立上游代理（`custom` 模式自动托管独立回环端口），支持自定义编辑名称/备注、安全删除确认及继承宿主 Git/SSH 与中文汉化设置。
- **三种账号接入方式**（`0600` 权限原子双写至 `<ProfileHome>/.gemini/jetski-standalone-oauth-token` 与 `antigravity-oauth-token`，前端与本地 API 永不回传任何 Token 明文）：
  1. **OAuth 授权**：双栈监听 `[::1]:0` + `127.0.0.1:0` `/oauth-callback`（支持手动回调链接兜底），通过用户显式触发的标准 OAuth2 流程经绑定代理完成授权换票。
  2. **本机导入**：单次显式只读读取本机已有凭据文件及系统安全存储（Windows 只读 `CredReadW` / macOS `security` / Linux `secret-tool`），优先本地解码 JWT `id_token` 获取账号邮箱。
  3. **Token / JSON 导入**：支持单/多行 `1//...` Refresh Token（单次上限 20 条，串行间隔 `>=300ms` 经绑定代理验证）及标准 JSON 对象/数组。

### 5. 原生 GPU 自绘桌面与 Web 控制台
- **原生 GPU 自绘桌面 (`mygo/ui`)**：覆盖 Windows D3D11、macOS Metal 与 Linux OpenGL，无 WebView2 运行时依赖；内置统一界面设计令牌（如 `#F2F3F6` 画布与自定义矢量图标）与 6 大核心视图（总览、账号多开、添加账号、汉化、设置与高级抽屉、系统托盘快捷面板），主窗及托盘均内嵌品牌图标且 Windows 正式 GUI 版双击运行不弹窗。
- **浏览器控制台与无头模式**：保留 `--web` 浏览器控制面板（静态资源 `embed.FS` 内嵌，强制校验 `X-AGY-Token` 与同源 `Origin`）以及 `serve --headless` CLI 守护模式。

---

## 安全红线与防封号合规声明

AGY-Proxy 在设计与实现上严格恪守以下安全红线（并纳入自动化 AST 静态审计门禁）：

1. **禁止协议篡改与中间人拦截**：不执行 TLS 中间人（MITM）证书解密或流量改写；不伪造设备指纹、二进制签名或私自调用非公开配额/模型接口；用户显式发起的 OAuth2 授权、换票与用户信息查询（限定于 `internal/accountauth`）均采用标准客户端参数并强制经绑定代理出站。
2. **禁止高频后台轮询与风险特征**：不包含任何私有配额轮询接口、后台自动刷票/自动唤醒任务、伪造身份 User-Agent、`CredWrite` / `CredWriteW` 覆盖写入宿主系统凭据或非标准批量导出分隔格式。
3. **零硬编码密钥与零明文透出**：源码仓库零硬编码密钥（零 `client_secret`）；公开客户端配置仅在运行时只读解析自本机官方二进制或通过环境变量注入；桌面视图与 REST `/api/v1/*` 永不返回 Token 明文。
4. **多开风控使用提醒**：请在各自隔离窗口或显式授权中正常登录合法个人账号，**避免短时间高频切换账号或让大量账号长期共用高风险出口 IP**，以降低触发平台风控或封号的风险。
5. **插件与 MCP 凭据边界**：主账号登录态由 `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` 完整隔离到各 Profile 沙盒目录；**第三方插件 / MCP OAuth 凭据（`antigravity.plugins:*`）** 由扩展运行时直接调用系统凭据存储维护，不受文件存储开关控制，多开实例间使用同名 MCP 插件时仍可能共享插件级凭据。

---

## 免修改软件本体技术边界

各目标程序的底层架构不同，AGY-Proxy 坚持“严禁修改安装目录及原始程序文件”的原则，各端实现机制与边界如下（详见 [架构文档](docs/architecture.md)）：

| 目标程序 | 免修改级别 | 汉化与代理机制 | 已覆盖范围 | 技术边界说明 |
|---|---|---|---|---|
| **Antigravity（桌面版）** | `zero_install_mod`（安装目录与签名 100% 不变） | 本地 CDP（`DevToolsActivePort`）向 `type=="page"` 渲染层实时注入词典与 DOM 物理隔离翻译器；进程环境变量 + `--proxy-server` | 主界面菜单、设置与操作按钮中文化与一键还原；进程树代理与多开隔离 | 不解包修改 `resources/app.asar`，因此 Electron 原生系统菜单保持英文；主动免疫输入框、代码块与 Markdown 正文 |
| **Antigravity IDE** | `zero_install_mod`（安装目录与签名 100% 不变） | 用户级 `~/.antigravity-ide/argv.json`（`locale: "zh-cn"`）+ 用户级语言包扩展；用户级 `settings.json` 代理协同备份还原 | 工作台主干界面与常见扩展词条汉化；独立扩展与工作区多开 | 内置扩展 `google.google-antigravity` 中未接入 NLS 本地化的硬编码英文不在免改盘汉化范围内 |
| **Antigravity CLI (`agy`)** | `wrapper_only`（原二进制 100% 不变） | `agy-proxy run` 中文交互引导 + 用户级 `agy` / `agy.cmd` 隔离 shim | 启动前中文状态提示、代理/Profile 注入与逃逸告警；多终端并发隔离 | `agy` / `agy.exe` 为静态编译单文件程序，无外部语言包加载机制，其自身控制台输出保持原生英文 |

---

## 快速开始

### 环境要求
- **Go 工具链**：Go `1.27.3+`（启用 `CGO_ENABLED=0`）
- **Windows**：Windows 10 / 11（`amd64` / `arm64`，原生 D3D11 + Win32 托盘，无需额外安装 WebView2）
- **macOS**：macOS 12.0+（`darwin/arm64` / `darwin/amd64`，Metal + CoreText 原生渲染；使用本机导入读取 Keychain 时会触发系统授权弹窗）
- **Linux**：需桌面运行时库 `libgtk-3-0`、`libayatana-appindicator3-1`、`libepoxy0`、`libpango-1.0-0`、`libpangocairo-1.0-0`（GNOME 需启用 AppIndicator 扩展；在右键菜单选择 **“打开快捷面板”** 即可打开 `316×288` 快捷面板）

### 下载发行版（推荐）

前往 [GitHub Releases](https://github.com/GXSZone/AGY-Proxy/releases) 下载对应平台预编译产物，并通过 `SHA256SUMS.txt` 校验完整性：

- **Windows（`amd64` / `arm64`）**：直接运行 `agy-proxy-windows-<arch>.exe` 启动桌面托盘模式（无命令行窗口）；如需控制台调试与脚本交互可使用 `agy-proxy-cli-windows-<arch>.exe`。
- **macOS（Apple Silicon `arm64` / Intel `amd64`）**：下载 `agy-proxy-darwin-<arch>.tar.gz` 解压后运行 `./agy-proxy`。
- **Linux（`amd64` / `arm64`）**：下载 `agy-proxy-linux-<arch>.tar.gz` 解压后运行 `./agy-proxy`。

### 从源码构建

```powershell
# Windows 正式桌面版构建（嵌入品牌图标 + 无命令行黑框 GUI 子系统）
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags="-s -w -H=windowsgui" -o agy-proxy.exe ./cmd/agy-proxy

# 如需保留终端控制台用于直接命令行输出，可额外构建 CLI 版：
go build -trimpath -ldflags="-s -w" -o agy-proxy-cli.exe ./cmd/agy-proxy

# macOS / Linux 构建
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o agy-proxy ./cmd/agy-proxy
GOOS=linux  GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o agy-proxy ./cmd/agy-proxy

# 全平台零 CGO 交叉编译检查
foreach ($t in @("windows/amd64","windows/386","windows/arm64","darwin/amd64","darwin/arm64","linux/amd64","linux/arm64")) {
  $p = $t.Split("/")
  $env:GOOS = $p[0]; $env:GOARCH = $p[1]
  go build ./...
}
```

### 常用命令与运行模式

1. **桌面主程序（默认）**：直接双击或运行 `agy-proxy`，自动启动本地混合代理网关、系统托盘并打开桌面控制窗口。
2. **Web 控制面板与无头模式**：传入 `--web` 在浏览器中管理；服务器环境可使用 `serve --headless`。
3. **常用 CLI 子命令**：

```powershell
# 查看完整中文帮助
.\agy-proxy-cli.exe help

# 初始化默认配置文件
.\agy-proxy-cli.exe config init

# 配置本地已有上游代理地址（示例端口请按实际环境替换）
.\agy-proxy-cli.exe config set --upstream-type http --upstream-host 127.0.0.1 --upstream-port 18080

# 自动探测本机 Antigravity 安装与进程树状态
.\agy-proxy-cli.exe detect --json

# 采集与核验安装目录 SHA-256 基线
.\agy-proxy-cli.exe integrity snapshot --out baseline.json
.\agy-proxy-cli.exe integrity verify --baseline baseline.json

# 扫描本地候选上游端口并执行安全诊断
.\agy-proxy-cli.exe diag --scan-upstreams

# 创建、更新并启动独立多开 Profile（路径占位示例）
.\agy-proxy-cli.exe profile create --id work --name "工作账号" --localization
.\agy-proxy-cli.exe profile update --id work --name "日常主号" --note "开发专用"
.\agy-proxy-cli.exe launch --target antigravity_ide --profile work

# 安装用户级 CLI shim 并用中文引导启动 agy
.\agy-proxy-cli.exe cli shim --install
.\agy-proxy-cli.exe run --profile work -- --version

# 启用免改盘汉化与查看技术边界报告
.\agy-proxy-cli.exe i18n apply --target antigravity_ide
.\agy-proxy-cli.exe i18n boundaries
```

---

## 三端验证说明

- **Windows (`windows/amd64`)**：已完成全部 Go 包单元测试、`-race` 竞态检测（`0` 数据竞争）、原生 GPU 桌面冒烟检查与完整黑盒端到端测试套（涵盖代理隧道、进程隔离、四级诊断、SHA-256 零改盘核验、CDP/IDE 汉化、本地 OAuth 桩与静态合规审计）。
- **macOS / Linux**：已完成 `CGO_ENABLED=0` 交叉编译、`go vet`、非 Windows 测试包编译检查以及全部平台无关解析器单元测试；GitHub Actions CI 在 `ubuntu-latest`（`xvfb-run` + `dbus-run-session`）与 `macos-latest` Runner 上执行跨平台自动测试。针对 macOS 与 Linux 真实桌面客户端的实机联调、系统 Keychain 授权弹窗及 AppIndicator 托盘实感仍在持续完善验证中。

---

## 目录结构

```text
.github/                # GitHub Actions CI 工作流与 Issue/PR 模板
assets/icons/           # 品牌矢量与多尺寸位图图标资源（SVG / PNG / ICO / 模板图标）
assets/screenshots/     # 桌面端主窗与托盘界面预览截图
cmd/agy-proxy/          # 主程序入口（Windows 多架构图标资源、桌面模式、WebUI 与 CLI）
docs/                   # 技术架构与工程验证文档
internal/accountauth/   # 账号认证与凭据隔离模块（OAuth2 / 本机只读导入 / Token-JSON）
internal/appicon/       # 内嵌程序窗口与托盘图标资源包
internal/config/        # 零硬编码配置读写、校验与脱敏处理
internal/desktop/       # 纯 Go 原生 GPU 桌面前端视图与交互控制器（零后端内部包导入）
internal/detector/      # 三端安装探测、可执行元数据与进程树识别
internal/diag/          # 三端系统代理只读扫描与四级诊断流水线
internal/i18n/          # CDP DOM 物理隔离翻译引擎、IDE 用户级语言包与边界矩阵
internal/integrity/     # 流式 SHA-256 基线快照与零修改校验引擎
internal/launcher/      # 三端进程隔离启动器、多开沙盒 Profile 与 CLI shim
internal/proxy/         # HTTP CONNECT + SOCKS5 同端口混合本地网关与流量统计
internal/tray/          # 跨平台原生系统托盘与快捷面板宿主
internal/webui/         # 本地回环控制 API 与内嵌网页控制台
tests/e2e/              # 黑盒端到端测试套件（//go:build e2e）
```

---

## 参与贡献与安全反馈

- 欢迎阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 了解架构约定、前后端分离规范及提交代码前的测试步骤。
- 若发现安全隐患或凭据隔离风险，请勿公开发布 Issue，请参阅 [SECURITY.md](SECURITY.md) 通过私密安全通道报告。

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。Compiled Go 模块依赖许可声明请参阅 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
