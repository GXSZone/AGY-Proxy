# 贡献指南

感谢你对 **AGY-Proxy** 的关注与支持！欢迎提交 Bug 反馈、文档改进以及功能/修复 Pull Request。

---

## 开发环境要求

- **Go**：`1.27.3+`
- **默认构建模式**：全仓库保持纯 Go 零 CGO（`CGO_ENABLED=0`），不引入任何 `import "C"`。
- **代码格式**：所有 `.go` 源文件必须通过 `gofmt -l .` 检查。

---

## 工程设计原则

在修改或新增代码前，请先阅读 [技术架构与设计说明](docs/architecture.md)，并遵循以下硬性约定：

1. **严格前后端分离**：
   - `internal/desktop` 仅可导入 Go 标准库与 `github.com/egoist/mygo/ui`，**严禁导入任何后端 `internal/*` 包或执行操作系统写入操作**。
   - 桌面前端与 `internal/webui` 共享统一应用服务契约，只流转脱敏 DTO。
2. **零改盘与防封号合规**：
   - 严禁修改 Antigravity 桌面版、Antigravity IDE 与 `agy` 的安装目录及原始程序文件。
   - 严禁在源码、示例配置或文档中写入硬编码密钥，前端视图与 API 永不返回明文 Token。
   - 严禁执行 TLS 中间人解密（MITM）、私自写入宿主凭据存储或高频后台轮询。
3. **跨平台只读解析隔离**：
   - 与操作系统格式解析相关的逻辑（如 `Info.plist`、`.desktop`、`/proc` 解析、系统代理输出解析）优先编写为无 build tag 的纯 Go `io.Reader` / `[]byte` / `fs.FS` 函数并补充单元测试；仅 OS 系统调用边界使用 `_windows.go` / `_darwin.go` / `_linux.go` / `_other.go` 文件。

---

## 本地测试与核验流程

### 1. 迭代期间快速核验
```powershell
# 代码格式化与静态检查
gofmt -l .
$env:CGO_ENABLED = "0"; go vet ./...

# 对修改涉及的包运行单测与竞态检查
$env:CGO_ENABLED = "0"; go test -count=1 ./internal/<pkg>
$env:CGO_ENABLED = "1"; go test -race -count=1 ./internal/<pkg>
```

### 2. 提交前完整检查
```powershell
# 三端跨平台 build check
foreach ($os in @("windows","darwin","linux")) {
  $env:CGO_ENABLED = "0"; $env:GOOS = $os; $env:GOARCH = "amd64"
  go vet ./...
}
foreach ($t in @("windows/amd64","windows/386","windows/arm64","darwin/amd64","darwin/arm64","linux/amd64","linux/arm64")) {
  $p = $t.Split("/")
  $env:CGO_ENABLED = "0"; $env:GOOS = $p[0]; $env:GOARCH = $p[1]
  go build ./...
}

# 恢复本机环境变量后运行全量单元与合规测试
$env:GOOS = ""; $env:GOARCH = ""; $env:CGO_ENABLED = "0"
go test -count=1 ./...
go test -tags=e2e -count=1 -v -run "TestInfraSelfCheck_|TestT4_10_" ./tests/e2e/...
```

### 3. 提交 Pull Request 前确认
- 不包含临时编译产物（如 `.exe`、`*.log`、`baseline.json`）或个人本地环境路径（例如真实系统用户名）。
- 新增或修改用户可见配置、CLI 命令或架构边界时，同步更新 [README.md](README.md) 与 [docs/architecture.md](docs/architecture.md)。
