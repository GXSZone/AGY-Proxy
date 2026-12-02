## 变更说明

请简述本次 Pull Request 解决的问题、核心改动及涉及模块。

## 自查清单

- [ ] 已运行 `gofmt -l .` 且无格式化差异
- [ ] 已在 `CGO_ENABLED=0` 下通过目标平台 `go build ./...` 与 `go vet ./...`
- [ ] 已运行受影响包单元测试与 `-race` 竞态检查
- [ ] 未破坏 `internal/desktop` 零后端内部包导入的前后端分离边界
- [ ] 未向仓库提交硬编码密钥、真实个人路径或无关品牌/临时构建文件
- [ ] 若改动涉及使用方式或架构边界，已同步更新 `README.md` 或 `docs/architecture.md`
