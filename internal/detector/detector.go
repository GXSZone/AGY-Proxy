package detector

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

// TargetID 标识三个反重力目标程序。
type TargetID string

const (
	TargetDesktop TargetID = "antigravity"
	TargetIDE     TargetID = "antigravity_ide"
	TargetCLI     TargetID = "agy"
)

// DetectOptions 控制 DetectAll 的探测行为。
type DetectOptions struct {
	// NoRegistry 为 true 时跳过宿主机注册表与全局公共目录扫描（沙盒隔离）。
	NoRegistry bool
}

// ProcessInfo 描述运行中的目标进程或其关联子进程。
type ProcessInfo struct {
	PID          int    `json:"pid"`
	PPID         int    `json:"ppid"`
	Name         string `json:"name"`
	Role         string `json:"role"` // main|renderer|language_server|hub|acp|harness|node|helper
	ExePath      string `json:"exe_path"`
	CommandLine  string `json:"command_line"`
	VMReadDenied bool   `json:"vm_read_denied,omitempty"`
}

// TargetStatus 描述单个目标程序的安装、版本、运行进程树与环境状态。
type TargetStatus struct {
	ID                  TargetID      `json:"id"`
	DisplayName         string        `json:"display_name"`
	Installed           bool          `json:"installed"`
	InstallDir          string        `json:"install_dir"`
	ExecutablePath      string        `json:"executable_path"`
	ExtraPaths          []string      `json:"extra_paths,omitempty"`
	Version             string        `json:"version"`
	Running             bool          `json:"running"`
	MainPIDs            []int         `json:"main_pids,omitempty"`
	Processes           []ProcessInfo `json:"processes,omitempty"`
	ProxyEnvActive      bool          `json:"proxy_env_active"`
	Notes               []string      `json:"notes,omitempty"`
	ThirdPartyArtifacts []string      `json:"third_party_artifacts,omitempty"`
}

// DetectAll 执行纯只读三目标安装探测、版本提取、进程树分析与第三方残留检查。
func DetectAll(ctx context.Context, cfg *config.Config, opts ...DetectOptions) ([]TargetStatus, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	noRegistry := os.Getenv("AGY_PROXY_NO_REGISTRY") == "1"
	for _, opt := range opts {
		if opt.NoRegistry {
			noRegistry = true
		}
	}

	snap, snapNotes, err := captureProcessSnapshot(ctx)
	if err != nil {
		return nil, err
	}

	desktopStatus := detectDesktop(ctx, cfg, noRegistry, snap)
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	ideStatus := detectIDE(ctx, cfg, noRegistry, snap)
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	cliStatus := detectCLI(ctx, cfg, noRegistry, snap, ideStatus)
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	results := []TargetStatus{desktopStatus, ideStatus, cliStatus}
	attachAndClassifyProcesses(results, cfg, noRegistry, snap, snapNotes)

	for i := range results {
		scanThirdPartyArtifacts(&results[i], cfg, noRegistry)
		results[i].ExtraPaths = dedupeStringsCaseFold(results[i].ExtraPaths)
		results[i].Notes = dedupeStringsExact(results[i].Notes)
		results[i].ThirdPartyArtifacts = dedupeStringsCaseFold(results[i].ThirdPartyArtifacts)
	}

	return results, nil
}

// AttachProcesses 基于已知安装基线仅执行一次进程快照与分类附着，跳过磁盘扫描与注册表查询。
func AttachProcesses(ctx context.Context, installedBase []TargetStatus, cfg *config.Config, opts ...DetectOptions) ([]TargetStatus, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	noRegistry := os.Getenv("AGY_PROXY_NO_REGISTRY") == "1"
	for _, opt := range opts {
		if opt.NoRegistry {
			noRegistry = true
		}
	}

	snap, snapNotes, err := captureProcessSnapshot(ctx)
	if err != nil {
		return nil, err
	}

	results := make([]TargetStatus, len(installedBase))
	for i, base := range installedBase {
		cp := base
		cp.ExtraPaths = append([]string(nil), base.ExtraPaths...)
		cp.Notes = append([]string(nil), base.Notes...)
		cp.ThirdPartyArtifacts = append([]string(nil), base.ThirdPartyArtifacts...)
		cp.Running = false
		cp.MainPIDs = nil
		cp.Processes = nil
		cp.ProxyEnvActive = false
		results[i] = cp
	}

	if len(results) > 0 {
		has := make(map[TargetID]bool, len(results))
		for _, r := range results {
			has[r.ID] = true
		}
		for _, id := range []TargetID{TargetDesktop, TargetIDE, TargetCLI} {
			if !has[id] {
				results = append(results, TargetStatus{ID: id, Version: "unknown"})
			}
		}
		attachAndClassifyProcesses(results, cfg, noRegistry, snap, snapNotes)
		for i := range results {
			results[i].Notes = dedupeStringsExact(results[i].Notes)
		}
	}
	return results, nil
}

func targetOverride(cfg *config.Config, id TargetID) (string, bool) {
	if cfg == nil || cfg.TargetOverrides == nil {
		return "", false
	}
	raw := strings.TrimSpace(cfg.TargetOverrides[string(id)])
	if raw == "" {
		return "", false
	}
	p := filepath.Clean(expandEnvVars(raw))
	if !filepath.IsAbs(p) {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
	}
	return p, true
}

// expandEnvVars 同时展开 Windows %VAR% 与 POSIX $VAR/${VAR} 环境变量引用。
func expandEnvVars(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			end := strings.IndexByte(s[i+1:], '%')
			if end > 0 {
				key := s[i+1 : i+1+end]
				if val, ok := lookupEnvCaseInsensitive(key); ok {
					b.WriteString(val)
					i += end + 1
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return os.ExpandEnv(b.String())
}

func lookupEnvCaseInsensitive(name string) (string, bool) {
	if v, ok := os.LookupEnv(name); ok {
		return v, true
	}
	for _, kv := range os.Environ() {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		if strings.EqualFold(kv[:idx], name) {
			return kv[idx+1:], true
		}
	}
	return "", false
}

func isRegularFile(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func isDir(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func dedupeStringsCaseFold(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		key := strings.ToLower(filepath.Clean(s))
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}
	return out
}

func dedupeStringsExact(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func scanThirdPartyArtifacts(status *TargetStatus, cfg *config.Config, noRegistry bool) {
	if status == nil || !status.Installed || status.InstallDir == "" {
		return
	}

	roots := []string{status.InstallDir}
	for _, extra := range status.ExtraPaths {
		dir := filepath.Dir(extra)
		if strings.EqualFold(filepath.Base(dir), "bin") || strings.EqualFold(filepath.Base(dir), "_") {
			continue
		}
		if isDir(dir) {
			roots = append(roots, dir)
		}
	}
	roots = dedupeStringsCaseFold(roots)

	var found []string
	for idx, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		prefix := ""
		if idx > 0 {
			prefix = fmt.Sprintf("[%s]/", filepath.Base(root))
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			lower := strings.ToLower(entry.Name())
			switch {
			case lower == "version.dll",
				lower == "dbghelp.dll",
				lower == "config.json",
				strings.HasPrefix(lower, "config.json.bak"),
				lower == "antigravity-proxy.vsix":
				found = append(found, prefix+entry.Name())
			}
		}

		for _, resSub := range []string{"resources", filepath.Join("Contents", "Resources")} {
			resDir := filepath.Join(root, resSub)
			if resEntries, err := os.ReadDir(resDir); err == nil {
				slashSub := filepath.ToSlash(resSub)
				for _, entry := range resEntries {
					if entry.IsDir() {
						continue
					}
					lower := strings.ToLower(entry.Name())
					if strings.HasPrefix(lower, "app.asar.bak") {
						found = append(found, prefix+slashSub+"/"+entry.Name())
					}
				}
			}
		}
	}

	sort.Slice(found, func(i, j int) bool {
		return strings.ToLower(found[i]) < strings.ToLower(found[j])
	})

	if len(found) > 0 {
		status.ThirdPartyArtifacts = append(status.ThirdPartyArtifacts, found...)
		status.Notes = append(status.Notes, "发现第三方代理遗留文件（仅只读报告，未做修改）；建议备份后手工清理以避免与本工具冲突")
	}

	// 对于 Antigravity IDE，额外只读检查用户扩展目录下的历史第三方代理扩展（仅记入 Notes）
	if status.ID == TargetIDE {
		if _, hasOverride := targetOverride(cfg, TargetIDE); !hasOverride && !noRegistry {
			if home := resolveUserHome(); home != "" {
				extDir := filepath.Join(home, ".antigravity-ide", "extensions")
				if extEntries, err := os.ReadDir(extDir); err == nil {
					for _, e := range extEntries {
						lower := strings.ToLower(e.Name())
						if strings.HasPrefix(lower, "antigravity-proxy") || strings.HasPrefix(lower, "yuaotian.") {
							status.Notes = append(status.Notes, fmt.Sprintf("检测到用户扩展目录存在第三方代理扩展: %s（仅只读提示）", e.Name()))
						}
					}
				}
			}
		}
	}
}
