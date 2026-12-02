//go:build linux

package detector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

func detectDesktopOS(ctx context.Context, cfg *config.Config, noRegistry bool, snap *procSnapshot) TargetStatus {
	status := TargetStatus{
		ID:          TargetDesktop,
		DisplayName: "Antigravity",
		Version:     "unknown",
	}

	if override, ok := targetOverride(cfg, TargetDesktop); ok {
		exe := resolveOverrideLinuxDesktopExe(override)
		if !isRegularFile(exe) {
			status.Notes = append(status.Notes, fmt.Sprintf("配置中指定的目标路径不存在: %s", override))
			return status
		}
		status.Installed = true
		status.ExecutablePath = exe
		status.InstallDir = filepath.Dir(exe)
		status.Version = resolveVersionForDesktop(exe, status.InstallDir, "")
		return status
	}

	var candidates []string
	if !noRegistry && snap != nil {
		for _, p := range snap.list {
			if isTargetProcessName(p.Name, TargetDesktop) && !isNonMainElectronArg(p.CommandLine, p.Env) && isRegularFile(p.ExePath) {
				candidates = append(candidates, p.ExePath)
			}
		}
	}

	candidates = append(candidates,
		"/opt/Antigravity/antigravity",
		"/opt/antigravity/antigravity",
		"/usr/lib/antigravity/antigravity",
		"/usr/share/antigravity/antigravity",
	)

	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		p := filepath.Join(dir, "antigravity")
		if isRegularFile(p) {
			if realPath, err := filepath.EvalSymlinks(p); err == nil && realPath != "" {
				candidates = append(candidates, realPath)
			} else {
				candidates = append(candidates, p)
			}
		}
	}

	if home := resolveUserHome(); home != "" {
		appDir := filepath.Join(home, ".local", "share", "applications")
		candidates = append(candidates, scanDesktopFiles(appDir, "antigravity", false)...)
		userApps := filepath.Join(home, "Applications")
		if entries, err := os.ReadDir(userApps); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				lower := strings.ToLower(e.Name())
				if strings.Contains(lower, "antigravity") && !strings.Contains(lower, "ide") && strings.HasSuffix(lower, ".appimage") {
					candidates = append(candidates, filepath.Join(userApps, e.Name()))
				}
			}
		}
	}
	if !noRegistry {
		candidates = append(candidates, scanDesktopFiles("/usr/share/applications", "antigravity", false)...)
	}

	valid := filterExistingFiles(candidates)
	if len(valid) == 0 {
		return status
	}

	status.Installed = true
	status.ExecutablePath = valid[0]
	status.InstallDir = filepath.Dir(valid[0])
	if len(valid) > 1 {
		status.ExtraPaths = append(status.ExtraPaths, valid[1:]...)
	}
	status.Version = resolveVersionForDesktop(status.ExecutablePath, status.InstallDir, "")
	return status
}

func detectIDEOS(ctx context.Context, cfg *config.Config, noRegistry bool, snap *procSnapshot) TargetStatus {
	status := TargetStatus{
		ID:          TargetIDE,
		DisplayName: "Antigravity IDE",
		Version:     "unknown",
	}

	if override, ok := targetOverride(cfg, TargetIDE); ok {
		exe := resolveOverrideLinuxIDEExe(override)
		if !isRegularFile(exe) {
			status.Notes = append(status.Notes, fmt.Sprintf("配置中指定的目标路径不存在: %s", override))
			return status
		}
		status.Installed = true
		status.ExecutablePath = exe
		status.InstallDir = filepath.Dir(exe)
		populateLinuxIDEExtrasAndVersion(&status)
		return status
	}

	var candidates []string
	var rootHints []string

	if !noRegistry && snap != nil {
		for _, p := range snap.list {
			if isTargetProcessName(p.Name, TargetIDE) && !isNonMainElectronArg(p.CommandLine, p.Env) && isRegularFile(p.ExePath) {
				candidates = append(candidates, p.ExePath)
			}
		}
	}

	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		p := filepath.Join(dir, "antigravity-ide")
		if isRegularFile(p) {
			target := p
			if realPath, err := filepath.EvalSymlinks(p); err == nil && realPath != "" {
				target = realPath
			}
			tDir := filepath.Dir(target)
			if strings.EqualFold(filepath.Base(tDir), "bin") {
				parent := filepath.Dir(tDir)
				rootHints = append(rootHints, parent)
				candidates = append(candidates,
					filepath.Join(parent, "antigravity-ide"),
					filepath.Join(parent, "Antigravity IDE"),
					target,
				)
			} else {
				rootHints = append(rootHints, tDir)
				candidates = append(candidates, target)
			}
		}
	}

	standardRoots := []string{
		"/opt/Antigravity IDE",
		"/opt/antigravity-ide",
		"/usr/share/antigravity-ide",
		"/usr/lib/antigravity-ide",
	}
	for _, r := range standardRoots {
		rootHints = append(rootHints, r)
		candidates = append(candidates,
			filepath.Join(r, "antigravity-ide"),
			filepath.Join(r, "Antigravity IDE"),
		)
	}

	if home := resolveUserHome(); home != "" {
		candidates = append(candidates, scanDesktopFiles(filepath.Join(home, ".local", "share", "applications"), "antigravity", true)...)
	}
	if !noRegistry {
		candidates = append(candidates, scanDesktopFiles("/usr/share/applications", "antigravity", true)...)
	}

	valid := filterExistingFiles(candidates)
	if len(valid) == 0 {
		for _, root := range dedupeStringsCaseFold(rootHints) {
			for _, name := range []string{"antigravity-ide", "Antigravity IDE"} {
				staged := filepath.Join(root, "_", name)
				if isRegularFile(staged) {
					valid = append(valid, staged)
					break
				}
			}
			if len(valid) > 0 {
				break
			}
		}
	}
	if len(valid) == 0 {
		return status
	}

	status.Installed = true
	status.ExecutablePath = valid[0]
	status.InstallDir = filepath.Dir(valid[0])
	if len(valid) > 1 {
		status.ExtraPaths = append(status.ExtraPaths, valid[1:]...)
		status.Notes = append(status.Notes, fmt.Sprintf("检测到 %d 个并行 Antigravity IDE 安装位置", len(valid)))
	}

	for _, root := range dedupeStringsCaseFold(append([]string{status.InstallDir}, rootHints...)) {
		for _, name := range []string{"antigravity-ide", "Antigravity IDE"} {
			stagedExe := filepath.Join(root, "_", name)
			if isRegularFile(stagedExe) && filepath.Clean(stagedExe) != filepath.Clean(status.ExecutablePath) {
				status.ExtraPaths = append(status.ExtraPaths, stagedExe)
				stagedProd := filepath.Join(root, "_", "resources", "app", "product.json")
				if ver, err := readProductJSONVersion(stagedProd); err == nil && ver != "" {
					status.Notes = append(status.Notes, fmt.Sprintf("检测到更新暂存目录 _: %s", ver))
				} else {
					status.Notes = append(status.Notes, fmt.Sprintf("检测到更新暂存目录 _: %s", filepath.Join(root, "_")))
				}
			}
		}
	}

	populateLinuxIDEExtrasAndVersion(&status)
	return status
}

func populateLinuxIDEExtrasAndVersion(status *TargetStatus) {
	cliCmd := filepath.Join(status.InstallDir, "bin", "antigravity-ide")
	if isRegularFile(cliCmd) {
		status.ExtraPaths = append(status.ExtraPaths, cliCmd)
	}
	prodPath := filepath.Join(status.InstallDir, "resources", "app", "product.json")
	if ver, err := readProductJSONVersion(prodPath); err == nil && ver != "" {
		status.Version = ver
		return
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		status.Notes = append(status.Notes, fmt.Sprintf("解析 IDE product.json 版本失败 (%s): %v", prodPath, err))
	}
}

func detectCLIOS(ctx context.Context, cfg *config.Config, noRegistry bool, snap *procSnapshot, ideStatus TargetStatus) TargetStatus {
	status := TargetStatus{
		ID:          TargetCLI,
		DisplayName: "Antigravity CLI (agy)",
		Version:     "unknown",
	}

	if override, ok := targetOverride(cfg, TargetCLI); ok {
		exe := resolveOverrideCLIExeLinux(override)
		if !isRegularFile(exe) {
			status.Notes = append(status.Notes, fmt.Sprintf("配置中指定的目标路径不存在: %s", override))
			return status
		}
		status.Installed = true
		status.ExecutablePath = exe
		status.InstallDir = filepath.Dir(exe)
		ver, warnNote := resolveCLIVersion(exe)
		status.Version = ver
		if warnNote != "" {
			status.Notes = append(status.Notes, warnNote)
		}
		return status
	}

	var candidates []string
	inPATH := false

	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		p := filepath.Join(dir, "agy")
		if isRegularFile(p) && !isSelfGeneratedCLIShim(p) {
			if realPath, err := filepath.EvalSymlinks(p); err == nil && realPath != "" && !isSelfGeneratedCLIShim(realPath) {
				candidates = append(candidates, realPath)
			} else {
				candidates = append(candidates, p)
			}
			inPATH = true
		}
	}

	if !noRegistry && snap != nil {
		for _, p := range snap.list {
			if isCLIName(p.Name) && isRegularFile(p.ExePath) && !isSelfGeneratedCLIShim(p.ExePath) {
				candidates = append(candidates, p.ExePath)
			}
		}
	}

	if home := resolveUserHome(); home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".gemini", "bin", "agy"),
			filepath.Join(home, ".agy", "bin", "agy"),
			filepath.Join(home, ".antigravity", "bin", "agy"),
		)
	}
	if !noRegistry {
		candidates = append(candidates,
			"/usr/local/bin/agy",
			"/usr/bin/agy",
		)
	}

	if ideStatus.Installed && ideStatus.InstallDir != "" {
		candidates = append(candidates,
			filepath.Join(ideStatus.InstallDir, "resources", "app", "extensions", "agy", "bin", "agy"),
		)
	}

	var filtered []string
	for _, c := range filterExistingFiles(candidates) {
		if !isSelfGeneratedCLIShim(c) {
			filtered = append(filtered, c)
		}
	}
	if len(filtered) == 0 {
		return status
	}

	status.Installed = true
	status.ExecutablePath = filtered[0]
	status.InstallDir = filepath.Dir(filtered[0])
	if len(filtered) > 1 {
		status.ExtraPaths = append(status.ExtraPaths, filtered[1:]...)
	}
	if !inPATH {
		status.Notes = append(status.Notes, fmt.Sprintf("agy 未加入默认 PATH（位于 %s）", status.ExecutablePath))
	}
	ver, warnNote := resolveCLIVersion(status.ExecutablePath)
	status.Version = ver
	if warnNote != "" {
		status.Notes = append(status.Notes, warnNote)
	}
	return status
}

func resolveDesktopVersionOS(exePath, installDir, regDisplayVer string) string {
	baseDir := strings.TrimSpace(installDir)
	if baseDir == "" && exePath != "" {
		baseDir = filepath.Dir(exePath)
	}
	if baseDir != "" && !strings.HasSuffix(strings.ToLower(exePath), ".appimage") {
		asarPath := filepath.Join(baseDir, "resources", "app.asar")
		if v, err := readAsarPackageVersion(asarPath); err == nil && v != "" {
			return v
		}
	}
	if v := strings.TrimSpace(regDisplayVer); v != "" {
		return v
	}
	return "unknown"
}

func resolveOverrideLinuxDesktopExe(p string) string {
	if isRegularFile(p) {
		return p
	}
	if isDir(p) {
		for _, name := range []string{"antigravity", "Antigravity"} {
			cand := filepath.Join(p, name)
			if isRegularFile(cand) {
				return cand
			}
		}
		return filepath.Join(p, "antigravity")
	}
	return p
}

func resolveOverrideLinuxIDEExe(p string) string {
	if isRegularFile(p) {
		return p
	}
	if isDir(p) {
		for _, name := range []string{"antigravity-ide", "Antigravity IDE"} {
			if cand := filepath.Join(p, name); isRegularFile(cand) {
				return cand
			}
		}
		for _, name := range []string{"antigravity-ide", "Antigravity IDE"} {
			if staged := filepath.Join(p, "_", name); isRegularFile(staged) {
				return staged
			}
		}
		return filepath.Join(p, "antigravity-ide")
	}
	return p
}

func resolveOverrideCLIExeLinux(p string) string {
	if isRegularFile(p) {
		return p
	}
	if isDir(p) {
		direct := filepath.Join(p, "agy")
		if isRegularFile(direct) {
			return direct
		}
		nested := filepath.Join(p, "bin", "agy")
		if isRegularFile(nested) {
			return nested
		}
		return direct
	}
	return p
}

func scanDesktopFiles(dir, keyword string, wantIDE bool) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".desktop") {
			continue
		}
		if !strings.Contains(strings.ToLower(e.Name()), keyword) {
			continue
		}
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		de, parseErr := ParseDesktopEntry(f)
		_ = f.Close()
		if parseErr != nil || de.NoDisplay || de.Hidden {
			continue
		}
		isIDE := strings.Contains(strings.ToLower(de.Name+" "+e.Name()), "ide")
		if isIDE != wantIDE {
			continue
		}
		bin := ExtractDesktopExecBinary(de.Exec)
		if bin == "" {
			bin = strings.TrimSpace(de.TryExec)
		}
		if bin != "" && filepath.IsAbs(bin) {
			if realPath, err := filepath.EvalSymlinks(bin); err == nil && realPath != "" {
				out = append(out, realPath)
			} else {
				out = append(out, bin)
			}
		}
	}
	return out
}
