//go:build darwin

package detector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

func detectDesktopOS(ctx context.Context, cfg *config.Config, noRegistry bool, snap *procSnapshot) TargetStatus {
	status := TargetStatus{
		ID:          TargetDesktop,
		DisplayName: "Antigravity",
		Version:     "unknown",
	}

	if override, ok := targetOverride(cfg, TargetDesktop); ok {
		bundleDir, exe, err := resolveDarwinBundleOrExe(override, []string{"Antigravity"})
		if err != nil || !isRegularFile(exe) {
			status.Notes = append(status.Notes, fmt.Sprintf("配置中指定的目标路径不存在: %s", override))
			return status
		}
		status.Installed = true
		status.ExecutablePath = exe
		status.InstallDir = bundleDir
		status.Version = resolveVersionForDesktop(exe, bundleDir, "")
		return status
	}

	var rawCandidates []string
	if !noRegistry && snap != nil {
		for _, p := range snap.list {
			if isTargetProcessName(p.Name, TargetDesktop) && !isNonMainElectronArg(p.CommandLine, p.Env) && isRegularFile(p.ExePath) {
				rawCandidates = append(rawCandidates, p.ExePath)
			}
		}
	}

	rawCandidates = append(rawCandidates, "/Applications/Antigravity.app")
	if home := resolveUserHome(); home != "" {
		rawCandidates = append(rawCandidates, filepath.Join(home, "Applications", "Antigravity.app"))
	}
	if !noRegistry {
		rawCandidates = append(rawCandidates, queryMdfindBundles(ctx, `kMDItemCFBundleIdentifier == "*antigravity*"`)...)
	}

	type resolvedBundle struct {
		bundle string
		exe    string
	}
	var valid []resolvedBundle
	seen := make(map[string]struct{})
	for _, cand := range rawCandidates {
		bundleDir, exe, err := resolveDarwinBundleOrExe(cand, []string{"Antigravity"})
		if err != nil || !isRegularFile(exe) {
			continue
		}
		// 排除 IDE bundle 误匹配
		if strings.Contains(strings.ToLower(filepath.Base(bundleDir)), "ide") {
			continue
		}
		key := filepath.Clean(exe)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		valid = append(valid, resolvedBundle{bundle: bundleDir, exe: exe})
	}
	if len(valid) == 0 {
		return status
	}

	status.Installed = true
	status.ExecutablePath = valid[0].exe
	status.InstallDir = valid[0].bundle
	for _, extra := range valid[1:] {
		status.ExtraPaths = append(status.ExtraPaths, extra.exe)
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
		bundleDir, exe, err := resolveDarwinBundleOrExe(override, []string{"Electron", "Antigravity IDE"})
		if err != nil || !isRegularFile(exe) {
			status.Notes = append(status.Notes, fmt.Sprintf("配置中指定的目标路径不存在: %s", override))
			return status
		}
		status.Installed = true
		status.ExecutablePath = exe
		status.InstallDir = bundleDir
		populateDarwinIDEExtrasAndVersion(&status)
		return status
	}

	var rawCandidates []string
	if !noRegistry && snap != nil {
		for _, p := range snap.list {
			if isTargetProcessName(p.Name, TargetIDE) && !isNonMainElectronArg(p.CommandLine, p.Env) && isRegularFile(p.ExePath) {
				rawCandidates = append(rawCandidates, p.ExePath)
			}
		}
	}

	// PATH 反推 antigravity-ide symlink -> .app/Contents/Resources/app/bin/antigravity-ide
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		p := filepath.Join(dir, "antigravity-ide")
		if isRegularFile(p) {
			if realPath, err := filepath.EvalSymlinks(p); err == nil && realPath != "" {
				rawCandidates = append(rawCandidates, realPath)
			} else {
				rawCandidates = append(rawCandidates, p)
			}
		}
	}

	rawCandidates = append(rawCandidates, "/Applications/Antigravity IDE.app")
	if home := resolveUserHome(); home != "" {
		rawCandidates = append(rawCandidates, filepath.Join(home, "Applications", "Antigravity IDE.app"))
	}
	if !noRegistry {
		rawCandidates = append(rawCandidates, queryMdfindBundles(ctx, `kMDItemFSName == "Antigravity IDE.app"`)...)
	}

	type resolvedBundle struct {
		bundle string
		exe    string
	}
	var valid []resolvedBundle
	seen := make(map[string]struct{})
	for _, cand := range rawCandidates {
		bundleDir, exe, err := resolveDarwinBundleOrExe(cand, []string{"Electron", "Antigravity IDE"})
		if err != nil || !isRegularFile(exe) {
			continue
		}
		key := filepath.Clean(exe)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		valid = append(valid, resolvedBundle{bundle: bundleDir, exe: exe})
	}
	if len(valid) == 0 {
		return status
	}

	status.Installed = true
	status.ExecutablePath = valid[0].exe
	status.InstallDir = valid[0].bundle
	for _, extra := range valid[1:] {
		status.ExtraPaths = append(status.ExtraPaths, extra.exe)
	}
	if len(valid) > 1 {
		status.Notes = append(status.Notes, fmt.Sprintf("检测到 %d 个并行 Antigravity IDE 安装位置", len(valid)))
	}
	populateDarwinIDEExtrasAndVersion(&status)
	return status
}

func populateDarwinIDEExtrasAndVersion(status *TargetStatus) {
	cliCmd := filepath.Join(status.InstallDir, "Contents", "Resources", "app", "bin", "antigravity-ide")
	if isRegularFile(cliCmd) {
		status.ExtraPaths = append(status.ExtraPaths, cliCmd)
	}
	prodPath := filepath.Join(status.InstallDir, "Contents", "Resources", "app", "product.json")
	if ver, err := readProductJSONVersion(prodPath); err == nil && ver != "" {
		status.Version = ver
		return
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		status.Notes = append(status.Notes, fmt.Sprintf("解析 IDE product.json 版本失败 (%s): %v", prodPath, err))
	}
	if plist, err := readDarwinInfoPlist(filepath.Join(status.InstallDir, "Contents", "Info.plist")); err == nil {
		if v := plist.BestVersion(); v != "" {
			status.Version = v
			return
		}
	}
}

func detectCLIOS(ctx context.Context, cfg *config.Config, noRegistry bool, snap *procSnapshot, ideStatus TargetStatus) TargetStatus {
	status := TargetStatus{
		ID:          TargetCLI,
		DisplayName: "Antigravity CLI (agy)",
		Version:     "unknown",
	}

	if override, ok := targetOverride(cfg, TargetCLI); ok {
		exe := resolveOverrideCLIExeDarwin(override)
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
			"/opt/homebrew/bin/agy",
			"/usr/local/bin/agy",
		)
	}

	if ideStatus.Installed && ideStatus.InstallDir != "" {
		candidates = append(candidates,
			filepath.Join(ideStatus.InstallDir, "Contents", "Resources", "app", "extensions", "agy", "bin", "agy"),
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

func resolveOverrideCLIExeDarwin(p string) string {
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

func resolveDesktopVersionOS(exePath, installDir, regDisplayVer string) string {
	bundleDir := findEnclosingAppBundle(installDir)
	if bundleDir == "" {
		bundleDir = findEnclosingAppBundle(exePath)
	}
	if bundleDir != "" {
		if plist, err := readDarwinInfoPlist(filepath.Join(bundleDir, "Contents", "Info.plist")); err == nil {
			if v := plist.BestVersion(); v != "" {
				return v
			}
		}
		asarPath := filepath.Join(bundleDir, "Contents", "Resources", "app.asar")
		if v, err := readAsarPackageVersion(asarPath); err == nil && v != "" {
			return v
		}
	}
	if v := strings.TrimSpace(regDisplayVer); v != "" {
		return v
	}
	baseDir := strings.TrimSpace(installDir)
	if baseDir == "" && exePath != "" {
		baseDir = filepath.Dir(exePath)
	}
	if baseDir != "" {
		if v, err := readAsarPackageVersion(filepath.Join(baseDir, "resources", "app.asar")); err == nil && v != "" {
			return v
		}
	}
	return "unknown"
}

func findEnclosingAppBundle(p string) string {
	cur := filepath.Clean(strings.TrimSpace(p))
	if cur == "" || cur == "." {
		return ""
	}
	for {
		if strings.HasSuffix(strings.ToLower(filepath.Base(cur)), ".app") && isDir(cur) {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return ""
}

func resolveDarwinBundleOrExe(pathInput string, fallbackNames []string) (bundleOrDir string, exe string, err error) {
	clean := filepath.Clean(strings.TrimSpace(pathInput))
	if clean == "" || clean == "." {
		return "", "", errors.New("empty path")
	}
	if bundle := findEnclosingAppBundle(clean); bundle != "" {
		plistPath := filepath.Join(bundle, "Contents", "Info.plist")
		if plist, pErr := readDarwinInfoPlist(plistPath); pErr == nil && strings.TrimSpace(plist.CFBundleExecutable) != "" {
			candidate := filepath.Join(bundle, "Contents", "MacOS", strings.TrimSpace(plist.CFBundleExecutable))
			if isRegularFile(candidate) {
				return bundle, candidate, nil
			}
		}
		if isRegularFile(clean) {
			return bundle, clean, nil
		}
		for _, name := range fallbackNames {
			candidate := filepath.Join(bundle, "Contents", "MacOS", name)
			if isRegularFile(candidate) {
				return bundle, candidate, nil
			}
		}
		appTrimmed := strings.TrimSuffix(filepath.Base(bundle), ".app")
		if appTrimmed != "" {
			candidate := filepath.Join(bundle, "Contents", "MacOS", appTrimmed)
			if isRegularFile(candidate) {
				return bundle, candidate, nil
			}
		}
		macDir := filepath.Join(bundle, "Contents", "MacOS")
		if entries, rErr := os.ReadDir(macDir); rErr == nil {
			var bins []string
			for _, e := range entries {
				if e.IsDir() || strings.HasSuffix(strings.ToLower(e.Name()), ".dylib") {
					continue
				}
				bins = append(bins, filepath.Join(macDir, e.Name()))
			}
			if len(bins) == 1 {
				return bundle, bins[0], nil
			}
		}
		return "", "", fmt.Errorf("executable not found inside app bundle %s", bundle)
	}
	if isRegularFile(clean) {
		return filepath.Dir(clean), clean, nil
	}
	if isDir(clean) {
		for _, name := range fallbackNames {
			candidate := filepath.Join(clean, name)
			if isRegularFile(candidate) {
				return clean, candidate, nil
			}
		}
	}
	return "", "", fmt.Errorf("target not found: %s", clean)
}

func readDarwinInfoPlist(plistPath string) (*InfoPlist, error) {
	f, err := os.Open(plistPath)
	if err != nil {
		return nil, err
	}
	plist, parseErr := ParseInfoPlist(f)
	_ = f.Close()
	if parseErr == nil {
		return plist, nil
	}
	if !errors.Is(parseErr, ErrBinaryPlist) {
		return nil, parseErr
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	out, cmdErr := exec.CommandContext(ctx, "plutil", "-convert", "xml1", "-o", "-", plistPath).Output()
	if cmdErr != nil {
		return nil, parseErr
	}
	return ParseInfoPlist(bytes.NewReader(out))
}

func queryMdfindBundles(ctx context.Context, query string) []string {
	mdfindPath, err := exec.LookPath("mdfind")
	if err != nil || mdfindPath == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	subCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(subCtx, mdfindPath, query).Output()
	if err != nil || len(out) == 0 {
		return nil
	}
	var res []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && strings.HasSuffix(strings.ToLower(line), ".app") {
			res = append(res, line)
		}
	}
	return res
}
