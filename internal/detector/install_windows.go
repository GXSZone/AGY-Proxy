//go:build windows

package detector

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

const (
	desktopExeName = "Antigravity.exe"
	ideExeName     = "Antigravity IDE.exe"
	cliExeName     = "agy.exe"
)

func detectDesktopOS(ctx context.Context, cfg *config.Config, noRegistry bool, snap *procSnapshot) TargetStatus {
	status := TargetStatus{
		ID:          TargetDesktop,
		DisplayName: "Antigravity",
		Version:     "unknown",
	}

	if override, ok := targetOverride(cfg, TargetDesktop); ok {
		exe := resolveOverrideExe(override, desktopExeName)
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
	regVersions := make(map[string]string)

	// 1. 运行中主进程（仅非沙盒模式作为安装发现源）
	if !noRegistry && snap != nil {
		for _, p := range snap.list {
			if strings.EqualFold(p.Name, desktopExeName) && !isNonMainElectronArg(p.CommandLine, p.Env) && isRegularFile(p.ExePath) {
				candidates = append(candidates, p.ExePath)
			}
		}
	}

	// 2. 注册表 Uninstall 与 App Paths
	if !noRegistry {
		desktopRegs, _ := scanRegistryDesktopAndIDE()
		for _, entry := range desktopRegs {
			if entry.ExePath != "" {
				candidates = append(candidates, entry.ExePath)
				if entry.DisplayVersion != "" {
					regVersions[strings.ToLower(filepath.Clean(filepath.Dir(entry.ExePath)))] = entry.DisplayVersion
				}
			}
		}
	}

	// 3. 标准动态路径
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		candidates = append(candidates,
			filepath.Join(localAppData, "Programs", "antigravity", desktopExeName),
			filepath.Join(localAppData, "Antigravity", desktopExeName),
		)
	}
	if !noRegistry {
		if progFiles := strings.TrimSpace(os.Getenv("ProgramFiles")); progFiles != "" {
			candidates = append(candidates, filepath.Join(progFiles, "Antigravity", desktopExeName))
		}
		if progFiles86 := strings.TrimSpace(os.Getenv("ProgramFiles(x86)")); progFiles86 != "" {
			candidates = append(candidates, filepath.Join(progFiles86, "Antigravity", desktopExeName))
		}
	}

	// 4. 开始菜单与桌面 .lnk 快捷方式
	if lnkTargets := scanShortcutTargets(ctx, noRegistry, "antigravity", desktopExeName); len(lnkTargets) > 0 {
		candidates = append(candidates, lnkTargets...)
	}

	valid := filterExistingFiles(candidates)
	if len(valid) == 0 {
		var scanRoots []string
		if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
			scanRoots = append(scanRoots, localAppData)
		}
		if !noRegistry {
			if progFiles := strings.TrimSpace(os.Getenv("ProgramFiles")); progFiles != "" {
				scanRoots = append(scanRoots, progFiles)
			}
			if progFiles86 := strings.TrimSpace(os.Getenv("ProgramFiles(x86)")); progFiles86 != "" {
				scanRoots = append(scanRoots, progFiles86)
			}
		}
		if scanned := scanDirForExe(ctx, scanRoots, desktopExeName, 4, 3000, false); len(scanned) > 0 {
			valid = filterExistingFiles(scanned)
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
	}
	regVer := regVersions[strings.ToLower(filepath.Clean(status.InstallDir))]
	status.Version = resolveVersionForDesktop(status.ExecutablePath, status.InstallDir, regVer)
	return status
}

func detectIDEOS(ctx context.Context, cfg *config.Config, noRegistry bool, snap *procSnapshot) TargetStatus {
	status := TargetStatus{
		ID:          TargetIDE,
		DisplayName: "Antigravity IDE",
		Version:     "unknown",
	}

	if override, ok := targetOverride(cfg, TargetIDE); ok {
		exe := resolveOverrideIDEExe(override)
		if !isRegularFile(exe) {
			status.Notes = append(status.Notes, fmt.Sprintf("配置中指定的目标路径不存在: %s", override))
			return status
		}
		status.Installed = true
		status.ExecutablePath = exe
		status.InstallDir = filepath.Dir(exe)
		populateIDEExtrasAndVersion(&status, "")
		return status
	}

	var candidates []string
	var rootHints []string
	regVersions := make(map[string]string)
	danglingReg := false

	// 1. 运行中主进程
	if !noRegistry && snap != nil {
		for _, p := range snap.list {
			if strings.EqualFold(p.Name, ideExeName) && !isNonMainElectronArg(p.CommandLine, p.Env) && isRegularFile(p.ExePath) {
				candidates = append(candidates, p.ExePath)
			}
		}
	}

	// 2. PATH 环境变量反推 antigravity-ide.cmd
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		for _, cmdName := range []string{"antigravity-ide.cmd", "antigravity-ide"} {
			cmdPath := filepath.Join(dir, cmdName)
			if isRegularFile(cmdPath) {
				if strings.EqualFold(filepath.Base(dir), "bin") {
					parent := filepath.Dir(dir)
					candidates = append(candidates, filepath.Join(parent, ideExeName))
					rootHints = append(rootHints, parent)
				} else {
					candidates = append(candidates, filepath.Join(dir, ideExeName))
					rootHints = append(rootHints, dir)
				}
			}
		}
	}

	// 3. 注册表 Uninstall 与 App Paths
	if !noRegistry {
		_, ideRegs := scanRegistryDesktopAndIDE()
		for _, entry := range ideRegs {
			if entry.ExePath != "" {
				if !isRegularFile(entry.ExePath) && entry.InstallLocation != "" {
					danglingReg = true
					rootHints = append(rootHints, entry.InstallLocation)
				} else {
					candidates = append(candidates, entry.ExePath)
				}
				if entry.DisplayVersion != "" {
					regVersions[strings.ToLower(filepath.Clean(filepath.Dir(entry.ExePath)))] = entry.DisplayVersion
				}
			}
		}
	}

	// 4. 快捷方式 .lnk
	if lnkTargets := scanShortcutTargets(ctx, noRegistry, "antigravity ide", ideExeName); len(lnkTargets) > 0 {
		candidates = append(candidates, lnkTargets...)
	}

	// 5. 标准动态路径
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		p := filepath.Join(localAppData, "Programs", "Antigravity IDE")
		candidates = append(candidates, filepath.Join(p, ideExeName))
		rootHints = append(rootHints, p)
	}
	if !noRegistry {
		if progFiles := strings.TrimSpace(os.Getenv("ProgramFiles")); progFiles != "" {
			p := filepath.Join(progFiles, "Antigravity IDE")
			candidates = append(candidates, filepath.Join(p, ideExeName))
			rootHints = append(rootHints, p)
		}
		if progFiles86 := strings.TrimSpace(os.Getenv("ProgramFiles(x86)")); progFiles86 != "" {
			p := filepath.Join(progFiles86, "Antigravity IDE")
			candidates = append(candidates, filepath.Join(p, ideExeName))
			rootHints = append(rootHints, p)
		}
	}

	valid := filterExistingFiles(candidates)
	if len(valid) == 0 {
		// 即使根无 .exe，若发现存在 _\Antigravity IDE.exe 暂存目录，仍能识别安装
		for _, root := range dedupeStringsCaseFold(rootHints) {
			staged := filepath.Join(root, "_", ideExeName)
			if isRegularFile(staged) {
				valid = append(valid, staged)
				break
			}
		}
	}
	if len(valid) == 0 {
		var scanRoots []string
		if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
			scanRoots = append(scanRoots, localAppData)
		}
		if !noRegistry {
			if progFiles := strings.TrimSpace(os.Getenv("ProgramFiles")); progFiles != "" {
				scanRoots = append(scanRoots, progFiles)
			}
			if progFiles86 := strings.TrimSpace(os.Getenv("ProgramFiles(x86)")); progFiles86 != "" {
				scanRoots = append(scanRoots, progFiles86)
			}
		}
		if scanned := scanDirForExe(ctx, scanRoots, ideExeName, 4, 3000, false); len(scanned) > 0 {
			valid = filterExistingFiles(scanned)
		}
	}

	if len(valid) == 0 {
		if danglingReg {
			status.Notes = append(status.Notes, "注册表 InstallLocation 指向无效路径（可能已迁移或更新）")
		}
		return status
	}

	status.Installed = true
	status.ExecutablePath = valid[0]
	status.InstallDir = filepath.Dir(valid[0])
	if len(valid) > 1 {
		status.ExtraPaths = append(status.ExtraPaths, valid[1:]...)
		status.Notes = append(status.Notes, fmt.Sprintf("检测到 %d 个并行 Antigravity IDE 安装位置", len(valid)))
	}
	if danglingReg {
		status.Notes = append(status.Notes, "注册表 InstallLocation 指向无效路径（可能已迁移或更新）")
	}

	// 检测 _ 更新暂存目录（主安装目录及各候选根目录）
	for _, root := range dedupeStringsCaseFold(append([]string{status.InstallDir}, rootHints...)) {
		stagedExe := filepath.Join(root, "_", ideExeName)
		if isRegularFile(stagedExe) && !strings.EqualFold(filepath.Clean(stagedExe), filepath.Clean(status.ExecutablePath)) {
			status.ExtraPaths = append(status.ExtraPaths, stagedExe)
			stagedProd := filepath.Join(root, "_", "resources", "app", "product.json")
			if ver, err := readProductJSONVersion(stagedProd); err == nil && ver != "" {
				status.Notes = append(status.Notes, fmt.Sprintf("检测到更新暂存目录 _: %s", ver))
			} else {
				status.Notes = append(status.Notes, fmt.Sprintf("检测到更新暂存目录 _: %s", filepath.Join(root, "_")))
			}
		}
	}

	regVer := regVersions[strings.ToLower(filepath.Clean(status.InstallDir))]
	populateIDEExtrasAndVersion(&status, regVer)
	return status
}

func populateIDEExtrasAndVersion(status *TargetStatus, regVer string) {
	cliCmd := filepath.Join(status.InstallDir, "bin", "antigravity-ide.cmd")
	if isRegularFile(cliCmd) {
		status.ExtraPaths = append(status.ExtraPaths, cliCmd)
	}

	stagedExe := filepath.Join(status.InstallDir, "_", ideExeName)
	if isRegularFile(stagedExe) {
		status.ExtraPaths = append(status.ExtraPaths, stagedExe)
		stagedProd := filepath.Join(status.InstallDir, "_", "resources", "app", "product.json")
		if ver, err := readProductJSONVersion(stagedProd); err == nil && ver != "" {
			status.Notes = append(status.Notes, fmt.Sprintf("检测到更新暂存目录 _: %s", ver))
		}
	}

	prodPath := filepath.Join(status.InstallDir, "resources", "app", "product.json")
	if ver, err := readProductJSONVersion(prodPath); err == nil && ver != "" {
		status.Version = ver
		return
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		status.Notes = append(status.Notes, fmt.Sprintf("解析 IDE product.json 版本失败 (%s): %v", prodPath, err))
	}
	if ver, err := extractPEVersion(status.ExecutablePath); err == nil && ver != "" {
		status.Version = ver
		return
	}
	if v := strings.TrimSpace(regVer); v != "" {
		status.Version = v
	}
}

func detectCLIOS(ctx context.Context, cfg *config.Config, noRegistry bool, snap *procSnapshot, ideStatus TargetStatus) TargetStatus {
	status := TargetStatus{
		ID:          TargetCLI,
		DisplayName: "Antigravity CLI (agy)",
		Version:     "unknown",
	}

	if override, ok := targetOverride(cfg, TargetCLI); ok {
		exe := resolveOverrideCLIExe(override)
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

	// 1. PATH 查找 agy.exe（仅认 .exe，跳过 .cmd/.bat shim）
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		exe := filepath.Join(dir, cliExeName)
		if isRegularFile(exe) {
			candidates = append(candidates, exe)
			inPATH = true
		}
	}

	// 2. 运行中 agy.exe 进程
	if !noRegistry && snap != nil {
		for _, p := range snap.list {
			if strings.EqualFold(p.Name, cliExeName) && isRegularFile(p.ExePath) {
				candidates = append(candidates, p.ExePath)
			}
		}
	}

	// 3. 标准动态默认位置
	if userHome := resolveUserHome(); userHome != "" {
		candidates = append(candidates,
			filepath.Join(userHome, ".gemini", "bin", cliExeName),
			filepath.Join(userHome, ".agy", "bin", cliExeName),
			filepath.Join(userHome, ".antigravity", "bin", cliExeName),
		)
	}
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		candidates = append(candidates,
			filepath.Join(localAppData, "agy", "bin", cliExeName),
			filepath.Join(localAppData, "Programs", "Antigravity CLI", cliExeName),
		)
	}

	// 4. 回退检查 IDE 内嵌扩展 bin 目录
	if ideStatus.Installed && ideStatus.InstallDir != "" {
		candidates = append(candidates,
			filepath.Join(ideStatus.InstallDir, "resources", "app", "extensions", "agy", "bin", cliExeName),
		)
	}

	valid := filterExistingFiles(candidates)
	if len(valid) == 0 {
		var scanRoots []string
		if userHome := resolveUserHome(); userHome != "" {
			scanRoots = append(scanRoots, userHome)
		}
		if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
			scanRoots = append(scanRoots, localAppData)
		}
		if !noRegistry {
			if progFiles := strings.TrimSpace(os.Getenv("ProgramFiles")); progFiles != "" {
				scanRoots = append(scanRoots, progFiles)
			}
			if progFiles86 := strings.TrimSpace(os.Getenv("ProgramFiles(x86)")); progFiles86 != "" {
				scanRoots = append(scanRoots, progFiles86)
			}
		}
		if scanned := scanDirForExe(ctx, scanRoots, cliExeName, 4, 3000, true); len(scanned) > 0 {
			valid = filterExistingFiles(scanned)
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
	}
	if !inPATH {
		status.Notes = append(status.Notes, fmt.Sprintf("agy.exe 未加入默认 PATH（位于 %s）", status.ExecutablePath))
	}
	ver, warnNote := resolveCLIVersion(status.ExecutablePath)
	status.Version = ver
	if warnNote != "" {
		status.Notes = append(status.Notes, warnNote)
	}
	return status
}

func resolveDesktopVersionOS(exePath, installDir, regDisplayVer string) string {
	if exePath != "" {
		if v, err := extractPEVersion(exePath); err == nil && v != "" {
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
		asarPath := filepath.Join(baseDir, "resources", "app.asar")
		if v, err := readAsarPackageVersion(asarPath); err == nil && v != "" {
			return v
		}
	}
	return "unknown"
}

func resolveOverrideIDEExe(p string) string {
	if isRegularFile(p) {
		return p
	}
	if isDir(p) {
		direct := filepath.Join(p, ideExeName)
		if isRegularFile(direct) {
			return direct
		}
		staged := filepath.Join(p, "_", ideExeName)
		if isRegularFile(staged) {
			return staged
		}
		return direct
	}
	return p
}

func resolveOverrideCLIExe(p string) string {
	if isRegularFile(p) {
		return p
	}
	if isDir(p) {
		direct := filepath.Join(p, cliExeName)
		if isRegularFile(direct) {
			return direct
		}
		nested := filepath.Join(p, "bin", cliExeName)
		if isRegularFile(nested) {
			return nested
		}
		return direct
	}
	return p
}

func scanShortcutTargets(ctx context.Context, noRegistry bool, nameSubstr, expectedBaseExe string) []string {
	type shortcutRoot struct {
		dir      string
		maxDepth int
	}
	var roots []shortcutRoot
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		roots = append(roots, shortcutRoot{
			dir:      filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs"),
			maxDepth: 2,
		})
	}
	if userHome := resolveUserHome(); userHome != "" {
		roots = append(roots, shortcutRoot{
			dir:      filepath.Join(userHome, "Desktop"),
			maxDepth: 1, // 桌面快捷方式仅扫描顶层，绝不递归桌面项目或工作目录
		})
	}
	if !noRegistry {
		if progData := strings.TrimSpace(os.Getenv("ProgramData")); progData != "" {
			roots = append(roots, shortcutRoot{
				dir:      filepath.Join(progData, "Microsoft", "Windows", "Start Menu", "Programs"),
				maxDepth: 2,
			})
		}
		if pub := strings.TrimSpace(os.Getenv("PUBLIC")); pub != "" {
			roots = append(roots, shortcutRoot{
				dir:      filepath.Join(pub, "Desktop"),
				maxDepth: 1,
			})
		}
	}

	const maxShortcutEntries = 1000
	seenRoots := make(map[string]struct{}, len(roots))
	var matched []string
	for _, item := range roots {
		cleanRoot := filepath.Clean(item.dir)
		key := strings.ToLower(cleanRoot)
		if _, dup := seenRoots[key]; dup {
			continue
		}
		seenRoots[key] = struct{}{}
		if !isDir(cleanRoot) {
			continue
		}
		if info, err := os.Lstat(cleanRoot); err != nil || info.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		visited := 0
		_ = filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if ctx != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			visited++
			if visited > maxShortcutEntries {
				return errScanLimitReached
			}
			rel, relErr := filepath.Rel(cleanRoot, p)
			if relErr != nil || rel == "." {
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			depth := strings.Count(filepath.ToSlash(rel), "/") + 1
			if d.IsDir() {
				// 当 depth >= item.maxDepth 时不再进入子目录（例如 Desktop maxDepth=1 直接跳过所有子目录）
				if depth >= item.maxDepth {
					return filepath.SkipDir
				}
				if _, skip := shallowScanSkipDirs[strings.ToLower(d.Name())]; skip {
					return filepath.SkipDir
				}
				return nil
			}
			lowerName := strings.ToLower(d.Name())
			if !strings.HasSuffix(lowerName, ".lnk") || !strings.Contains(lowerName, nameSubstr) {
				return nil
			}
			target, parseErr := ParseLnkTarget(p)
			if parseErr != nil || target == "" {
				return nil
			}
			// 精确校验目标可执行文件名，过滤第三方启动器快捷方式（如 AntigravityLauncher.exe）
			if strings.EqualFold(filepath.Base(target), expectedBaseExe) {
				matched = append(matched, target)
			}
			return nil
		})
	}
	return matched
}
