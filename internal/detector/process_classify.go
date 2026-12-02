package detector

import (
	"fmt"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

type rawProc struct {
	PID          int
	PPID         int
	Name         string
	ExePath      string
	CommandLine  string
	Env          map[string]string
	CreationTime int64
	VMReadDenied bool
	IsWow64      bool
}

type procSnapshot struct {
	list   []rawProc
	byPID  map[int]*rawProc
	childs map[int][]int
}

func buildProcSnapshot(list []rawProc) *procSnapshot {
	s := &procSnapshot{
		list:   list,
		byPID:  make(map[int]*rawProc, len(list)),
		childs: make(map[int][]int, len(list)),
	}
	for i := range s.list {
		p := &s.list[i]
		s.byPID[p.PID] = p
	}
	for i := range s.list {
		c := &s.list[i]
		if c.PPID <= 0 || c.PPID == c.PID {
			continue
		}
		parent, ok := s.byPID[c.PPID]
		if !ok {
			continue
		}
		// PID 复用防护：仅当子进程创建不早于父进程（或任一方 CreationTime 未能获取）时建立父子边
		if parent.CreationTime > 0 && c.CreationTime > 0 && c.CreationTime < parent.CreationTime {
			continue
		}
		s.childs[parent.PID] = append(s.childs[parent.PID], c.PID)
	}
	for ppid := range s.childs {
		sort.Ints(s.childs[ppid])
	}
	return s
}

func isNonMainElectronArg(cmdLine string, env map[string]string) bool {
	if env != nil && strings.TrimSpace(env["ELECTRON_RUN_AS_NODE"]) == "1" {
		return true
	}
	lower := strings.ToLower(cmdLine)
	markers := []string{
		"--type=",
		"--import",
		"--require",
		"--eval",
		"--print",
		"sidecar_sdk",
		"sidecars/",
		`sidecars\`,
	}
	for _, m := range markers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func attachAndClassifyProcesses(results []TargetStatus, cfg *config.Config, noRegistry bool, snap *procSnapshot, snapNotes []string) {
	if snap == nil || len(snap.list) == 0 {
		return
	}

	idxByID := make(map[TargetID]int, len(results))
	for i := range results {
		idxByID[results[i].ID] = i
	}

	// 计算每个目标的根种子进程
	assignedToTarget := make(map[int]TargetID)
	rootsByTarget := make(map[TargetID][]int)
	var ideAncestors = make(map[int]bool)

	desktopIdx := idxByID[TargetDesktop]
	ideIdx := idxByID[TargetIDE]
	cliIdx := idxByID[TargetCLI]

	_, desktopOverridden := targetOverride(cfg, TargetDesktop)
	_, ideOverridden := targetOverride(cfg, TargetIDE)
	_, cliOverridden := targetOverride(cfg, TargetCLI)

	desktopStrict := noRegistry || desktopOverridden
	ideStrict := noRegistry || ideOverridden
	cliStrict := noRegistry || cliOverridden

	// 1. 先识别 IDE 主进程并标记其整棵子孙树为 IDE 祖先集合（用于区分 agy --hub / IDE 内拉起的 agy）
	for i := range snap.list {
		p := &snap.list[i]
		if matchesTargetRoot(p, results[ideIdx], TargetIDE, ideStrict) && !isNonMainElectronArg(p.CommandLine, p.Env) {
			rootsByTarget[TargetIDE] = append(rootsByTarget[TargetIDE], p.PID)
			results[ideIdx].MainPIDs = append(results[ideIdx].MainPIDs, p.PID)
			assignedToTarget[p.PID] = TargetIDE
			markSubtree(snap, p.PID, ideAncestors)
		}
	}

	// 2. 识别 Desktop 主进程
	for i := range snap.list {
		p := &snap.list[i]
		if _, taken := assignedToTarget[p.PID]; taken {
			continue
		}
		if matchesTargetRoot(p, results[desktopIdx], TargetDesktop, desktopStrict) && !isNonMainElectronArg(p.CommandLine, p.Env) {
			rootsByTarget[TargetDesktop] = append(rootsByTarget[TargetDesktop], p.PID)
			results[desktopIdx].MainPIDs = append(results[desktopIdx].MainPIDs, p.PID)
			assignedToTarget[p.PID] = TargetDesktop
		}
	}

	// 3. 识别独立 CLI 主进程（排除 --hub 与处于 IDE 进程树下的 agy）
	for i := range snap.list {
		p := &snap.list[i]
		if _, taken := assignedToTarget[p.PID]; taken {
			continue
		}
		if !matchesTargetRoot(p, results[cliIdx], TargetCLI, cliStrict) {
			continue
		}
		if isHubProcess(p) || ideAncestors[p.PID] {
			continue
		}
		// 若父进程也是独立 agy，则当前进程作为子进程跟随父进程归入 CLI，不重复列为 MainPID
		if parent, ok := snap.byPID[p.PPID]; ok && isCLIName(parent.Name) && !isHubProcess(parent) && !ideAncestors[parent.PID] {
			continue
		}
		rootsByTarget[TargetCLI] = append(rootsByTarget[TargetCLI], p.PID)
		results[cliIdx].MainPIDs = append(results[cliIdx].MainPIDs, p.PID)
		assignedToTarget[p.PID] = TargetCLI
	}

	// 4. 对每个 Target 从根进程树 BFS/DFS 遍历并分类全部子孙进程
	order := []TargetID{TargetIDE, TargetDesktop, TargetCLI}
	for _, tid := range order {
		tIdx := idxByID[tid]
		mainSet := make(map[int]bool, len(results[tIdx].MainPIDs))
		for _, pid := range results[tIdx].MainPIDs {
			mainSet[pid] = true
		}

		visited := make(map[int]bool)
		queue := append([]int(nil), rootsByTarget[tid]...)
		for len(queue) > 0 {
			pid := queue[0]
			queue = queue[1:]
			if visited[pid] {
				continue
			}
			visited[pid] = true

			p, ok := snap.byPID[pid]
			if !ok {
				continue
			}
			// 避免跨目标重复归属
			if prev, exists := assignedToTarget[pid]; exists && prev != tid {
				continue
			}
			assignedToTarget[pid] = tid

			role := classifyProcessRole(p, mainSet[pid])
			results[tIdx].Processes = append(results[tIdx].Processes, ProcessInfo{
				PID:          p.PID,
				PPID:         p.PPID,
				Name:         p.Name,
				Role:         role,
				ExePath:      p.ExePath,
				CommandLine:  p.CommandLine,
				VMReadDenied: p.VMReadDenied,
			})

			for _, childPID := range snap.childs[pid] {
				if !visited[childPID] {
					queue = append(queue, childPID)
				}
			}
		}
	}

	// 5. 孤儿兜底关联：
	// 5a. 孤儿非主 Electron 进程兜底（主窗口退出后遗留的 renderer / utility / gpu-process 等）
	// 按 TargetIDE -> TargetDesktop 顺序，绝不写入 MainPIDs。
	orphanTargets := []struct {
		tid    TargetID
		idx    int
		strict bool
	}{
		{tid: TargetIDE, idx: ideIdx, strict: ideStrict},
		{tid: TargetDesktop, idx: desktopIdx, strict: desktopStrict},
	}
	for _, ot := range orphanTargets {
		orphanSet := make(map[int]bool)
		var orphanPIDs []int
		for i := range snap.list {
			p := &snap.list[i]
			if _, taken := assignedToTarget[p.PID]; taken {
				continue
			}
			if matchesOrphanElectron(p, results[ot.idx], ot.tid, ot.strict) && isNonMainElectronArg(p.CommandLine, p.Env) {
				orphanSet[p.PID] = true
				orphanPIDs = append(orphanPIDs, p.PID)
			}
		}
		if len(orphanPIDs) == 0 {
			continue
		}
		sort.Ints(orphanPIDs)

		collectOrphanSubtree := func(rootPID int) {
			rootProc := snap.byPID[rootPID]
			if rootProc == nil {
				return
			}
			rootRole := classifyProcessRole(rootProc, false)
			results[ot.idx].Notes = append(results[ot.idx].Notes, fmt.Sprintf("检测到遗留运行中的后台 %s 进程 (PID %d)", rootRole, rootPID))

			visited := make(map[int]bool)
			queue := []int{rootPID}
			for len(queue) > 0 {
				pid := queue[0]
				queue = queue[1:]
				if visited[pid] {
					continue
				}
				visited[pid] = true

				cp, ok := snap.byPID[pid]
				if !ok {
					continue
				}
				if _, exists := assignedToTarget[pid]; exists {
					continue
				}
				assignedToTarget[pid] = ot.tid
				if ot.tid == TargetIDE {
					ideAncestors[pid] = true
				}

				role := classifyProcessRole(cp, false)
				results[ot.idx].Processes = append(results[ot.idx].Processes, ProcessInfo{
					PID:          cp.PID,
					PPID:         cp.PPID,
					Name:         cp.Name,
					Role:         role,
					ExePath:      cp.ExePath,
					CommandLine:  cp.CommandLine,
					VMReadDenied: cp.VMReadDenied,
				})

				for _, childPID := range snap.childs[pid] {
					if !visited[childPID] {
						queue = append(queue, childPID)
					}
				}
			}
		}

		// 第一轮优先从顶层孤儿节点展开，第二轮兜底防止异常成环导致遗漏
		for _, rootPID := range orphanPIDs {
			if _, taken := assignedToTarget[rootPID]; taken {
				continue
			}
			if p := snap.byPID[rootPID]; p != nil && orphanSet[p.PPID] {
				if _, parentTaken := assignedToTarget[p.PPID]; !parentTaken {
					continue
				}
			}
			collectOrphanSubtree(rootPID)
		}
		for _, rootPID := range orphanPIDs {
			if _, taken := assignedToTarget[rootPID]; taken {
				continue
			}
			collectOrphanSubtree(rootPID)
		}
	}

	// 5b. 孤儿 language_server 兜底关联（主窗口退出后遗留）与独立 --hub 进程兜底
	for i := range snap.list {
		p := &snap.list[i]
		if _, taken := assignedToTarget[p.PID]; taken {
			continue
		}
		lowerName := strings.ToLower(p.Name)
		lowerCmd := strings.ToLower(p.CommandLine)
		if strings.Contains(lowerName, "language_server") {
			targetMatch := isOrphanDesktopLanguageServer(p, results[desktopIdx], desktopStrict)
			if targetMatch {
				assignedToTarget[p.PID] = TargetDesktop
				results[desktopIdx].Processes = append(results[desktopIdx].Processes, ProcessInfo{
					PID:          p.PID,
					PPID:         p.PPID,
					Name:         p.Name,
					Role:         "language_server",
					ExePath:      p.ExePath,
					CommandLine:  p.CommandLine,
					VMReadDenied: p.VMReadDenied,
				})
				results[desktopIdx].Notes = append(results[desktopIdx].Notes, fmt.Sprintf("检测到遗留运行中的后台 language_server 进程 (PID %d)", p.PID))
			}
		} else if isCLIName(p.Name) && isHubProcess(p) {
			if !ideStrict || pathWithinTarget(p.ExePath, results[cliIdx]) || pathWithinTarget(p.ExePath, results[ideIdx]) {
				assignedToTarget[p.PID] = TargetIDE
				results[ideIdx].Processes = append(results[ideIdx].Processes, ProcessInfo{
					PID:          p.PID,
					PPID:         p.PPID,
					Name:         p.Name,
					Role:         "hub",
					ExePath:      p.ExePath,
					CommandLine:  p.CommandLine,
					VMReadDenied: p.VMReadDenied,
				})
			}
		} else if strings.Contains(lowerCmd, "--override_ide_name antigravity_ide") && !ideStrict && strings.Contains(lowerName, "language_server") {
			assignedToTarget[p.PID] = TargetIDE
			results[ideIdx].Processes = append(results[ideIdx].Processes, ProcessInfo{
				PID:          p.PID,
				PPID:         p.PPID,
				Name:         p.Name,
				Role:         "language_server",
				ExePath:      p.ExePath,
				CommandLine:  p.CommandLine,
				VMReadDenied: p.VMReadDenied,
			})
		}
	}

	// 6. 排序进程列表、设置 Running 与判定 ProxyEnvActive
	for i := range results {
		st := &results[i]
		sort.Ints(st.MainPIDs)
		sort.Slice(st.Processes, func(a, b int) bool {
			return st.Processes[a].PID < st.Processes[b].PID
		})
		st.Running = len(st.Processes) > 0
		if st.Running {
			st.ProxyEnvActive = evaluateProxyEnvActive(st, snap)
			for _, note := range snapNotes {
				st.Notes = append(st.Notes, note)
			}
		}
	}
}

func markSubtree(snap *procSnapshot, rootPID int, set map[int]bool) {
	queue := []int{rootPID}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		if set[pid] {
			continue
		}
		set[pid] = true
		for _, c := range snap.childs[pid] {
			if !set[c] {
				queue = append(queue, c)
			}
		}
	}
}

func targetProcessNames(id TargetID) []string {
	switch id {
	case TargetDesktop:
		return []string{"antigravity.exe", "antigravity"}
	case TargetIDE:
		return []string{"antigravity ide.exe", "antigravity ide", "antigravity-ide"}
	case TargetCLI:
		return []string{"agy.exe", "agy"}
	default:
		return nil
	}
}

func isTargetProcessName(name string, id TargetID) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return false
	}
	for _, want := range targetProcessNames(id) {
		if strings.EqualFold(trimmed, want) {
			return true
		}
	}
	return false
}

func isCLIName(name string) bool {
	return isTargetProcessName(name, TargetCLI)
}

func isNodeExeName(name string) bool {
	trimmed := strings.TrimSpace(name)
	return strings.EqualFold(trimmed, "node.exe") || strings.EqualFold(trimmed, "node")
}

func filepathBaseAny(p string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\\", "/")
	s = strings.TrimRight(s, "/")
	if s == "" {
		return ""
	}
	return path.Base(s)
}

func normalizeComparablePath(p string) (norm string, foldCase bool) {
	s := strings.TrimSpace(p)
	if s == "" {
		return "", false
	}
	s = strings.ReplaceAll(s, "\\", "/")
	isWinStyle := runtime.GOOS == "windows" || (len(s) >= 2 && s[1] == ':' && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')))
	clean := path.Clean(s)
	if isWinStyle {
		return strings.ToLower(clean), true
	}
	return clean, false
}

func resolveExistingSymlinkPath(p string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(s); err == nil && strings.TrimSpace(resolved) != "" {
		return resolved
	}
	return s
}

func sameComparablePath(a, b string) bool {
	na, fa := normalizeComparablePath(a)
	nb, fb := normalizeComparablePath(b)
	if na == "" || nb == "" {
		return false
	}
	if fa || fb {
		if strings.EqualFold(na, nb) {
			return true
		}
	} else if na == nb {
		return true
	}

	ra, fa2 := normalizeComparablePath(resolveExistingSymlinkPath(a))
	rb, fb2 := normalizeComparablePath(resolveExistingSymlinkPath(b))
	if ra == "" || rb == "" {
		return false
	}
	if fa2 || fb2 {
		return strings.EqualFold(ra, rb)
	}
	return ra == rb
}

func matchesTargetRoot(p *rawProc, st TargetStatus, id TargetID, strict bool) bool {
	if p == nil {
		return false
	}
	if strict {
		if !st.Installed || st.ExecutablePath == "" {
			return false
		}
		return pathMatchesTargetExe(p.ExePath, st)
	}
	if st.Installed && st.ExecutablePath != "" && pathMatchesTargetExe(p.ExePath, st) {
		return true
	}
	if p.ExePath != "" && isTargetProcessName(filepathBaseAny(p.ExePath), id) {
		return true
	}
	return isTargetProcessName(p.Name, id)
}

func matchesOrphanElectron(p *rawProc, st TargetStatus, id TargetID, strict bool) bool {
	if matchesTargetRoot(p, st, id, strict) {
		return true
	}
	if st.Installed && pathWithinTarget(p.ExePath, st) {
		lowerExe := strings.ToLower(p.ExePath)
		if strings.Contains(lowerExe, "helper") || strings.Contains(lowerExe, "electron") {
			return true
		}
	}
	return false
}

func pathMatchesTargetExe(exePath string, st TargetStatus) bool {
	if exePath == "" {
		return false
	}
	if st.ExecutablePath != "" && sameComparablePath(exePath, st.ExecutablePath) {
		return true
	}
	for _, extra := range st.ExtraPaths {
		if sameComparablePath(exePath, extra) {
			return true
		}
	}
	return false
}

func matchComparablePrefix(cleanExe, cleanDir string) bool {
	if cleanExe == "" || cleanDir == "" {
		return false
	}
	if cleanExe == cleanDir {
		return true
	}
	if cleanDir == "/" {
		return strings.HasPrefix(cleanExe, "/")
	}
	return strings.HasPrefix(cleanExe, cleanDir+"/")
}

func pathWithinTarget(exePath string, st TargetStatus) bool {
	if exePath == "" || !st.Installed || st.InstallDir == "" {
		return false
	}
	cleanExe, fe := normalizeComparablePath(exePath)
	cleanDir, fd := normalizeComparablePath(st.InstallDir)
	if cleanExe == "" || cleanDir == "" {
		return false
	}
	if fe || fd {
		cleanExe = strings.ToLower(cleanExe)
		cleanDir = strings.ToLower(cleanDir)
	}
	if matchComparablePrefix(cleanExe, cleanDir) {
		return true
	}

	rExe, fe2 := normalizeComparablePath(resolveExistingSymlinkPath(exePath))
	rDir, fd2 := normalizeComparablePath(resolveExistingSymlinkPath(st.InstallDir))
	if fe2 || fd2 {
		rExe = strings.ToLower(rExe)
		rDir = strings.ToLower(rDir)
	}
	return matchComparablePrefix(rExe, rDir)
}

func isOrphanDesktopLanguageServer(p *rawProc, desktop TargetStatus, strict bool) bool {
	if strict {
		if !desktop.Installed || desktop.InstallDir == "" {
			return false
		}
		return pathWithinTarget(p.ExePath, desktop)
	}
	if pathWithinTarget(p.ExePath, desktop) {
		return true
	}
	lowerCmd := strings.ToLower(p.CommandLine)
	return strings.Contains(lowerCmd, "--override_ide_name antigravity") && !strings.Contains(lowerCmd, "antigravity_ide")
}

func isHubProcess(p *rawProc) bool {
	if p == nil {
		return false
	}
	if !isCLIName(p.Name) {
		return false
	}
	return strings.Contains(strings.ToLower(p.CommandLine), "--hub")
}

// classifyProcessRole 按确定性优先级返回 8 种进程角色之一：
// main | renderer | language_server | hub | acp | harness | node | helper
func classifyProcessRole(p *rawProc, isMain bool) string {
	if isMain {
		return "main"
	}
	lowerName := strings.ToLower(p.Name)
	lowerCmd := strings.ToLower(p.CommandLine)

	if strings.Contains(lowerCmd, "--type=renderer") {
		return "renderer"
	}
	if strings.Contains(lowerName, "language_server") {
		return "language_server"
	}
	if isCLIName(p.Name) && strings.Contains(lowerCmd, "--hub") {
		return "hub"
	}
	if strings.Contains(lowerName, "agy_acp_server") || strings.Contains(lowerCmd, "agy_acp_server") {
		return "acp"
	}
	if strings.Contains(lowerName, "localharness") {
		return "harness"
	}
	if isNodeExeName(p.Name) ||
		strings.Contains(lowerCmd, "--utility-sub-type=node.mojom.nodeservice") ||
		(p.Env != nil && strings.TrimSpace(p.Env["ELECTRON_RUN_AS_NODE"]) == "1") ||
		strings.Contains(lowerCmd, "--import") ||
		strings.Contains(lowerCmd, "sidecar_sdk") {
		return "node"
	}
	return "helper"
}

func evaluateProxyEnvActive(st *TargetStatus, snap *procSnapshot) bool {
	var coreProcs []*rawProc
	var vmDeniedCount int

	for _, pi := range st.Processes {
		p, ok := snap.byPID[pi.PID]
		if !ok {
			continue
		}
		// 豁免 Chromium sandbox renderer、gpu-process、crashpad、audio/video capture
		if pi.Role == "renderer" {
			continue
		}
		lowerCmd := strings.ToLower(pi.CommandLine)
		if pi.Role == "helper" && !strings.Contains(lowerCmd, "network.mojom.networkservice") {
			continue
		}
		if p.VMReadDenied || p.IsWow64 {
			vmDeniedCount++
			continue
		}
		coreProcs = append(coreProcs, p)
	}

	if vmDeniedCount > 0 {
		st.Notes = append(st.Notes, "部分进程因权限受限或跨架构未能读取命令行/环境块")
	}

	if len(coreProcs) == 0 {
		return false
	}

	allActive := true
	for _, p := range coreProcs {
		role := classifyProcessRole(p, containsInt(st.MainPIDs, p.PID))
		active, reason := checkProcessProxyActive(p, role)
		if !active {
			allActive = false
			st.Notes = append(st.Notes, fmt.Sprintf("检测到核心进程 %s (PID %d) %s", p.Name, p.PID, reason))
		}
	}
	return allActive
}

func lookupEnvMapCaseInsensitive(env map[string]string, key string) (string, bool) {
	if len(env) == 0 {
		return "", false
	}
	if v, ok := env[key]; ok {
		return v, true
	}
	if v, ok := env[strings.ToUpper(key)]; ok {
		return v, true
	}
	if v, ok := env[strings.ToLower(key)]; ok {
		return v, true
	}
	for k, v := range env {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

func checkProcessProxyActive(p *rawProc, role string) (bool, string) {
	if p.Env != nil {
		if noProxy, ok := lookupEnvMapCaseInsensitive(p.Env, "NO_PROXY"); ok && strings.TrimSpace(noProxy) == "*" {
			return false, "设置了 NO_PROXY=* 全局屏蔽代理"
		}
		for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"} {
			if val, ok := lookupEnvMapCaseInsensitive(p.Env, k); ok && strings.TrimSpace(val) != "" {
				return true, ""
			}
		}
	}

	lowerCmd := strings.ToLower(p.CommandLine)
	if role == "main" || strings.Contains(lowerCmd, "network.mojom.networkservice") {
		if idx := strings.Index(lowerCmd, "--proxy-server="); idx >= 0 {
			val := strings.TrimSpace(lowerCmd[idx+len("--proxy-server="):])
			if sp := strings.IndexAny(val, " \t\""); sp >= 0 {
				val = val[:sp]
			}
			if val != "" && val != "direct://" {
				return true, ""
			}
		}
	}

	return false, "未携带有效代理环境变量或启动参数"
}

func containsInt(slice []int, target int) bool {
	for _, v := range slice {
		if v == target {
			return true
		}
	}
	return false
}
