package detector

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// MacOSPSCommEntry 保存 ps -ax -o pid=,ppid=,comm= 的解析结果。
type MacOSPSCommEntry struct {
	PPID int
	Comm string
}

var darwinEnvKeyPattern = regexp.MustCompile(`(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=`)

// ParseMacOSPSComm 解析 `ps -ax -o pid=,ppid=,comm=` 的输出（comm 在行尾，安全兼容含空格 .app 路径）。
func ParseMacOSPSComm(r io.Reader) (map[int]MacOSPSCommEntry, error) {
	out := make(map[int]MacOSPSCommEntry)
	if r == nil {
		return out, nil
	}
	scanner := bufio.NewScanner(io.LimitReader(r, 8*1024*1024))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		pidStr, rest, ok := cutFirstField(line)
		if !ok {
			continue
		}
		pid, err := strconv.Atoi(pidStr)
		if err != nil || pid <= 0 {
			continue
		}
		ppidStr, comm, ok := cutFirstField(rest)
		if !ok {
			continue
		}
		ppid, err := strconv.Atoi(ppidStr)
		if err != nil || ppid < 0 {
			continue
		}
		comm = strings.TrimSpace(comm)
		if comm == "" {
			continue
		}
		out[pid] = MacOSPSCommEntry{
			PPID: ppid,
			Comm: comm,
		}
	}
	return out, scanner.Err()
}

// ParseMacOSPSArgs 解析 `ps -ax -o pid=,args=` 的输出。
func ParseMacOSPSArgs(r io.Reader) (map[int]string, error) {
	out := make(map[int]string)
	if r == nil {
		return out, nil
	}
	scanner := bufio.NewScanner(io.LimitReader(r, 8*1024*1024))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		pidStr, args, ok := cutFirstField(line)
		if !ok {
			continue
		}
		pid, err := strconv.Atoi(pidStr)
		if err != nil || pid <= 0 {
			continue
		}
		out[pid] = strings.TrimSpace(args)
	}
	return out, scanner.Err()
}

func cutFirstField(s string) (string, string, bool) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", "", false
	}
	idx := strings.IndexAny(s, " \t")
	if idx < 0 {
		return s, "", false
	}
	return s[:idx], strings.TrimLeft(s[idx:], " \t"), true
}

// ParseMacOSPSEnviron 解析 `ps eww -p <pid> -o command=` 输出，提取环境变量；
// 若受 SIP/权限限制无法获取任何环境变量，返回 vmDenied=true 以防止误报未走代理。
func ParseMacOSPSEnviron(data []byte, expectedCmd string) (env map[string]string, cmdLine string, vmDenied bool) {
	raw := strings.TrimSpace(string(data))
	if raw == "" {
		return nil, strings.TrimSpace(expectedCmd), true
	}

	// 若未去除表头，跳过 COMMAND 首行
	if lines := strings.Split(raw, "\n"); len(lines) > 1 {
		first := strings.TrimSpace(lines[0])
		if strings.EqualFold(first, "COMMAND") || strings.HasPrefix(strings.ToUpper(first), "PID ") {
			raw = strings.TrimSpace(strings.Join(lines[1:], " "))
		} else {
			raw = strings.TrimSpace(strings.Join(lines, " "))
		}
	}
	if raw == "" {
		return nil, strings.TrimSpace(expectedCmd), true
	}

	// 当 expectedCmd 非空且 ps eww 输出以其开头时，先剥离命令行前缀，仅解析后续环境变量尾段，
	// 防止命令行中自带的 KEY=VAL 参数绕过 SIP 拒绝判定并污染 env。
	targetSegment, cmdPrefix, stripped := stripExpectedCmdPrefix(raw, expectedCmd)
	if stripped && targetSegment == "" {
		return nil, cmdPrefix, true
	}

	rawMatches := darwinEnvKeyPattern.FindAllStringSubmatchIndex(targetSegment, -1)
	validMatches := make([][]int, 0, len(rawMatches))
	for _, m := range rawMatches {
		rawKey := targetSegment[m[2]:m[3]]
		if isValidDarwinEnvKey(rawKey) {
			validMatches = append(validMatches, m)
		}
	}
	if len(validMatches) == 0 {
		if stripped {
			return nil, raw, true
		}
		return nil, raw, true
	}

	env = make(map[string]string, len(validMatches))
	firstEnvStart := validMatches[0][0]
	for i, m := range validMatches {
		key := strings.ToUpper(targetSegment[m[2]:m[3]])
		valStart := m[1]
		valEnd := len(targetSegment)
		if i+1 < len(validMatches) {
			valEnd = validMatches[i+1][0]
		}
		val := strings.TrimRight(targetSegment[valStart:valEnd], " \t\r\n")
		if key != "" {
			env[key] = val
		}
	}

	var cmdPart string
	if stripped {
		extra := strings.TrimSpace(targetSegment[:firstEnvStart])
		if extra != "" {
			cmdPart = strings.TrimSpace(cmdPrefix + " " + extra)
		} else {
			cmdPart = cmdPrefix
		}
	} else {
		cmdPart = strings.TrimSpace(targetSegment[:firstEnvStart])
		if cmdPart == "" {
			cmdPart = strings.TrimSpace(expectedCmd)
		}
	}
	if len(env) == 0 {
		return nil, cmdPart, true
	}
	return env, cmdPart, false
}

func stripExpectedCmdPrefix(raw, expectedCmd string) (tail string, cmdOut string, matched bool) {
	trimmedExp := strings.TrimSpace(expectedCmd)
	if trimmedExp == "" {
		return raw, "", false
	}
	if raw == trimmedExp {
		return "", trimmedExp, true
	}
	if strings.HasPrefix(raw, trimmedExp) && len(raw) > len(trimmedExp) {
		next := raw[len(trimmedExp)]
		if next == ' ' || next == '\t' || next == '\r' || next == '\n' {
			return strings.TrimSpace(raw[len(trimmedExp):]), trimmedExp, true
		}
	}
	if strings.Join(strings.Fields(raw), " ") == strings.Join(strings.Fields(trimmedExp), " ") {
		return "", trimmedExp, true
	}
	return raw, trimmedExp, false
}

func isValidDarwinEnvKey(key string) bool {
	if key == "" {
		return false
	}
	switch key {
	case "http_proxy", "https_proxy", "all_proxy", "no_proxy",
		"user", "home", "path", "shell", "tmpdir", "lang", "lc_all":
		return true
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c >= 'A' && c <= 'Z' {
			continue
		}
		if c == '_' {
			continue
		}
		if i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return true
}

// BuildMacOSProcSnapshot 基于 macOS ps 输出与按需环境探针构建进程快照。
func BuildMacOSProcSnapshot(
	commR io.Reader,
	argsR io.Reader,
	readEnv func(pid int, cmd string) (map[string]string, string, bool),
) (*procSnapshot, []string, error) {
	comms, err := ParseMacOSPSComm(commR)
	if err != nil {
		return nil, nil, err
	}
	argsMap, err := ParseMacOSPSArgs(argsR)
	if err != nil {
		return nil, nil, err
	}

	list := make([]rawProc, 0, len(comms))
	for pid, c := range comms {
		args := argsMap[pid]
		exePath := ""
		if strings.HasPrefix(c.Comm, "/") {
			exePath = c.Comm
		}
		name := path.Base(strings.ReplaceAll(c.Comm, "\\", "/"))
		rp := rawProc{
			PID:         pid,
			PPID:        c.PPID,
			Name:        name,
			ExePath:     exePath,
			CommandLine: args,
		}
		if readEnv != nil && isMacOSCandidateProcess(name, args) {
			env, cmdLine, denied := readEnv(pid, args)
			if env != nil {
				rp.Env = env
			}
			if cmdLine != "" {
				rp.CommandLine = cmdLine
			}
			rp.VMReadDenied = denied
		}
		list = append(list, rp)
	}

	return buildProcSnapshot(list), nil, nil
}

func isMacOSCandidateProcess(name, cmdLine string) bool {
	combined := strings.ToLower(name + " " + cmdLine)
	for _, kw := range []string{
		"antigravity",
		"agy",
		"language_server",
		"localharness",
		"electron",
		"node",
		"sidecar_sdk",
	} {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

// ParseProcStat 纯 Go 解析 Linux /proc/<pid>/stat，正确处理含空格与括号的 comm，提取 pid/comm/ppid/starttime。
func ParseProcStat(data []byte) (pid int, comm string, ppid int, startTime int64, err error) {
	s := strings.TrimSpace(string(data))
	lparen := strings.IndexByte(s, '(')
	rparen := strings.LastIndexByte(s, ')')
	if lparen <= 0 || rparen <= lparen {
		return 0, "", 0, 0, errors.New("invalid /proc stat format")
	}
	pid, err = strconv.Atoi(strings.TrimSpace(s[:lparen]))
	if err != nil || pid <= 0 {
		return 0, "", 0, 0, errors.New("invalid pid in /proc stat")
	}
	comm = s[lparen+1 : rparen]

	rest := strings.Fields(s[rparen+1:])
	// rest[0]=state (字段3), rest[1]=ppid (字段4), ..., rest[19]=starttime (字段22)
	if len(rest) <= 19 {
		return 0, "", 0, 0, errors.New("truncated /proc stat fields")
	}
	ppid, err = strconv.Atoi(rest[1])
	if err != nil || ppid < 0 {
		return 0, "", 0, 0, errors.New("invalid ppid in /proc stat")
	}
	startTime, err = strconv.ParseInt(rest[19], 10, 64)
	if err != nil {
		return 0, "", 0, 0, errors.New("invalid starttime in /proc stat")
	}
	return pid, comm, ppid, startTime, nil
}

// ParseProcCmdline 解析 Linux /proc/<pid>/cmdline（以 NUL 分隔参数）。
func ParseProcCmdline(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	parts := bytes.Split(data, []byte{0})
	args := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		s := string(p)
		if strings.ContainsAny(s, " \t") && !(strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`)) {
			s = `"` + s + `"`
		}
		args = append(args, s)
	}
	return strings.Join(args, " ")
}

// ParseProcEnviron 解析 Linux /proc/<pid>/environ（以 NUL 分隔 KEY=VAL）。
func ParseProcEnviron(data []byte) map[string]string {
	if len(data) == 0 {
		return nil
	}
	env := make(map[string]string)
	for _, item := range bytes.Split(data, []byte{0}) {
		if len(item) == 0 {
			continue
		}
		eq := bytes.IndexByte(item, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToUpper(string(item[:eq]))
		val := string(item[eq+1:])
		env[key] = val
	}
	if len(env) == 0 {
		return nil
	}
	return env
}

// BuildProcSnapshotFromFS 纯 Go 从 fs.FS（如 os.DirFS("/proc") 或测试用 fstest.MapFS）构建进程快照。
func BuildProcSnapshotFromFS(ctx context.Context, procFS fs.FS, readExe func(pid string) string) (*procSnapshot, []string, error) {
	if procFS == nil {
		return buildProcSnapshot(nil), nil, nil
	}
	entries, err := fs.ReadDir(procFS, ".")
	if err != nil {
		return nil, nil, err
	}

	var list []rawProc
	for _, entry := range entries {
		if ctx != nil && ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if !entry.IsDir() {
			continue
		}
		pidName := entry.Name()
		if !isAllDigits(pidName) {
			continue
		}

		statBytes, statErr := fs.ReadFile(procFS, pidName+"/stat")
		if statErr != nil {
			continue
		}
		pid, comm, ppid, startTime, parseErr := ParseProcStat(statBytes)
		if parseErr != nil {
			continue
		}

		var cmdLine string
		if cmdBytes, cmdErr := fs.ReadFile(procFS, pidName+"/cmdline"); cmdErr == nil {
			cmdLine = ParseProcCmdline(cmdBytes)
		}

		exePath := ""
		if readExe != nil {
			exePath = strings.TrimSpace(readExe(pidName))
		}
		name := comm
		if exePath != "" {
			name = path.Base(strings.ReplaceAll(exePath, "\\", "/"))
		}

		var envMap map[string]string
		vmDenied := false
		if envBytes, envErr := fs.ReadFile(procFS, pidName+"/environ"); envErr == nil {
			envMap = ParseProcEnviron(envBytes)
		} else if errors.Is(envErr, fs.ErrPermission) || os.IsPermission(envErr) {
			vmDenied = true
		}

		list = append(list, rawProc{
			PID:          pid,
			PPID:         ppid,
			Name:         name,
			ExePath:      exePath,
			CommandLine:  cmdLine,
			Env:          envMap,
			CreationTime: startTime,
			VMReadDenied: vmDenied,
		})
	}

	return buildProcSnapshot(list), nil, nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
