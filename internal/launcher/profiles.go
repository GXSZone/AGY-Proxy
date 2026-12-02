package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/detector"
	"github.com/agy-proxy/agy-proxy/internal/proxy"
)

const (
	ProfilesFileName   = "profiles.json"
	ProfilesDirName    = "profiles"
	UpstreamModeGlobal = "global"
	UpstreamModeCustom = "custom"
)

var (
	ErrInvalidProfileID      = errors.New("invalid profile id: must match ^[a-zA-Z0-9_-]{1,64}$")
	ErrProfileExists         = errors.New("profile already exists")
	ErrProfileNotFound       = errors.New("profile not found")
	ErrProfileActive         = errors.New("profile is currently active")
	ErrInvalidUpstreamMode   = errors.New("invalid upstream_mode: must be global or custom")
	ErrMissingCustomUpstream = errors.New("custom_upstream is required when upstream_mode is custom")

	profileIDRegexp = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

	windowsReservedDeviceNames = map[string]bool{
		"CON": true, "PRN": true, "AUX": true, "NUL": true,
		"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
		"COM6": true, "COM7": true, "COM8": true, "COM9": true,
		"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
		"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
	}
)

// Profile 表示一实例一账号多开隔离配置（snake_case JSON 字段对齐 ProfileDTO）。
type Profile struct {
	ID                  string                 `json:"id"`
	Name                string                 `json:"name"`
	Note                string                 `json:"note"`
	UpstreamMode        string                 `json:"upstream_mode"`
	CustomUpstream      *config.UpstreamConfig `json:"custom_upstream,omitempty"`
	InheritGitSSH       bool                   `json:"inherit_git_ssh"`
	LocalizationEnabled bool                   `json:"localization_enabled"`
	CreatedAt           string                 `json:"created_at"`
	RootDir             string                 `json:"root_dir,omitempty"`
	ListenAddr          string                 `json:"listen_addr,omitempty"`
	AccountEmail        string                 `json:"account_email,omitempty"`
	AuthSource          string                 `json:"auth_source,omitempty"`
	HasCredentials      bool                   `json:"has_credentials,omitempty"`
	ScopeWarning        string                 `json:"scope_warning,omitempty"`
}

// ProfileDirs 定义单个 Profile 的强制隔离目录（覆盖 Windows 与 POSIX XDG_*）。
type ProfileDirs struct {
	Root        string
	Home        string
	Roaming     string
	Local       string
	Config      string
	Data        string
	Cache       string
	IDEData     string
	DesktopData string
}

type profilesFile struct {
	Profiles []Profile `json:"profiles"`
}

func ValidateProfileID(id string) error {
	if !profileIDRegexp.MatchString(id) {
		return fmt.Errorf("%w: %q", ErrInvalidProfileID, id)
	}
	if windowsReservedDeviceNames[strings.ToUpper(id)] {
		return fmt.Errorf("%w: reserved device name %q", ErrInvalidProfileID, id)
	}
	return nil
}

func ResolveProfileDirs(configDir, id string) (ProfileDirs, error) {
	if err := ValidateProfileID(id); err != nil {
		return ProfileDirs{}, err
	}
	if strings.TrimSpace(configDir) == "" {
		resolved, err := config.ResolveConfigDir()
		if err != nil {
			return ProfileDirs{}, err
		}
		configDir = resolved
	}
	root := filepath.Join(configDir, ProfilesDirName, id)
	return ProfileDirs{
		Root:        root,
		Home:        filepath.Join(root, "home"),
		Roaming:     filepath.Join(root, "roaming"),
		Local:       filepath.Join(root, "local"),
		Config:      filepath.Join(root, "config"),
		Data:        filepath.Join(root, "data"),
		Cache:       filepath.Join(root, "cache"),
		IDEData:     filepath.Join(root, "ide-data"),
		DesktopData: filepath.Join(root, "desktop-data"),
	}, nil
}

func EnsureProfileDirs(configDir, id string) (ProfileDirs, error) {
	dirs, err := ResolveProfileDirs(configDir, id)
	if err != nil {
		return ProfileDirs{}, err
	}
	for _, sub := range []string{dirs.Root, dirs.Home, dirs.Roaming, dirs.Local, dirs.Config, dirs.Data, dirs.Cache, dirs.IDEData, dirs.DesktopData} {
		if err := os.MkdirAll(sub, 0o700); err != nil {
			return ProfileDirs{}, fmt.Errorf("create profile dir %s: %w", sub, err)
		}
	}
	return dirs, nil
}

func (p *Profile) Clone() *Profile {
	if p == nil {
		return nil
	}
	cp := *p
	if p.CustomUpstream != nil {
		up := *p.CustomUpstream
		cp.CustomUpstream = &up
	}
	return &cp
}

func (p *Profile) Redacted() *Profile {
	if p == nil {
		return nil
	}
	cp := p.Clone()
	if cp.CustomUpstream != nil {
		cp.CustomUpstream.PasswordSet = cp.CustomUpstream.Password != "" || cp.CustomUpstream.PasswordSet
		cp.CustomUpstream.Password = ""
	}
	return cp
}

func ProfilesPath(configDir string) (string, error) {
	if strings.TrimSpace(configDir) == "" {
		resolved, err := config.ResolveConfigDir()
		if err != nil {
			return "", err
		}
		configDir = resolved
	}
	return filepath.Join(configDir, ProfilesFileName), nil
}

func normalizeAndValidateProfile(p *Profile, existing *Profile) error {
	if err := ValidateProfileID(p.ID); err != nil {
		return err
	}
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		p.Name = p.ID
	}
	mode := strings.ToLower(strings.TrimSpace(p.UpstreamMode))
	if mode == "" {
		mode = UpstreamModeGlobal
	}
	if mode != UpstreamModeGlobal && mode != UpstreamModeCustom {
		return fmt.Errorf("%w: %q", ErrInvalidUpstreamMode, p.UpstreamMode)
	}
	p.UpstreamMode = mode

	if p.UpstreamMode == UpstreamModeCustom {
		if p.CustomUpstream == nil || strings.TrimSpace(p.CustomUpstream.Type) == "" {
			return ErrMissingCustomUpstream
		}
		upCopy := *p.CustomUpstream
		if existing != nil && existing.CustomUpstream != nil &&
			strings.TrimSpace(existing.CustomUpstream.Type) != "" &&
			strings.TrimSpace(upCopy.Type) != "" &&
			strings.EqualFold(strings.TrimSpace(existing.CustomUpstream.Type), strings.TrimSpace(upCopy.Type)) &&
			strings.EqualFold(proxy.NormalizeHostForDial(existing.CustomUpstream.Host), proxy.NormalizeHostForDial(upCopy.Host)) &&
			upCopy.Password == "" && upCopy.PasswordSet {
			upCopy.Password = existing.CustomUpstream.Password
		} else if upCopy.Password == "" {
			upCopy.PasswordSet = false
		}
		if err := proxy.ValidateUpstream(&upCopy); err != nil {
			return fmt.Errorf("invalid custom_upstream: %w", err)
		}
		upCopy.PasswordSet = false
		p.CustomUpstream = &upCopy
	} else {
		p.CustomUpstream = nil
	}
	return nil
}

func loadProfilesLocked(filePath string) ([]Profile, error) {
	raw, err := readFileShared(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []Profile{}, nil
		}
		return nil, err
	}
	clean := stripUTF8BOM(raw)
	if len(strings.TrimSpace(string(clean))) == 0 {
		return []Profile{}, nil
	}
	var pf profilesFile
	if err := json.Unmarshal(clean, &pf); err != nil {
		// 兼容顶层直接为数组的情况
		var arr []Profile
		if arrErr := json.Unmarshal(clean, &arr); arrErr == nil {
			return arr, nil
		}
		return nil, fmt.Errorf("parse profiles.json: %w", err)
	}
	if pf.Profiles == nil {
		return []Profile{}, nil
	}
	return pf.Profiles, nil
}

func saveProfilesLocked(filePath string, list []Profile) error {
	toSave := make([]Profile, 0, len(list))
	for _, item := range list {
		cp := item.Clone()
		if cp.CustomUpstream != nil {
			cp.CustomUpstream.PasswordSet = false
		}
		toSave = append(toSave, *cp)
	}
	sort.Slice(toSave, func(i, j int) bool {
		return toSave[i].ID < toSave[j].ID
	})
	payload := profilesFile{Profiles: toSave}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(filePath, data, 0o600)
}

// ListProfiles 返回全部 Profile（包含完整内部配置；对外展示时请调用 Redacted()）。
func ListProfiles(configDir string) ([]Profile, error) {
	p, err := ProfilesPath(configDir)
	if err != nil {
		return nil, err
	}
	mu := lockForPath(p)
	mu.RLock()
	list, err := loadProfilesLocked(p)
	mu.RUnlock()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(p)
	rt, _ := LoadActiveRuntimeState(dir)
	for i := range list {
		if dirs, dErr := ResolveProfileDirs(dir, list[i].ID); dErr == nil {
			list[i].RootDir = dirs.Root
			tokPath := filepath.Join(dirs.Home, ".gemini", "jetski-standalone-oauth-token")
			if st, sErr := os.Stat(tokPath); sErr == nil && !st.IsDir() && st.Size() > 0 {
				list[i].HasCredentials = true
			}
		}
		if rt != nil && rt.ProfileListeners != nil {
			if addr, ok := lookupProfileListener(rt.ProfileListeners, list[i].ID); ok && addr != "" {
				list[i].ListenAddr = addr
			}
		}
	}
	return list, nil
}

// GetProfile 按 ID 获取单个未脱敏 Profile（大小写无关匹配防碰撞）。
func GetProfile(configDir, id string) (*Profile, error) {
	if err := ValidateProfileID(id); err != nil {
		return nil, err
	}
	list, err := ListProfiles(configDir)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if strings.EqualFold(list[i].ID, id) {
			return list[i].Clone(), nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrProfileNotFound, id)
}

// CreateProfile 创建新 Profile 及 5 个隔离目录。
func CreateProfile(configDir string, input Profile) (*Profile, error) {
	p, err := ProfilesPath(configDir)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(p)
	if err := normalizeAndValidateProfile(&input, nil); err != nil {
		return nil, err
	}

	mu := lockForPath(p)
	mu.Lock()
	defer mu.Unlock()

	list, err := loadProfilesLocked(p)
	if err != nil {
		return nil, err
	}
	for _, existing := range list {
		if strings.EqualFold(existing.ID, input.ID) {
			return nil, fmt.Errorf("%w: %s", ErrProfileExists, input.ID)
		}
	}

	dirs, err := EnsureProfileDirs(dir, input.ID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(input.CreatedAt) == "" {
		input.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	input.RootDir = dirs.Root

	list = append(list, input)
	if err := saveProfilesLocked(p, list); err != nil {
		return nil, err
	}
	return input.Clone(), nil
}

// UpdateProfile 更新已存在 Profile，保留未变更时的已存密码。
func UpdateProfile(configDir string, input Profile) (*Profile, error) {
	p, err := ProfilesPath(configDir)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(p)
	if err := ValidateProfileID(input.ID); err != nil {
		return nil, err
	}

	mu := lockForPath(p)
	mu.Lock()
	defer mu.Unlock()

	list, err := loadProfilesLocked(p)
	if err != nil {
		return nil, err
	}
	idx := -1
	for i := range list {
		if strings.EqualFold(list[i].ID, input.ID) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("%w: %s", ErrProfileNotFound, input.ID)
	}

	existing := list[idx].Clone()
	// 保持已存 ID 的规范大小写，防止在大小写不敏感文件系统上改写映射名
	input.ID = existing.ID
	if err := normalizeAndValidateProfile(&input, existing); err != nil {
		return nil, err
	}
	input.CreatedAt = existing.CreatedAt
	if strings.TrimSpace(input.CreatedAt) == "" {
		input.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	// 保护脱敏认证元数据不被常规编辑接口（如改名或切换代理模式）覆盖抹除
	input.AccountEmail = existing.AccountEmail
	input.AuthSource = existing.AuthSource
	input.HasCredentials = existing.HasCredentials
	input.ScopeWarning = existing.ScopeWarning

	dirs, err := EnsureProfileDirs(dir, input.ID)
	if err != nil {
		return nil, err
	}
	input.RootDir = dirs.Root
	list[idx] = input
	if err := saveProfilesLocked(p, list); err != nil {
		return nil, err
	}
	return input.Clone(), nil
}

// UpdateProfileAuthMeta 原子更新指定 Profile 的脱敏认证元数据（绝不存储任何 Token 明文）。
func UpdateProfileAuthMeta(configDir, id, accountEmail, authSource, scopeWarning string, hasCreds bool) (*Profile, error) {
	p, err := ProfilesPath(configDir)
	if err != nil {
		return nil, err
	}
	if err := ValidateProfileID(id); err != nil {
		return nil, err
	}
	dir := filepath.Dir(p)

	mu := lockForPath(p)
	mu.Lock()
	defer mu.Unlock()

	list, err := loadProfilesLocked(p)
	if err != nil {
		return nil, err
	}
	idx := -1
	for i := range list {
		if strings.EqualFold(list[i].ID, id) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("%w: %s", ErrProfileNotFound, id)
	}

	list[idx].AccountEmail = strings.TrimSpace(accountEmail)
	list[idx].AuthSource = strings.TrimSpace(authSource)
	list[idx].ScopeWarning = strings.TrimSpace(scopeWarning)
	list[idx].HasCredentials = hasCreds

	dirs, dErr := EnsureProfileDirs(dir, list[idx].ID)
	if dErr == nil {
		list[idx].RootDir = dirs.Root
	}
	if err := saveProfilesLocked(p, list); err != nil {
		return nil, err
	}
	return list[idx].Clone(), nil
}

// ProfileRuntimeStatus 描述单个 Profile 在三端目标上的运行态与代表性 PID。
type ProfileRuntimeStatus struct {
	RunningCount   int
	ActiveTargets  []string
	DesktopRunning bool
	DesktopPID     int
	IDERunning     bool
	IDEPID         int
	CLIRunning     bool
	CLIPID         int
}

// ClassifyProfilesRuntime 按严格路径边界（命令行）与只读进程环境变量（兼容 CLI）精确归属运行中进程。
func ClassifyProfilesRuntime(configDir string, profiles []Profile, targets []detector.TargetStatus) map[string]ProfileRuntimeStatus {
	out := make(map[string]ProfileRuntimeStatus, len(profiles))
	if len(profiles) == 0 || len(targets) == 0 {
		return out
	}

	type profMatcher struct {
		id       string
		rootFold string
		ideFold  string
		deskFold string
		rootPref string
	}
	sep := string(filepath.Separator)
	matchers := make([]profMatcher, 0, len(profiles))
	for _, p := range profiles {
		dirs, err := ResolveProfileDirs(configDir, p.ID)
		if err != nil {
			continue
		}
		rf := strings.ReplaceAll(strings.ToLower(filepath.Clean(dirs.Root)), "/", sep)
		matchers = append(matchers, profMatcher{
			id:       p.ID,
			rootFold: rf,
			ideFold:  strings.ReplaceAll(strings.ToLower(filepath.Clean(dirs.IDEData)), "/", sep),
			deskFold: strings.ReplaceAll(strings.ToLower(filepath.Clean(dirs.DesktopData)), "/", sep),
			rootPref: rf + sep,
		})
	}
	if len(matchers) == 0 {
		return out
	}

	// 每个 PID 最多只读取一次进程环境变量，避免 N×M 重复读取
	envCache := make(map[int]map[string]string)
	getEnv := func(pid int) map[string]string {
		if e, ok := envCache[pid]; ok {
			return e
		}
		e, _ := readProcessEnvReadOnly(pid)
		envCache[pid] = e
		return e
	}

	activeSets := make(map[string]map[string]bool, len(profiles))
	for _, t := range targets {
		for _, proc := range t.Processes {
			matchedID := ""
			for _, m := range matchers {
				if matchesProfileCommandLine(proc.CommandLine, m.rootFold, m.ideFold, m.deskFold) {
					matchedID = m.id
					break
				}
			}
			if matchedID == "" {
				if env := getEnv(proc.PID); len(env) > 0 {
					for _, m := range matchers {
						if envMatchesProfileRoot(env, m.rootFold, m.rootPref) {
							matchedID = m.id
							break
						}
					}
				}
			}
			if matchedID == "" {
				continue
			}

			st := out[matchedID]
			st.RunningCount++
			if activeSets[matchedID] == nil {
				activeSets[matchedID] = make(map[string]bool)
			}
			activeSets[matchedID][string(t.ID)] = true

			switch t.ID {
			case detector.TargetDesktop:
				st.DesktopRunning = true
				if st.DesktopPID == 0 || proc.Role == "main" {
					st.DesktopPID = proc.PID
				}
			case detector.TargetIDE:
				st.IDERunning = true
				if st.IDEPID == 0 || proc.Role == "main" {
					st.IDEPID = proc.PID
				}
			case detector.TargetCLI:
				st.CLIRunning = true
				if st.CLIPID == 0 || proc.Role == "main" {
					st.CLIPID = proc.PID
				}
			}
			out[matchedID] = st
		}
	}

	for id, set := range activeSets {
		st := out[id]
		for tid := range set {
			st.ActiveTargets = append(st.ActiveTargets, tid)
		}
		sort.Strings(st.ActiveTargets)
		out[id] = st
	}
	return out
}

func envMatchesProfileRoot(env map[string]string, rootFold, rootPrefix string) bool {
	sep := string(filepath.Separator)
	for _, envKey := range []string{"USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"} {
		val := strings.TrimSpace(env[envKey])
		if val == "" {
			continue
		}
		cleaned := strings.ReplaceAll(strings.ToLower(filepath.Clean(val)), "/", sep)
		if cleaned == rootFold || strings.HasPrefix(cleaned, rootPrefix) {
			return true
		}
	}
	return false
}

// ProfileActiveOptions 控制 IsProfileActive / DeleteProfile 的目标探测隔离策略。
type ProfileActiveOptions struct {
	NoRegistry bool
}

// IsProfileActive 检查当前是否有正在运行的进程绑定到指定 Profile 的隔离目录或环境变量。
func IsProfileActive(ctx context.Context, configDir, id string, opts ...ProfileActiveOptions) (bool, error) {
	noRegistry := false
	for _, opt := range opts {
		if opt.NoRegistry {
			noRegistry = true
		}
	}
	dirs, err := ResolveProfileDirs(configDir, id)
	if err != nil {
		return false, err
	}
	cfgRoot := strings.TrimSpace(configDir)
	if cfgRoot == "" {
		if p, pErr := ProfilesPath(configDir); pErr == nil {
			cfgRoot = filepath.Dir(p)
		}
	}
	var cfg *config.Config
	if cfgRoot != "" {
		if loaded, lErr := config.Load(filepath.Join(cfgRoot, config.ConfigFileName)); lErr == nil {
			cfg = loaded
		}
	}
	targets, err := detector.DetectAll(ctx, cfg, detector.DetectOptions{NoRegistry: noRegistry})
	if err != nil {
		return false, err
	}

	sep := string(filepath.Separator)
	rootFold := strings.ReplaceAll(strings.ToLower(filepath.Clean(dirs.Root)), "/", sep)
	ideDataFold := strings.ReplaceAll(strings.ToLower(filepath.Clean(dirs.IDEData)), "/", sep)
	deskDataFold := strings.ReplaceAll(strings.ToLower(filepath.Clean(dirs.DesktopData)), "/", sep)
	rootPrefix := rootFold + sep

	for _, t := range targets {
		for _, proc := range t.Processes {
			if matchesProfileCommandLine(proc.CommandLine, rootFold, ideDataFold, deskDataFold) {
				return true, nil
			}
			if env, ok := readProcessEnvReadOnly(proc.PID); ok {
				if envMatchesProfileRoot(env, rootFold, rootPrefix) {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func matchesProfileCommandLine(cmdLine, rootFold, ideDataFold, deskDataFold string) bool {
	if strings.TrimSpace(cmdLine) == "" {
		return false
	}
	sep := string(filepath.Separator)
	cmdNorm := strings.ReplaceAll(strings.ToLower(cmdLine), "/", sep)
	rootNorm := strings.ReplaceAll(strings.ToLower(rootFold), "/", sep)
	ideNorm := strings.ReplaceAll(strings.ToLower(ideDataFold), "/", sep)
	deskNorm := strings.ReplaceAll(strings.ToLower(deskDataFold), "/", sep)
	rootPrefix := rootNorm + sep

	return containsPrefixWithBoundary(cmdNorm, rootPrefix) ||
		containsPathWithBoundary(cmdNorm, rootNorm) ||
		containsPathWithBoundary(cmdNorm, ideNorm) ||
		containsPathWithBoundary(cmdNorm, deskNorm)
}

func containsPrefixWithBoundary(cmdNorm, prefix string) bool {
	if prefix == "" || cmdNorm == "" {
		return false
	}
	start := 0
	for start <= len(cmdNorm)-len(prefix) {
		idx := strings.Index(cmdNorm[start:], prefix)
		if idx < 0 {
			break
		}
		absIdx := start + idx
		if absIdx == 0 || isCmdLinePreBoundary(cmdNorm[absIdx-1]) {
			return true
		}
		start = absIdx + 1
	}
	return false
}

func containsPathWithBoundary(cmdLow, target string) bool {
	if target == "" || cmdLow == "" {
		return false
	}
	sep := string(filepath.Separator)
	cmdNorm := strings.ReplaceAll(strings.ToLower(cmdLow), "/", sep)
	targetNorm := strings.ReplaceAll(strings.ToLower(target), "/", sep)

	candidates := []string{targetNorm}
	slashTarget := strings.ToLower(filepath.ToSlash(target))
	if slashTarget != targetNorm {
		candidates = append(candidates, slashTarget)
	}
	for _, needle := range candidates {
		start := 0
		for start <= len(cmdNorm)-len(needle) {
			idx := strings.Index(cmdNorm[start:], needle)
			if idx < 0 {
				break
			}
			absIdx := start + idx
			end := absIdx + len(needle)
			prevOK := absIdx == 0 || isCmdLinePreBoundary(cmdNorm[absIdx-1])
			nextOK := end == len(cmdNorm) || isCmdLinePostBoundary(cmdNorm[end])
			if prevOK && nextOK {
				return true
			}
			start = absIdx + 1
		}
	}
	return false
}

func isCmdLinePreBoundary(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', '=', '"', '\'':
		return true
	}
	return false
}

func isCmdLinePostBoundary(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', '"', '\'', '\\', '/':
		return true
	}
	return false
}

// DeleteProfile 在持锁保护下确认存在性与非活跃状态后，先更新 profiles.json 再清理隔离目录（绝不触碰宿主机 .gemini）。
func DeleteProfile(ctx context.Context, configDir, id string, opts ...ProfileActiveOptions) error {
	p, err := ProfilesPath(configDir)
	if err != nil {
		return err
	}
	if err := ValidateProfileID(id); err != nil {
		return err
	}
	dir := filepath.Dir(p)

	mu := lockForPath(p)
	mu.Lock()
	defer mu.Unlock()

	list, err := loadProfilesLocked(p)
	if err != nil {
		return err
	}
	idx := -1
	for i := range list {
		if strings.EqualFold(list[i].ID, id) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("%w: %s", ErrProfileNotFound, id)
	}

	targetID := list[idx].ID
	dirs, err := ResolveProfileDirs(dir, targetID)
	if err != nil {
		return err
	}

	active, actErr := IsProfileActive(ctx, dir, targetID, opts...)
	if actErr != nil {
		return actErr
	}
	if active {
		return fmt.Errorf("%w: %s", ErrProfileActive, targetID)
	}

	next := make([]Profile, 0, len(list)-1)
	next = append(next, list[:idx]...)
	next = append(next, list[idx+1:]...)
	if err := saveProfilesLocked(p, next); err != nil {
		return err
	}
	if err := os.RemoveAll(dirs.Root); err != nil {
		_ = saveProfilesLocked(p, list)
		return fmt.Errorf("remove profile dir %s: %w", dirs.Root, err)
	}
	return nil
}
