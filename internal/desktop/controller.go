package desktop

import (
	"context"
	"time"
)

// TabIndex 对应顶部主导航 4 个 Tab。
type TabIndex int

const (
	TabOverview TabIndex = iota // 01 总览
	TabProfiles                 // 02 账号多开 / 02B 添加账号
	TabI18n                     // 03 汉化
	TabSettings                 // 04 设置
)

// AuthMode 对应 02B 右侧 3 种添加账号模式。
type AuthMode int

const (
	AuthModeOAuth AuthMode = iota // 0: OAuth 授权
	AuthModeLocal                 // 1: 本机导入
	AuthModeToken                 // 2: Token / JSON
)

// Snapshot 聚合桌面 UI 渲染所需的全部只读脱敏视图状态（绝不含任何明文凭据或密码）。
type Snapshot struct {
	GatewayRunning   bool
	ListenAddr       string
	UpstreamSummary  string // 例如 "HTTP · 127.0.0.1:<port>" 或 "未配置上游"
	UpstreamType     string // "", "http", "socks5"
	UpstreamHost     string
	UpstreamPort     int
	UpstreamHasAuth  bool
	LatencyMs        int64  // <0 表示未测或不可达
	HealthStatus     string // "healthy" | "degraded" | "error" | "idle"
	TrafficBytes     int64
	IntegrityIntact  bool
	IntegrityChecked bool
	IntegritySummary string
	MemoryMB         float64

	Targets           []TargetDTO
	Profiles          []ProfileDTO
	I18n              I18nStatusDTO
	DiscoveredProxies []UpstreamCandidateDTO
	RecentLogs        []ConnLogDTO

	AutoStart       bool
	CloseToTray     bool
	ConfigDir       string
	TargetOverrides map[string]string
}

type TargetDTO struct {
	ID           string // "antigravity" | "antigravity_ide" | "agy"
	DisplayName  string
	Installed    bool
	InstallDir   string
	ExePath      string
	Running      bool
	MainPID      int
	RunningCount int
	I18nEnabled  bool
	ProxyReady   bool
}

type ProfileDTO struct {
	ID                    string
	Name                  string
	Note                  string
	AccountEmail          string // 仅脱敏邮箱展示，绝不含 Token
	AuthSource            string // "", "oauth", "local_import", "token_import"
	HasCredentials        bool
	ScopeWarning          string
	UpstreamMode          string // "global" | "custom"
	CustomUpstreamHost    string
	CustomUpstreamPort    int
	CustomUpstreamType    string
	CustomUpstreamUser    string
	CustomUpstreamPassSet bool
	InheritGitSSH         bool
	LocalizationEnabled   bool
	ListenAddr            string
	RunningCount          int
	DesktopRunning        bool
	DesktopPID            int
	IDERunning            bool
	IDEPID                int
	CLIRunning            bool
	CLIPID                int
}

// ProfileUpdateRequest 封装编辑账号档案的完整参数（不含已存明文密码回传）。
type ProfileUpdateRequest struct {
	ProfileID           string
	Name                string
	Note                string
	UpstreamMode        string // "global" | "custom"
	CustomType          string
	CustomHost          string
	CustomPort          int
	CustomUser          string
	CustomPass          string
	ClearPassword       bool
	InheritGitSSH       bool
	LocalizationEnabled bool
}

type I18nStatusDTO struct {
	AllEnabled bool
	DesktopOn  bool
	IDEOn      bool
	CLIOn      bool
	Boundaries []BoundaryDTO
}

type BoundaryDTO struct {
	TargetName string
	Level      string
	Mechanism  string
	IntactNote string
}

type UpstreamCandidateDTO struct {
	Name      string
	Type      string
	Host      string
	Port      int
	LatencyMs int64
	Reachable bool
	Active    bool
}

type ConnLogDTO struct {
	Time       time.Time
	TargetHost string
	Protocol   string
	Status     string
	Bytes      int64
}

type OAuthPrepareResult struct {
	FlowID      string
	AuthURL     string
	RedirectURI string
}

type OAuthStatusResult struct {
	Status  string // "pending" | "completed" | "failed" | "canceled"
	Error   string
	Profile *ProfileDTO
}

type LocalSourceDTO struct {
	SourceID     string // "file_jetski" | "file_cli" | "sys_cred"
	Label        string
	Available    bool
	AccountEmail string // 只读脱敏预览
	Warning      string
}

type TokenImportRequest struct {
	TargetProfileID string
	AccountName     string
	RawInput        string // 支持 1//... 或 JSON；后端严格拒绝 ---- 批号格式
	UpstreamMode    string // "global" | "custom"
	CustomType      string
	CustomHost      string
	CustomPort      int
	VerifyOnline    bool
}

type TokenImportResult struct {
	ImportedCount int
	Warnings      []string
	Profiles      []ProfileDTO
}

// HostHooks 由宿主（如 tray_mygo.go）注入，负责原生窗口动作与跨线程安全重绘。
type HostHooks struct {
	Minimize      func()
	Hide          func()
	ShowMain      func(tab TabIndex)
	Quit          func()
	InvalidateAll func()
}

// Controller 定义 internal/desktop 与后端核心引擎的唯一正交解耦边界（MIT 独立公理）。
type Controller interface {
	LoadSnapshot(ctx context.Context) (Snapshot, error)

	// 01 总览 & 05 托盘
	ToggleGateway(ctx context.Context) (running bool, err error)
	RunDiagnostics(ctx context.Context, scanUpstreams bool) (Snapshot, error)

	// 02 账号多开
	LaunchTarget(ctx context.Context, profileID string, targetID string) error
	LaunchAllForProfile(ctx context.Context, profileID string) error
	StopTargetPID(ctx context.Context, pid int) error
	UpdateProfile(ctx context.Context, profileID, newName, mode, uType, host string, port int) error
	SaveProfileEdit(ctx context.Context, req ProfileUpdateRequest) error
	UpdateProfileUpstream(ctx context.Context, profileID, mode, uType, host string, port int) error
	RenameProfile(ctx context.Context, profileID, newName string) error
	DeleteProfile(ctx context.Context, profileID string) error

	// 02B 添加账号（OAuth / 本机导入 / Token-JSON）
	PrepareOAuth(ctx context.Context, accountName, upstreamMode, uType, host string, port int) (OAuthPrepareResult, error)
	PrepareOAuthForTarget(ctx context.Context, targetProfileID, accountName, upstreamMode, uType, host string, port int) (OAuthPrepareResult, error)
	PollOAuthStatus(ctx context.Context, flowID string) (OAuthStatusResult, error)
	SubmitOAuthCallback(ctx context.Context, flowID, callbackURL string) (ProfileDTO, error)
	CancelOAuth(ctx context.Context, flowID string) error
	ListLocalSources(ctx context.Context) ([]LocalSourceDTO, error)
	ImportLocalSource(ctx context.Context, sourceID, accountName, upstreamMode, uType, host string, port int) (ProfileDTO, error)
	ImportLocalSourceForTarget(ctx context.Context, targetProfileID, sourceID, accountName, upstreamMode, uType, host string, port int) (ProfileDTO, error)
	ImportTokensOrJSON(ctx context.Context, req TokenImportRequest) (TokenImportResult, error)

	// 03 汉化
	SetAllLocalization(ctx context.Context, enable bool) error
	SetTargetLocalization(ctx context.Context, targetID string, enable bool) error

	// 04 设置 & 高级抽屉（含日志 & SHA-256 校验）
	SetAutoStart(ctx context.Context, enable bool) error
	SetCloseToTray(ctx context.Context, closeToTray bool) error
	SaveUpstreamManual(ctx context.Context, uType, host string, port int) error
	SaveTargetOverride(ctx context.Context, targetID, exePath string) error
	ResetConfig(ctx context.Context) error
	RepairEnvironment(ctx context.Context) (string, error)
	CaptureIntegrityBaseline(ctx context.Context) (string, error)
	VerifyIntegrity(ctx context.Context) (string, error)
}
