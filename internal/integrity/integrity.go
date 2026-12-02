package integrity

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/detector"
)

const (
	emptyFileSHA256      = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	streamBufferBytes    = 64 * 1024
	maxDedicatedCLIFiles = 512
)

var (
	// ErrTargetNotInstalled 表示目标程序未安装，无法采集或比对完整性基线。
	ErrTargetNotInstalled = errors.New("target is not installed")
	// ErrNilSnapshot 表示传入的基线快照为 nil。
	ErrNilSnapshot = errors.New("baseline snapshot is nil")
	// ErrRootDirMismatch 表示当前目标根目录与基线快照根目录不一致。
	ErrRootDirMismatch = errors.New("target root directory does not match baseline snapshot")
)

// FileHashEntry 记录单个文件的只读 SHA-256 哈希与分类属性。
type FileHashEntry struct {
	RelPath      string `json:"rel_path"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
	IsCoreBinary bool   `json:"is_core_binary"`
	IsThirdParty bool   `json:"is_third_party,omitempty"`
	ReadError    string `json:"read_error,omitempty"`
}

// Snapshot 表示某个目标安装目录的只读 SHA-256 基线快照。
type Snapshot struct {
	TargetID       detector.TargetID `json:"target_id"`
	RootDir        string            `json:"root_dir"`
	CapturedAt     time.Time         `json:"captured_at"`
	TotalFiles     int               `json:"total_files"`
	TotalBytes     int64             `json:"total_bytes"`
	DurationMs     int64             `json:"duration_ms"`
	Entries        []FileHashEntry   `json:"entries"`
	SkippedEntries []string          `json:"skipped_entries,omitempty"`
	Warnings       []string          `json:"warnings,omitempty"`
}

// DiffReport 描述前后两次快照对比后的完整性校验报告。
type DiffReport struct {
	TargetID           detector.TargetID `json:"target_id"`
	RootDir            string            `json:"root_dir"`
	CheckedAt          time.Time         `json:"checked_at"`
	IntactInstallDir   bool              `json:"intact_install_dir"`
	IntactCoreBinaries bool              `json:"intact_core_binaries"`
	Modified           []string          `json:"modified"`
	Added              []string          `json:"added"`
	Removed            []string          `json:"removed"`
	CoreModified       []string          `json:"core_modified,omitempty"`
	CoreAdded          []string          `json:"core_added,omitempty"`
	CoreRemoved        []string          `json:"core_removed,omitempty"`
	ThirdPartyModified []string          `json:"third_party_modified,omitempty"`
	ThirdPartyAdded    []string          `json:"third_party_added,omitempty"`
	ThirdPartyRemoved  []string          `json:"third_party_removed,omitempty"`
	Warnings           []string          `json:"warnings,omitempty"`
}

// BaselineBundle 保存一组已安装目标的聚合基线快照。
type BaselineBundle struct {
	CapturedAt time.Time   `json:"captured_at"`
	Snapshots  []*Snapshot `json:"snapshots"`
}

// VerifyAllReport 保存批量完整性校验的聚合结果。
type VerifyAllReport struct {
	CheckedAt     time.Time     `json:"checked_at"`
	AllIntact     bool          `json:"all_intact"`
	AllCoreIntact bool          `json:"all_core_intact"`
	Reports       []*DiffReport `json:"reports"`
}

type fileWorkItem struct {
	absPath      string
	relSlash     string
	size         int64
	isCoreBinary bool
	isThirdParty bool
}

// CaptureSnapshot 对单个已安装目标执行纯只读并发流式 SHA-256 快照采集。
func CaptureSnapshot(target detector.TargetStatus) (*Snapshot, error) {
	return CaptureSnapshotContext(context.Background(), target)
}

// CaptureSnapshotContext 支持上下文取消地采集目标目录只读 SHA-256 快照。
func CaptureSnapshotContext(ctx context.Context, target detector.TargetStatus) (*Snapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !target.Installed {
		return nil, fmt.Errorf("%w: %s", ErrTargetNotInstalled, target.ID)
	}

	rootDir := strings.TrimSpace(target.InstallDir)
	if rootDir == "" && strings.TrimSpace(target.ExecutablePath) != "" {
		rootDir = filepath.Dir(target.ExecutablePath)
	}
	if rootDir == "" {
		return nil, fmt.Errorf("%w: empty install directory for %s", ErrTargetNotInstalled, target.ID)
	}
	rootDir = normalizeIntegrityRootDir(target.ID, filepath.Clean(rootDir))

	rootInfo, err := os.Stat(rootDir)
	if err != nil {
		return nil, fmt.Errorf("stat install dir %q: %w", rootDir, err)
	}
	if !rootInfo.IsDir() {
		return nil, fmt.Errorf("install path %q is not a directory", rootDir)
	}

	start := time.Now()
	snap := &Snapshot{
		TargetID:   target.ID,
		RootDir:    rootDir,
		CapturedAt: start.UTC(),
		Entries:    []FileHashEntry{},
	}

	var items []fileWorkItem

	if target.ID == detector.TargetCLI && !isDedicatedCLIDir(rootDir) {
		snap.Warnings = append(snap.Warnings, "CLI 位于共享目录，仅对 agy 相关文件采样")
		items, snap.SkippedEntries = collectFocusedCLIItems(rootDir, target.ExecutablePath)
	} else {
		if target.ID == detector.TargetIDE {
			stagedDir := filepath.Join(rootDir, "_")
			if info, statErr := os.Stat(stagedDir); statErr == nil && info.IsDir() {
				snap.Warnings = append(snap.Warnings, fmt.Sprintf("检测到更新暂存目录 _: %s（主快照锚定于 %s）", stagedDir, rootDir))
			}
			if len(target.ExtraPaths) > 0 {
				snap.Warnings = append(snap.Warnings, fmt.Sprintf("目标存在 %d 个附加路径，主快照锚定于当前根目录 %s", len(target.ExtraPaths), rootDir))
			}
		}

		walkErr := filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, wErr error) error {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			rel, relErr := filepath.Rel(rootDir, p)
			if relErr != nil {
				rel = p
			}
			relSlash := filepath.ToSlash(rel)

			if wErr != nil {
				if relSlash != "." {
					snap.Entries = append(snap.Entries, FileHashEntry{
						RelPath:      relSlash,
						IsCoreBinary: isCoreBinary(relSlash),
						IsThirdParty: isThirdPartyArtifact(relSlash),
						ReadError:    wErr.Error(),
					})
				}
				return nil
			}
			if relSlash == "." {
				return nil
			}

			mode := d.Type()
			if mode&os.ModeSymlink != 0 || (mode&os.ModeIrregular != 0 && isReparsePointOS(p)) {
				snap.SkippedEntries = append(snap.SkippedEntries, "symlink_or_junction: "+relSlash)
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if mode&(os.ModeDevice|os.ModeNamedPipe|os.ModeSocket|os.ModeCharDevice|os.ModeIrregular) != 0 {
				snap.SkippedEntries = append(snap.SkippedEntries, "special_file: "+relSlash)
				return nil
			}
			if d.IsDir() {
				return nil
			}

			info, infoErr := d.Info()
			if infoErr != nil {
				snap.Entries = append(snap.Entries, FileHashEntry{
					RelPath:      relSlash,
					IsCoreBinary: isCoreBinary(relSlash),
					IsThirdParty: isThirdPartyArtifact(relSlash),
					ReadError:    infoErr.Error(),
				})
				return nil
			}

			items = append(items, fileWorkItem{
				absPath:      p,
				relSlash:     relSlash,
				size:         info.Size(),
				isCoreBinary: isCoreBinary(relSlash),
				isThirdParty: isThirdPartyArtifact(relSlash),
			})
			return nil
		})
		if walkErr != nil {
			return nil, walkErr
		}
	}

	hashedEntries, totalBytes, err := hashItemsConcurrently(ctx, items)
	if err != nil {
		return nil, err
	}
	snap.Entries = append(snap.Entries, hashedEntries...)
	sort.Slice(snap.Entries, func(i, j int) bool {
		li := strings.ToLower(snap.Entries[i].RelPath)
		lj := strings.ToLower(snap.Entries[j].RelPath)
		if li != lj {
			return li < lj
		}
		return snap.Entries[i].RelPath < snap.Entries[j].RelPath
	})

	snap.TotalFiles = len(snap.Entries)
	snap.TotalBytes = totalBytes
	snap.DurationMs = time.Since(start).Milliseconds()
	return snap, nil
}

func hashItemsConcurrently(ctx context.Context, items []fileWorkItem) ([]FileHashEntry, int64, error) {
	if len(items) == 0 {
		return nil, 0, nil
	}

	workers := min(max(runtime.GOMAXPROCS(0), 2), 8)
	if workers > len(items) {
		workers = len(items)
	}

	jobs := make(chan fileWorkItem)
	out := make([]FileHashEntry, len(items))
	var outMu sync.Mutex
	var outIdx int
	var totalBytes int64
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, streamBufferBytes)
			h := sha256.New()
			var sum [sha256.Size]byte

			for {
				select {
				case <-ctx.Done():
					return
				case item, ok := <-jobs:
					if !ok {
						return
					}
					entry := hashSingleFile(item, h, buf, &sum)
					outMu.Lock()
					out[outIdx] = entry
					outIdx++
					if entry.ReadError == "" {
						totalBytes += entry.Size
					}
					outMu.Unlock()
				}
			}
		}()
	}

sendLoop:
	for _, item := range items {
		select {
		case <-ctx.Done():
			break sendLoop
		case jobs <- item:
		}
	}
	close(jobs)
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	return out[:outIdx], totalBytes, nil
}

func hashSingleFile(item fileWorkItem, h hash.Hash, buf []byte, sum *[sha256.Size]byte) FileHashEntry {
	entry := FileHashEntry{
		RelPath:      item.relSlash,
		Size:         item.size,
		IsCoreBinary: item.isCoreBinary,
		IsThirdParty: item.isThirdParty,
	}

	f, err := openReadOnlyOS(item.absPath)
	if err != nil {
		entry.ReadError = err.Error()
		return entry
	}
	defer f.Close()

	if item.size == 0 {
		entry.SHA256 = emptyFileSHA256
		return entry
	}

	h.Reset()
	var totalRead int64
	var magicBuf [8]byte
	magicLen := 0
	for {
		nr, rErr := f.Read(buf)
		if nr > 0 {
			if magicLen < len(magicBuf) {
				cp := min(nr, len(magicBuf)-magicLen)
				copy(magicBuf[magicLen:], buf[:cp])
				magicLen += cp
			}
			if _, wErr := h.Write(buf[:nr]); wErr != nil {
				entry.ReadError = wErr.Error()
				return entry
			}
			totalRead += int64(nr)
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			entry.ReadError = rErr.Error()
			return entry
		}
	}
	if !entry.IsCoreBinary && !item.isThirdParty && !isKnownNonBinaryExt(item.relSlash) && hasNativeBinaryMagic(magicBuf[:magicLen]) {
		entry.IsCoreBinary = true
	}
	entry.Size = totalRead
	entry.SHA256 = hex.EncodeToString(h.Sum(sum[:0]))
	return entry
}

// VerifyAgainst 采集当前目标快照并与基线快照对比，验证本体与核心二进制是否保持零修改。
func VerifyAgainst(before *Snapshot, target detector.TargetStatus) (*DiffReport, error) {
	return VerifyAgainstContext(context.Background(), before, target)
}

// VerifyAgainstContext 支持上下文取消地执行完整性对比验证。
func VerifyAgainstContext(ctx context.Context, before *Snapshot, target detector.TargetStatus) (*DiffReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if before == nil {
		return nil, ErrNilSnapshot
	}

	after, err := CaptureSnapshotContext(ctx, target)
	if err != nil {
		return nil, err
	}

	if !sameIntegrityRoot(before.RootDir, after.RootDir) {
		return nil, fmt.Errorf("%w: baseline=%q current=%q", ErrRootDirMismatch, before.RootDir, after.RootDir)
	}

	return diffSnapshots(before, after), nil
}

func sameIntegrityRoot(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func snapshotMapKey(relPath string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(relPath)
	}
	return relPath
}

func diffSnapshots(before, after *Snapshot) *DiffReport {
	report := &DiffReport{
		TargetID:  before.TargetID,
		RootDir:   after.RootDir,
		CheckedAt: time.Now().UTC(),
		Modified:  []string{},
		Added:     []string{},
		Removed:   []string{},
	}
	report.Warnings = append(report.Warnings, after.Warnings...)

	beforeMap := make(map[string]FileHashEntry, len(before.Entries))
	for _, e := range before.Entries {
		beforeMap[snapshotMapKey(e.RelPath)] = e
	}
	afterMap := make(map[string]FileHashEntry, len(after.Entries))
	for _, e := range after.Entries {
		afterMap[snapshotMapKey(e.RelPath)] = e
	}

	hasAnyReadErr := false
	hasCoreReadErr := false

	for key, b := range beforeMap {
		if b.ReadError != "" {
			hasAnyReadErr = true
			if b.IsCoreBinary {
				hasCoreReadErr = true
			}
		}

		a, exists := afterMap[key]
		if !exists {
			report.Removed = append(report.Removed, b.RelPath)
			if b.IsCoreBinary {
				report.CoreRemoved = append(report.CoreRemoved, b.RelPath)
			}
			if b.IsThirdParty {
				report.ThirdPartyRemoved = append(report.ThirdPartyRemoved, b.RelPath)
			}
			continue
		}

		if a.ReadError != "" {
			hasAnyReadErr = true
			if a.IsCoreBinary || b.IsCoreBinary {
				hasCoreReadErr = true
			}
		}

		changed := b.SHA256 != a.SHA256 || b.Size != a.Size || b.ReadError != "" || a.ReadError != ""
		if changed {
			report.Modified = append(report.Modified, a.RelPath)
			if b.IsCoreBinary || a.IsCoreBinary {
				report.CoreModified = append(report.CoreModified, a.RelPath)
			}
			if b.IsThirdParty || a.IsThirdParty {
				report.ThirdPartyModified = append(report.ThirdPartyModified, a.RelPath)
			}
		}
	}

	for key, a := range afterMap {
		if _, exists := beforeMap[key]; exists {
			continue
		}
		if a.ReadError != "" {
			hasAnyReadErr = true
			if a.IsCoreBinary || isCoreBinaryExt(a.RelPath) {
				hasCoreReadErr = true
			}
		}
		report.Added = append(report.Added, a.RelPath)
		// 即使新增文件匹配第三方劫持文件名（如新放的 version.dll / dbghelp.dll），
		// 向安装目录新植入可自动加载的二进制必须令 IntactCoreBinaries = false。
		if a.IsCoreBinary || isCoreBinaryExt(a.RelPath) {
			report.CoreAdded = append(report.CoreAdded, a.RelPath)
		}
		if a.IsThirdParty {
			report.ThirdPartyAdded = append(report.ThirdPartyAdded, a.RelPath)
		}
	}

	sortCaseInsensitive(report.Modified)
	sortCaseInsensitive(report.Added)
	sortCaseInsensitive(report.Removed)
	sortCaseInsensitive(report.CoreModified)
	sortCaseInsensitive(report.CoreAdded)
	sortCaseInsensitive(report.CoreRemoved)
	sortCaseInsensitive(report.ThirdPartyModified)
	sortCaseInsensitive(report.ThirdPartyAdded)
	sortCaseInsensitive(report.ThirdPartyRemoved)

	report.IntactInstallDir = len(report.Modified) == 0 && len(report.Added) == 0 && len(report.Removed) == 0 && !hasAnyReadErr
	report.IntactCoreBinaries = len(report.CoreModified) == 0 && len(report.CoreAdded) == 0 && len(report.CoreRemoved) == 0 && !hasCoreReadErr

	tpCount := len(report.ThirdPartyModified) + len(report.ThirdPartyAdded) + len(report.ThirdPartyRemoved)
	totalDiff := len(report.Modified) + len(report.Added) + len(report.Removed)
	if !report.IntactInstallDir && report.IntactCoreBinaries && tpCount > 0 && tpCount == totalDiff {
		report.Warnings = append(report.Warnings, "仅检测到既有第三方注入残留变动，建议移除旧版劫持文件后复测")
	}

	return report
}

// CaptureAll 对所有已安装目标采集聚合基线快照。
func CaptureAll(ctx context.Context, targets []detector.TargetStatus) (*BaselineBundle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	bundle := &BaselineBundle{
		CapturedAt: time.Now().UTC(),
		Snapshots:  []*Snapshot{},
	}
	for _, t := range targets {
		if !t.Installed {
			continue
		}
		snap, err := CaptureSnapshotContext(ctx, t)
		if err != nil {
			return nil, err
		}
		bundle.Snapshots = append(bundle.Snapshots, snap)
	}
	if len(bundle.Snapshots) == 0 {
		return nil, fmt.Errorf("%w: no installed targets found", ErrTargetNotInstalled)
	}
	return bundle, nil
}

// VerifyAll 按基线逐一核验当前所有目标的完整性状态。
func VerifyAll(ctx context.Context, before *BaselineBundle, targets []detector.TargetStatus) (*VerifyAllReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if before == nil || len(before.Snapshots) == 0 {
		return nil, ErrNilSnapshot
	}

	targetByID := make(map[detector.TargetID]detector.TargetStatus, len(targets))
	for _, t := range targets {
		targetByID[t.ID] = t
	}

	out := &VerifyAllReport{
		CheckedAt: time.Now().UTC(),
		Reports:   make([]*DiffReport, 0, len(before.Snapshots)),
	}

	for _, snap := range before.Snapshots {
		if snap == nil {
			continue
		}
		cur, ok := targetByID[snap.TargetID]
		if !ok || !cur.Installed {
			out.Reports = append(out.Reports, &DiffReport{
				TargetID:           snap.TargetID,
				RootDir:            snap.RootDir,
				CheckedAt:          time.Now().UTC(),
				IntactInstallDir:   false,
				IntactCoreBinaries: false,
				Modified:           []string{},
				Added:              []string{},
				Removed:            []string{},
				Warnings:           []string{"目标当前未安装或不可见，无法验证完整性基线"},
			})
			continue
		}

		rep, err := VerifyAgainstContext(ctx, snap, cur)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
			out.Reports = append(out.Reports, &DiffReport{
				TargetID:           snap.TargetID,
				RootDir:            cur.InstallDir,
				CheckedAt:          time.Now().UTC(),
				IntactInstallDir:   false,
				IntactCoreBinaries: false,
				Modified:           []string{},
				Added:              []string{},
				Removed:            []string{},
				Warnings:           []string{err.Error()},
			})
			continue
		}
		out.Reports = append(out.Reports, rep)
	}

	if len(out.Reports) > 0 {
		out.AllIntact = true
		out.AllCoreIntact = true
		for _, r := range out.Reports {
			if !r.IntactInstallDir {
				out.AllIntact = false
			}
			if !r.IntactCoreBinaries {
				out.AllCoreIntact = false
			}
		}
	}

	return out, nil
}

func normalizeIntegrityRootDir(targetID detector.TargetID, cleanRoot string) string {
	if targetID != detector.TargetDesktop && targetID != detector.TargetIDE {
		return cleanRoot
	}
	cur := cleanRoot
	for {
		base := strings.ToLower(filepath.Base(cur))
		if strings.HasSuffix(base, ".app") {
			if cur != cleanRoot {
				rel, err := filepath.Rel(cur, cleanRoot)
				if err == nil {
					slash := strings.ToLower(filepath.ToSlash(rel))
					if slash == "contents" || strings.HasPrefix(slash, "contents/") {
						return cur
					}
				}
			}
			return cleanRoot
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return cleanRoot
}

func isThirdPartyArtifact(relSlash string) bool {
	lower := strings.ToLower(strings.TrimPrefix(relSlash, "./"))
	switch {
	case lower == "version.dll",
		lower == "dbghelp.dll",
		lower == "config.json",
		strings.HasPrefix(lower, "config.json.bak"),
		lower == "antigravity-proxy.vsix",
		strings.HasPrefix(lower, "resources/app.asar.bak"),
		strings.HasPrefix(lower, "contents/resources/app.asar.bak"),
		lower == "logs/load-notify-success.marker",
		lower == "logs/ide-extension-prompt.marker",
		lower == "logs/update-notify.marker",
		strings.HasPrefix(lower, "logs/proxy-") && strings.HasSuffix(lower, ".log"):
		return true
	default:
		return false
	}
}

func isCoreBinaryExt(relSlash string) bool {
	lower := strings.ToLower(relSlash)
	switch strings.ToLower(path.Ext(lower)) {
	case ".exe", ".dll", ".node", ".sys", ".dylib", ".so":
		return true
	}
	return hasVersionedSOSuffix(lower)
}

func hasVersionedSOSuffix(lower string) bool {
	base := path.Base(lower)
	idx := strings.Index(base, ".so.")
	if idx <= 0 {
		return false
	}
	suffix := base[idx+4:]
	if suffix == "" {
		return false
	}
	if suffix[0] < '0' || suffix[0] > '9' || suffix[len(suffix)-1] < '0' || suffix[len(suffix)-1] > '9' {
		return false
	}
	prevDot := false
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if c >= '0' && c <= '9' {
			prevDot = false
			continue
		}
		if c == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			continue
		}
		return false
	}
	return true
}

func isKnownNonBinaryExt(relSlash string) bool {
	switch strings.ToLower(path.Ext(relSlash)) {
	case ".asar",
		".json", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts",
		".css", ".scss", ".less", ".html", ".htm", ".svg",
		".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
		".woff", ".woff2", ".ttf", ".otf", ".eot",
		".txt", ".md", ".yml", ".yaml", ".toml", ".xml", ".plist",
		".pak", ".dat", ".icns", ".map", ".lock", ".bak",
		".csv", ".ini", ".cfg", ".conf", ".log", ".wasm",
		".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd",
		".py", ".rb", ".php", ".java", ".class", ".jar",
		".zip", ".gz", ".tar", ".xz", ".7z":
		return true
	default:
		return false
	}
}

func hasNativeBinaryMagic(header []byte) bool {
	if len(header) < 4 {
		return false
	}
	// ELF: 0x7F 'E' 'L' 'F'
	if header[0] == 0x7F && header[1] == 'E' && header[2] == 'L' && header[3] == 'F' {
		return true
	}
	be := binary.BigEndian.Uint32(header[:4])
	switch be {
	case 0xFEEDFACE, 0xCEFAEDFE, 0xFEEDFACF, 0xCFFAEDFE:
		return true
	case 0xCAFEBABE:
		if len(header) < 8 {
			return false
		}
		nfat := binary.BigEndian.Uint32(header[4:8])
		return nfat > 0 && nfat <= 20
	case 0xBEBAFECA:
		if len(header) < 8 {
			return false
		}
		nfat := binary.LittleEndian.Uint32(header[4:8])
		return nfat > 0 && nfat <= 20
	}
	return false
}

func isCoreBinary(relSlash string) bool {
	if isThirdPartyArtifact(relSlash) {
		return false
	}
	return isCoreBinaryExt(relSlash)
}

func isDedicatedCLIDir(rootDir string) bool {
	clean := filepath.Clean(rootDir)
	lowerSlash := strings.TrimRight(strings.ToLower(filepath.ToSlash(clean)), "/")
	base := strings.ToLower(filepath.Base(clean))

	// 仅精确匹配已知系统/用户共享目录根或精确尾部路径，严禁使用全路径子串匹配（如 "/desktop"）。
	if base == "desktop" || base == "downloads" || base == "system32" || base == "syswow64" {
		return false
	}

	exactShared := make([]string, 0, 10)
	if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
		exactShared = append(exactShared,
			filepath.Join(up, "Desktop"),
			filepath.Join(up, "Downloads"),
			filepath.Join(up, "Documents"),
		)
	}
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" {
		exactShared = append(exactShared,
			filepath.Join(home, "Desktop"),
			filepath.Join(home, "Downloads"),
			filepath.Join(home, "Documents"),
		)
	}
	for _, envName := range []string{"SystemRoot", "WINDIR"} {
		if wr := strings.TrimSpace(os.Getenv(envName)); wr != "" {
			exactShared = append(exactShared,
				wr,
				filepath.Join(wr, "System32"),
				filepath.Join(wr, "SysWOW64"),
			)
		}
	}
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		exactShared = append(exactShared, filepath.Join(appData, "npm"))
	}
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		exactShared = append(exactShared, filepath.Join(localAppData, "Microsoft", "WindowsApps"))
	}
	for _, s := range exactShared {
		norm := strings.TrimRight(strings.ToLower(filepath.ToSlash(filepath.Clean(s))), "/")
		if norm != "" && lowerSlash == norm {
			return false
		}
	}

	sharedSuffixes := []string{
		"/windows",
		"/windows/system32",
		"/windows/syswow64",
		"/scoop/shims",
		"/chocolatey/bin",
		"/appdata/roaming/npm",
		"/microsoft/windowsapps",
		"/usr/bin",
		"/usr/local/bin",
		"/usr/local/sbin",
		"/usr/sbin",
		"/sbin",
		"/opt/homebrew/bin",
		"/.local/bin",
	}
	for _, suffix := range sharedSuffixes {
		if strings.HasSuffix(lowerSlash, suffix) {
			return false
		}
	}
	if lowerSlash == "/bin" {
		return false
	}

	parentBase := strings.ToLower(filepath.Base(filepath.Dir(clean)))
	if strings.Contains(base, "agy") || strings.Contains(base, "antigravity") ||
		strings.Contains(parentBase, ".gemini") || strings.Contains(parentBase, "agy") || strings.Contains(parentBase, "antigravity") {
		entries, err := os.ReadDir(clean)
		if err == nil && len(entries) <= maxDedicatedCLIFiles {
			return true
		}
	}

	entries, err := os.ReadDir(clean)
	if err != nil {
		return false
	}
	return len(entries) <= 16
}

func isFocusedCLISensitiveFile(lowerName, lowerExeName string) bool {
	switch {
	case lowerName == lowerExeName,
		lowerName == "agy.version.json",
		lowerName == ".agy-install.lock",
		strings.HasPrefix(lowerName, ".agy-install.lock.bak"),
		lowerName == "version.dll",
		lowerName == "dbghelp.dll",
		lowerName == "winmm.dll",
		lowerName == "winhttp.dll",
		lowerName == "ws2_32.dll",
		lowerName == "config.json",
		strings.HasPrefix(lowerName, "config.json.bak"),
		lowerName == "antigravity-proxy.vsix":
		return true
	default:
		return false
	}
}

func collectFocusedCLIItems(rootDir, executablePath string) ([]fileWorkItem, []string) {
	var items []fileWorkItem
	var skipped []string

	exeName := "agy"
	if runtime.GOOS == "windows" {
		exeName = "agy.exe"
	}
	if strings.TrimSpace(executablePath) != "" {
		exeName = filepath.Base(executablePath)
	}
	lowerExeName := strings.ToLower(exeName)

	var candidates []string
	if entries, err := os.ReadDir(rootDir); err == nil {
		for _, e := range entries {
			if isFocusedCLISensitiveFile(strings.ToLower(e.Name()), lowerExeName) {
				candidates = append(candidates, e.Name())
			}
		}
	} else {
		candidates = []string{
			exeName,
			"agy.version.json",
			".agy-install.lock",
			"version.dll",
			"dbghelp.dll",
			"winmm.dll",
			"winhttp.dll",
			"ws2_32.dll",
			"config.json",
			"antigravity-proxy.vsix",
		}
	}

	seen := make(map[string]struct{}, len(candidates))
	for _, name := range candidates {
		lower := strings.ToLower(name)
		if _, ok := seen[lower]; ok {
			continue
		}
		seen[lower] = struct{}{}

		full := filepath.Join(rootDir, name)
		linfo, err := os.Lstat(full)
		if err != nil {
			continue
		}
		if linfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || isReparsePointOS(full) {
			skipped = append(skipped, "symlink_or_junction: "+name)
			continue
		}
		if linfo.IsDir() {
			continue
		}
		items = append(items, fileWorkItem{
			absPath:      full,
			relSlash:     name,
			size:         linfo.Size(),
			isCoreBinary: isCoreBinary(name),
			isThirdParty: isThirdPartyArtifact(name),
		})
	}
	return items, skipped
}

func sortCaseInsensitive(items []string) {
	sort.Slice(items, func(i, j int) bool {
		li := strings.ToLower(items[i])
		lj := strings.ToLower(items[j])
		if li != lj {
			return li < lj
		}
		return items[i] < items[j]
	})
}
