package detector

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

func detectDesktop(ctx context.Context, cfg *config.Config, noRegistry bool, snap *procSnapshot) TargetStatus {
	return detectDesktopOS(ctx, cfg, noRegistry, snap)
}

func detectIDE(ctx context.Context, cfg *config.Config, noRegistry bool, snap *procSnapshot) TargetStatus {
	return detectIDEOS(ctx, cfg, noRegistry, snap)
}

func detectCLI(ctx context.Context, cfg *config.Config, noRegistry bool, snap *procSnapshot, ideStatus TargetStatus) TargetStatus {
	return detectCLIOS(ctx, cfg, noRegistry, snap, ideStatus)
}

func resolveCLIVersion(exePath string) (string, string) {
	verJSON := filepath.Join(filepath.Dir(exePath), "agy.version.json")
	var warnNote string
	if v, err := readAgyVersionJSON(verJSON); err == nil && v != "" {
		return v, ""
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		warnNote = fmt.Sprintf("解析 CLI agy.version.json 版本失败 (%s): %v", verJSON, err)
	}
	if runtime.GOOS == "windows" {
		if v, err := extractPEVersion(exePath); err == nil && v != "" {
			return v, warnNote
		}
	}
	return "unknown", warnNote
}

func resolveOverrideExe(p, exeName string) string {
	if isRegularFile(p) {
		return p
	}
	if isDir(p) {
		return filepath.Join(p, exeName)
	}
	return p
}

func resolveUserHome() string {
	if runtime.GOOS != "windows" {
		if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
			return h
		}
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			return home
		}
		if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
			return up
		}
		return ""
	}
	if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
		return up
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return home
	}
	if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
		return h
	}
	return ""
}

func isSelfGeneratedCLIShim(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	clean := filepath.Clean(p)
	if home := resolveUserHome(); home != "" {
		shimPath := filepath.Clean(filepath.Join(home, ".agy-proxy", "bin", "agy"))
		if sameComparablePath(clean, shimPath) {
			return true
		}
		shimCmd := filepath.Clean(filepath.Join(home, ".agy-proxy", "bin", "agy.cmd"))
		if sameComparablePath(clean, shimCmd) {
			return true
		}
	}
	info, err := os.Stat(clean)
	if err != nil || info.IsDir() || info.Size() == 0 || info.Size() > 8192 {
		return false
	}
	f, err := os.Open(clean)
	if err != nil {
		return false
	}
	defer f.Close()
	var buf [512]byte
	n, _ := f.Read(buf[:])
	head := string(buf[:n])
	if strings.HasPrefix(head, "#!/") && strings.Contains(head, "NODE_USE_ENV_PROXY") && strings.Contains(head, "ALL_PROXY") {
		return true
	}
	return false
}

func filterExistingFiles(paths []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		clean := filepath.Clean(p)
		key := clean
		if runtime.GOOS == "windows" {
			key = strings.ToLower(clean)
		}
		if _, ok := seen[key]; ok {
			continue
		}
		if isRegularFile(clean) {
			seen[key] = struct{}{}
			out = append(out, clean)
		}
	}
	return out
}

var errScanLimitReached = errors.New("scan entry limit reached")

var shallowScanSkipDirs = map[string]struct{}{
	"_":                        {},
	"agy-proxy":                {},
	"profiles":                 {},
	"ide-data":                 {},
	"desktop-data":             {},
	"temp":                     {},
	"tmp":                      {},
	"cache":                    {},
	"caches":                   {},
	"crashdumps":               {},
	"d3dscache":                {},
	"packages":                 {},
	"microsoft":                {},
	"google":                   {},
	"mozilla":                  {},
	"adobe":                    {},
	"nvidia":                   {},
	"intel":                    {},
	"amd":                      {},
	"pip":                      {},
	"npm-cache":                {},
	"yarn":                     {},
	"pnpm":                     {},
	"node_modules":             {},
	".git":                     {},
	".hg":                      {},
	".svn":                     {},
	"go-build":                 {},
	"jetbrains":                {},
	"squirreltemp":             {},
	"elevateddiagnostics":      {},
	"connecteddevicesplatform": {},
	"toastnotificationmanager": {},
	"history":                  {},
	"temporary internet files": {},
	"resources":                {},
	"locales":                  {},
	"userdata":                 {},
	"extensions":               {},
}

type scannedExeMatch struct {
	path  string
	depth int
}

// scanDirForExe 在常见本地根目录下执行有界浅层只读目录扫描，用于兜底发现含空格/Unicode 的自定义安装目录。
// 跳过符号链接/junction、_ 更新暂存目录、agy-proxy/profiles 多开沙盒目录及常见高噪系统/缓存目录。
func scanDirForExe(ctx context.Context, roots []string, exeName string, maxDirDepth int, maxEntries int, allowHiddenCLIDots bool) []string {
	if maxDirDepth <= 0 {
		maxDirDepth = 4
	}
	if maxEntries <= 0 {
		maxEntries = 3000
	}

	var matches []scannedExeMatch
	for _, root := range dedupeStringsCaseFold(roots) {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		if !isDir(root) {
			continue
		}
		if info, err := os.Lstat(root); err != nil || info.Mode()&fs.ModeSymlink != 0 {
			continue
		}

		visited := 0
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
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
			if visited > maxEntries {
				return errScanLimitReached
			}

			rel, relErr := filepath.Rel(root, p)
			if relErr != nil || rel == "." {
				return nil
			}
			depth := strings.Count(filepath.ToSlash(rel), "/") + 1

			// 跳过符号链接 / Windows junction
			if d.Type()&fs.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}

			if d.IsDir() {
				if depth > maxDirDepth {
					return filepath.SkipDir
				}
				lowerName := strings.ToLower(d.Name())
				if _, skip := shallowScanSkipDirs[lowerName]; skip {
					return filepath.SkipDir
				}
				if depth == 1 && lowerName == "appdata" {
					return filepath.SkipDir
				}
				if strings.HasPrefix(lowerName, ".") {
					if !allowHiddenCLIDots || (lowerName != ".gemini" && lowerName != ".agy" && lowerName != ".antigravity") {
						return filepath.SkipDir
					}
				}
				return nil
			}

			if strings.EqualFold(d.Name(), exeName) {
				matches = append(matches, scannedExeMatch{
					path:  p,
					depth: depth,
				})
			}
			return nil
		})
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].depth != matches[j].depth {
			return matches[i].depth < matches[j].depth
		}
		return strings.ToLower(matches[i].path) < strings.ToLower(matches[j].path)
	})

	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, m.path)
	}
	return out
}
