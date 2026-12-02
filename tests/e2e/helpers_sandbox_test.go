//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type SandboxOptions struct {
	WithDesktop             bool
	WithIDE                 bool
	WithCLI                 bool
	WithNonTarget           bool
	WithIDEStaging          bool
	WithThirdPartyArtifacts bool
	WithNodeInDesktop       bool

	DesktopRelDir string // 相对 LocalAppData 的自定义路径，默认 "Programs/antigravity"
	IDERelDir     string // 相对 LocalAppData 的自定义路径，默认 "Programs/Antigravity IDE"
	CLIRelDir     string // 相对 UserProfile 的自定义路径，默认 ".gemini/bin"

	CLIViaExtraPathOnly bool // 将 agy.exe 放至独立目录并仅通过 PATH 暴露

	DesktopVersion    string // 默认 "1.2.0"
	IDEVersion        string // 默认 "2.8.0"
	IDEStagingVersion string // 默认 "2.9.0"
	CLIVersion        string // 默认 "1.5.20"
}

type Sandbox struct {
	Root          string
	ConfigDir     string
	LocalAppData  string
	AppData       string
	UserProfile   string
	ExtraBinDir   string
	ShimDir       string
	TmpDir        string
	DesktopDir    string
	DesktopExe    string
	LangSrvExe    string
	NodeExe       string
	DesktopAsar   string
	IDEDir        string
	IDEExe        string
	IDECmd        string
	IDEStagingDir string
	IDEBuiltInExt string
	CLIDir        string
	CLIExe        string
	CLIVersionLog string
	NonTargetExe  string
	ExtraPathDirs []string
}

func NewFullSandbox(t *testing.T) *Sandbox {
	t.Helper()
	return NewSandbox(t, SandboxOptions{
		WithDesktop:   true,
		WithIDE:       true,
		WithCLI:       true,
		WithNonTarget: true,
	})
}

func NewEmptySandbox(t *testing.T) *Sandbox {
	t.Helper()
	return NewSandbox(t, SandboxOptions{})
}

func NewSandbox(t *testing.T, opts SandboxOptions) *Sandbox {
	t.Helper()

	root := t.TempDir()
	sb := &Sandbox{
		Root:         root,
		ConfigDir:    filepath.Join(root, "cfg"),
		LocalAppData: filepath.Join(root, "localappdata"),
		AppData:      filepath.Join(root, "appdata"),
		UserProfile:  filepath.Join(root, "home"),
		ExtraBinDir:  filepath.Join(root, "extra_bin"),
		ShimDir:      filepath.Join(root, "shim_bin"),
		TmpDir:       filepath.Join(root, "tmp"),
	}

	for _, dir := range []string{
		sb.ConfigDir,
		sb.LocalAppData,
		sb.AppData,
		sb.UserProfile,
		sb.ExtraBinDir,
		sb.ShimDir,
		sb.TmpDir,
	} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	if opts.DesktopVersion == "" {
		opts.DesktopVersion = "1.2.0"
	}
	if opts.IDEVersion == "" {
		opts.IDEVersion = "2.8.0"
	}
	if opts.IDEStagingVersion == "" {
		opts.IDEStagingVersion = "2.9.0"
	}
	if opts.CLIVersion == "" {
		opts.CLIVersion = "1.5.20"
	}

	if opts.WithDesktop {
		rel := opts.DesktopRelDir
		if rel == "" {
			rel = filepath.Join("Programs", "antigravity")
		}
		sb.DesktopDir = filepath.Join(sb.LocalAppData, rel)
		sb.DesktopExe = filepath.Join(sb.DesktopDir, "Antigravity.exe")
		sb.LangSrvExe = filepath.Join(sb.DesktopDir, "resources", "bin", "language_server.exe")
		sb.DesktopAsar = filepath.Join(sb.DesktopDir, "resources", "app.asar")

		copyStubWithTag(t, sb.DesktopExe, "desktop-main-"+opts.DesktopVersion)
		copyStubWithTag(t, sb.LangSrvExe, "desktop-ls-"+opts.DesktopVersion)
		writeSandboxFile(t, sb.DesktopAsar, []byte("MOCK_ELECTRON_ASAR_ARCHIVE_V1_"+opts.DesktopVersion))
		writeSandboxJSON(t, filepath.Join(sb.DesktopDir, "resources", "app", "package.json"), map[string]any{
			"name":    "antigravity",
			"version": opts.DesktopVersion,
		})
		if opts.WithNodeInDesktop {
			sb.NodeExe = filepath.Join(sb.DesktopDir, "resources", "bin", "node.exe")
			copyStubWithTag(t, sb.NodeExe, "desktop-node-"+opts.DesktopVersion)
		}
		if opts.WithThirdPartyArtifacts {
			writeSandboxFile(t, filepath.Join(sb.DesktopDir, "version.dll"), []byte("MZ_MOCK_VERSION_DLL"))
			writeSandboxJSON(t, filepath.Join(sb.DesktopDir, "config.json"), map[string]any{"proxy": "127.0.0.1:7890"})
		}
	}

	if opts.WithIDE {
		rel := opts.IDERelDir
		if rel == "" {
			rel = filepath.Join("Programs", "Antigravity IDE")
		}
		sb.IDEDir = filepath.Join(sb.LocalAppData, rel)
		sb.IDEExe = filepath.Join(sb.IDEDir, "Antigravity IDE.exe")
		sb.IDECmd = filepath.Join(sb.IDEDir, "bin", "antigravity-ide.cmd")
		sb.IDEBuiltInExt = filepath.Join(sb.IDEDir, "resources", "app", "extensions", "agy")

		copyStubWithTag(t, sb.IDEExe, "ide-main-"+opts.IDEVersion)
		writeSandboxFile(t, sb.IDECmd, []byte("@echo off\r\n\"%~dp0..\\Antigravity IDE.exe\" %*\r\n"))
		writeSandboxJSON(t, filepath.Join(sb.IDEDir, "resources", "app", "product.json"), map[string]any{
			"nameShort": "Antigravity IDE",
			"version":   opts.IDEVersion,
		})
		writeSandboxJSON(t, filepath.Join(sb.IDEBuiltInExt, "package.json"), map[string]any{
			"name":    "google.google-antigravity",
			"version": "1.0.0",
		})
		if opts.WithIDEStaging {
			sb.IDEStagingDir = filepath.Join(sb.IDEDir, "_")
			writeSandboxJSON(t, filepath.Join(sb.IDEStagingDir, "resources", "app", "product.json"), map[string]any{
				"nameShort": "Antigravity IDE",
				"version":   opts.IDEStagingVersion,
			})
			copyStubWithTag(t, filepath.Join(sb.IDEStagingDir, "Antigravity IDE.exe"), "ide-staging-"+opts.IDEStagingVersion)
		}
		if opts.WithThirdPartyArtifacts {
			writeSandboxFile(t, filepath.Join(sb.IDEDir, "version.dll"), []byte("MZ_MOCK_IDE_VERSION_DLL"))
			writeSandboxJSON(t, filepath.Join(sb.IDEDir, "config.json"), map[string]any{"proxy": "127.0.0.1:7890"})
			writeSandboxFile(t, filepath.Join(sb.IDEDir, "antigravity-proxy.vsix"), []byte("PK_MOCK_VSIX"))
		}
	}

	if opts.WithCLI {
		if opts.CLIViaExtraPathOnly {
			sb.CLIDir = filepath.Join(root, "portable_cli")
			sb.ExtraPathDirs = append(sb.ExtraPathDirs, sb.CLIDir)
		} else {
			rel := opts.CLIRelDir
			if rel == "" {
				rel = filepath.Join(".gemini", "bin")
			}
			sb.CLIDir = filepath.Join(sb.UserProfile, rel)
		}
		sb.CLIExe = filepath.Join(sb.CLIDir, "agy.exe")
		sb.CLIVersionLog = filepath.Join(sb.CLIDir, "agy.version.json")

		copyStubWithTag(t, sb.CLIExe, "cli-agy-"+opts.CLIVersion)
		writeSandboxJSON(t, sb.CLIVersionLog, map[string]any{
			"version": opts.CLIVersion,
		})
	}

	if opts.WithNonTarget {
		sb.NonTargetExe = filepath.Join(sb.ExtraBinDir, "non_target.exe")
		copyStubWithTag(t, sb.NonTargetExe, "non-target")
	}

	return sb
}

func (sb *Sandbox) Env(overrides ...string) []string {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	sysDrive := os.Getenv("SystemDrive")
	if sysDrive == "" {
		sysDrive = `C:`
	}
	comSpec := os.Getenv("COMSPEC")
	if comSpec == "" {
		comSpec = filepath.Join(sysRoot, "System32", "cmd.exe")
	}
	pathExt := os.Getenv("PATHEXT")
	if pathExt == "" {
		pathExt = ".COM;.EXE;.BAT;.CMD"
	}

	pathParts := make([]string, 0, len(sb.ExtraPathDirs)+4)
	pathParts = append(pathParts, sb.ExtraPathDirs...)
	pathParts = append(pathParts,
		filepath.Join(sysRoot, "System32"),
		sysRoot,
		filepath.Join(sysRoot, "System32", "Wbem"),
	)

	env := []string{
		"SystemRoot=" + sysRoot,
		"WINDIR=" + sysRoot,
		"SystemDrive=" + sysDrive,
		"COMSPEC=" + comSpec,
		"PATHEXT=" + pathExt,
		"OS=Windows_NT",
		"AGY_PROXY_NO_REGISTRY=1",
		"AGY_PROXY_CONFIG_DIR=" + sb.ConfigDir,
		"LOCALAPPDATA=" + sb.LocalAppData,
		"APPDATA=" + sb.AppData,
		"USERPROFILE=" + sb.UserProfile,
		"HOME=" + sb.UserProfile,
		"TEMP=" + sb.TmpDir,
		"TMP=" + sb.TmpDir,
		"PATH=" + strings.Join(pathParts, ";"),
	}

	if val := os.Getenv("PROCESSOR_ARCHITECTURE"); val != "" {
		env = append(env, "PROCESSOR_ARCHITECTURE="+val)
	}
	if val := os.Getenv("NUMBER_OF_PROCESSORS"); val != "" {
		env = append(env, "NUMBER_OF_PROCESSORS="+val)
	}

	for _, kv := range overrides {
		if strings.HasPrefix(kv, "!") {
			env = removeEnvVar(env, strings.TrimPrefix(kv, "!"))
			continue
		}
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			env = setOrReplaceEnv(env, kv[:idx], kv[idx+1:])
		}
	}
	return env
}

func (sb *Sandbox) DesktopActivePortPath() string {
	return filepath.Join(sb.AppData, "Antigravity", "DevToolsActivePort")
}

func (sb *Sandbox) IDESettingsPath() string {
	return filepath.Join(sb.AppData, "Antigravity IDE", "User", "settings.json")
}

func (sb *Sandbox) IDEArgvPath() string {
	return filepath.Join(sb.UserProfile, ".antigravity-ide", "argv.json")
}

func (sb *Sandbox) IDEUserExtensionsDir() string {
	return filepath.Join(sb.UserProfile, ".antigravity-ide", "extensions")
}

func (sb *Sandbox) ProfileDir(id string) string {
	return filepath.Join(sb.ConfigDir, "profiles", id)
}

func (sb *Sandbox) ProfileHomeDir(id string) string {
	return filepath.Join(sb.ConfigDir, "profiles", id, "home")
}

func (sb *Sandbox) ProfileRoamingDir(id string) string {
	return filepath.Join(sb.ConfigDir, "profiles", id, "roaming")
}

func (sb *Sandbox) ProfileLocalDir(id string) string {
	return filepath.Join(sb.ConfigDir, "profiles", id, "local")
}

func (sb *Sandbox) ProfileIDEDataDir(id string) string {
	return filepath.Join(sb.ConfigDir, "profiles", id, "ide-data")
}

func (sb *Sandbox) ProfileDesktopDataDir(id string) string {
	return filepath.Join(sb.ConfigDir, "profiles", id, "desktop-data")
}

func (sb *Sandbox) ProfileTokenPath(id string) string {
	return filepath.Join(sb.ConfigDir, "profiles", id, "home", ".gemini", "jetski-standalone-oauth-token")
}

func (sb *Sandbox) ProfilePrelinkedCLIPath(id string) string {
	return filepath.Join(sb.ConfigDir, "profiles", id, "home", ".gemini", "bin", "agy.exe")
}

func (sb *Sandbox) ProfileIDEArgvPath(id string) string {
	return filepath.Join(sb.ConfigDir, "profiles", id, "home", ".antigravity-ide", "argv.json")
}

func (sb *Sandbox) ProfileIDESettingsPath(id string) string {
	return filepath.Join(sb.ConfigDir, "profiles", id, "roaming", "Antigravity IDE", "User", "settings.json")
}

func (sb *Sandbox) ProfileDesktopActivePortPath(id string) string {
	return filepath.Join(sb.ConfigDir, "profiles", id, "desktop-data", "DevToolsActivePort")
}

func (sb *Sandbox) HostTokenPath() string {
	return filepath.Join(sb.UserProfile, ".gemini", "jetski-standalone-oauth-token")
}

func (sb *Sandbox) EnsureHostIDEExtensionSentinel(t *testing.T, extFolder, fileName, content string) string {
	t.Helper()
	p := filepath.Join(sb.IDEUserExtensionsDir(), extFolder, fileName)
	writeSandboxFile(t, p, []byte(content))
	return p
}

func copyStubWithTag(t *testing.T, dstPath, tag string) {
	t.Helper()
	if stubTemplateExe == "" {
		t.Fatalf("copyStubWithTag: stubTemplateExe is empty (TestMain not initialized)")
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
		t.Fatalf("mkdir for %s: %v", dstPath, err)
	}
	src, err := os.Open(stubTemplateExe)
	if err != nil {
		t.Fatalf("open stub template %s: %v", stubTemplateExe, err)
	}
	defer src.Close()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		t.Fatalf("create stub copy %s: %v", dstPath, err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		t.Fatalf("copy stub to %s: %v", dstPath, err)
	}
	if _, err := fmt.Fprintf(dst, "\n//AGY-STUB-TAG:%s\n", tag); err != nil {
		_ = dst.Close()
		t.Fatalf("append tag to %s: %v", dstPath, err)
	}
	if err := dst.Close(); err != nil {
		t.Fatalf("close stub copy %s: %v", dstPath, err)
	}
}

func FileSHA256(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s for sha256: %v", path, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatalf("hash %s: %v", path, err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeSandboxFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func writeSandboxJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal json for %s: %v", path, err)
	}
	writeSandboxFile(t, path, data)
}

func removeEnvVar(env []string, key string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if idx := strings.IndexByte(entry, '='); idx > 0 && strings.EqualFold(entry[:idx], key) {
			continue
		}
		out = append(out, entry)
	}
	return out
}
