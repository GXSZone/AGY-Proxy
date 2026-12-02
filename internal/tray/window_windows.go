//go:build windows

package tray

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var procShellExecuteW = shell32DLL.NewProc("ShellExecuteW")

const swShowNormal = 1

func openDashboardPlatform(rawURL, configDir string) error {
	if edgeExe := findEdgeExecutable(); edgeExe != "" {
		args := []string{
			"--app=" + rawURL,
			"--no-first-run",
			"--no-default-browser-check",
		}
		if strings.TrimSpace(configDir) != "" {
			profileDir := filepath.Join(configDir, "webui-edge")
			if err := os.MkdirAll(profileDir, 0o700); err == nil {
				args = append(args, "--user-data-dir="+profileDir)
			}
		}
		cmd := exec.Command(edgeExe, args...)
		if err := cmd.Start(); err == nil {
			go func() {
				_ = cmd.Wait()
			}()
			return nil
		}
	}

	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(rawURL)
	if err != nil {
		return err
	}
	ret, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(target)),
		0,
		0,
		swShowNormal,
	)
	if ret <= 32 {
		return fmt.Errorf("ShellExecuteW open %q failed (code=%d): %w", rawURL, ret, callErr)
	}
	return nil
}

func findEdgeExecutable() string {
	var regPaths []string
	type regLoc struct {
		root registry.Key
		path string
	}
	locs := []regLoc{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe`},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe`},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe`},
	}
	for _, loc := range locs {
		k, err := registry.OpenKey(loc.root, loc.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		if val, _, err := k.GetStringValue(""); err == nil && strings.TrimSpace(val) != "" {
			regPaths = append(regPaths, strings.Trim(val, `"`))
		}
		_ = k.Close()
	}

	candidates := EdgeCandidatePaths(os.Getenv, regPaths...)
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}
