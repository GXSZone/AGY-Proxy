//go:build windows

package detector

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

type regAppEntry struct {
	DisplayName     string
	DisplayVersion  string
	InstallLocation string
	ExePath         string
}

func scanRegistryDesktopAndIDE() (desktop []regAppEntry, ide []regAppEntry) {
	roots := []struct {
		key  registry.Key
		path string
	}{
		{registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
	}

	for _, r := range roots {
		k, err := registry.OpenKey(r.key, r.path, registry.READ)
		if err != nil {
			continue
		}
		subNames, err := k.ReadSubKeyNames(-1)
		_ = k.Close()
		if err != nil {
			continue
		}
		for _, sub := range subNames {
			sk, err := registry.OpenKey(r.key, r.path+`\`+sub, registry.READ)
			if err != nil {
				continue
			}
			displayName, _, _ := sk.GetStringValue("DisplayName")
			displayVer, _, _ := sk.GetStringValue("DisplayVersion")
			installLoc, _, _ := sk.GetStringValue("InstallLocation")
			displayIcon, _, _ := sk.GetStringValue("DisplayIcon")
			uninstallStr, _, _ := sk.GetStringValue("UninstallString")
			_ = sk.Close()

			lowerName := strings.ToLower(strings.TrimSpace(displayName))
			if lowerName == "" {
				continue
			}

			switch {
			case strings.Contains(lowerName, "antigravity ide"):
				exe := deriveExeFromRegValues(installLoc, displayIcon, uninstallStr, "Antigravity IDE.exe")
				ide = append(ide, regAppEntry{
					DisplayName:     displayName,
					DisplayVersion:  strings.TrimSpace(displayVer),
					InstallLocation: cleanDirOrEmpty(installLoc),
					ExePath:         exe,
				})
			case strings.HasPrefix(lowerName, "antigravity") && !strings.Contains(lowerName, "ide"):
				exe := deriveExeFromRegValues(installLoc, displayIcon, uninstallStr, "Antigravity.exe")
				desktop = append(desktop, regAppEntry{
					DisplayName:     displayName,
					DisplayVersion:  strings.TrimSpace(displayVer),
					InstallLocation: cleanDirOrEmpty(installLoc),
					ExePath:         exe,
				})
			}
		}
	}

	// 附加检查 App Paths
	if p := readAppPath("Antigravity.exe"); p != "" {
		desktop = append(desktop, regAppEntry{
			InstallLocation: filepath.Dir(p),
			ExePath:         p,
		})
	}
	if p := readAppPath("Antigravity IDE.exe"); p != "" {
		ide = append(ide, regAppEntry{
			InstallLocation: filepath.Dir(p),
			ExePath:         p,
		})
	}

	return desktop, ide
}

func readAppPath(exeName string) string {
	sub := `Software\Microsoft\Windows\CurrentVersion\App Paths\` + exeName
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		k, err := registry.OpenKey(root, sub, registry.READ)
		if err != nil {
			continue
		}
		val, _, err := k.GetStringValue("")
		_ = k.Close()
		if err == nil && strings.TrimSpace(val) != "" {
			cleaned := filepath.Clean(strings.Trim(strings.TrimSpace(val), `"`))
			if cleaned != "" {
				return cleaned
			}
		}
	}
	return ""
}

func deriveExeFromRegValues(installLoc, displayIcon, uninstallStr, exeName string) string {
	if loc := cleanDirOrEmpty(installLoc); loc != "" {
		return filepath.Join(loc, exeName)
	}
	if iconExe := extractExeFromIcon(displayIcon); iconExe != "" {
		if strings.EqualFold(filepath.Base(iconExe), exeName) {
			return iconExe
		}
		return filepath.Join(filepath.Dir(iconExe), exeName)
	}
	if uninstExe := extractLeadingExePath(uninstallStr); uninstExe != "" {
		return filepath.Join(filepath.Dir(uninstExe), exeName)
	}
	return ""
}

func cleanDirOrEmpty(s string) string {
	s = strings.Trim(strings.TrimSpace(s), `"`)
	if s == "" {
		return ""
	}
	return filepath.Clean(s)
}

func extractExeFromIcon(icon string) string {
	s := strings.TrimSpace(icon)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		if idx := strings.IndexByte(s[1:], '"'); idx >= 0 {
			s = s[1 : 1+idx]
		}
	} else if idx := strings.LastIndexByte(s, ','); idx > 0 {
		s = s[:idx]
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return filepath.Clean(s)
}

func extractLeadingExePath(cmd string) string {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		if idx := strings.IndexByte(s[1:], '"'); idx >= 0 {
			return filepath.Clean(s[1 : 1+idx])
		}
	}
	lower := strings.ToLower(s)
	if idx := strings.Index(lower, ".exe"); idx >= 0 {
		return filepath.Clean(s[:idx+4])
	}
	return ""
}
