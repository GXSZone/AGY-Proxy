//go:build !windows

package detector

type regAppEntry struct {
	DisplayName     string
	DisplayVersion  string
	InstallLocation string
	ExePath         string
}

func scanRegistryDesktopAndIDE() ([]regAppEntry, []regAppEntry) {
	return nil, nil
}
