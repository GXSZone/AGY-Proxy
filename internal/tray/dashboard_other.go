//go:build !windows && !darwin && !linux

package tray

import "runtime"

func openDashboardPlatform(rawURL, _ string) error {
	_, _, err := buildDashboardOpenCommand(runtime.GOOS, rawURL, false, nil)
	return err
}
