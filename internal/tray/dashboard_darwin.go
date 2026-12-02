//go:build darwin

package tray

import (
	"fmt"
	"os/exec"
)

func openDashboardPlatform(rawURL, _ string) error {
	bin, args, err := buildDashboardOpenCommand("darwin", rawURL, true, exec.LookPath)
	if err != nil {
		return err
	}
	cmd := exec.Command(bin, args...)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动浏览器失败 (%s): %w", bin, err)
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}
