//go:build linux

package tray

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func openDashboardPlatform(rawURL, _ string) error {
	hasDisplay := strings.TrimSpace(os.Getenv("DISPLAY")) != "" || strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) != ""
	bin, args, err := buildDashboardOpenCommand("linux", rawURL, hasDisplay, exec.LookPath)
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
