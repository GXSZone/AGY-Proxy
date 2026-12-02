//go:build !windows

package webui

import (
	"os"
	"syscall"
)

func terminateTargetProcessOS(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Signal(syscall.SIGTERM)
}
