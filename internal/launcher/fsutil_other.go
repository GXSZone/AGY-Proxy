//go:build !windows

package launcher

import (
	"os"
	"syscall"
)

func readFileShared(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func renameFileWithRetry(tmpName, path string) error {
	return os.Rename(tmpName, path)
}

func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}
