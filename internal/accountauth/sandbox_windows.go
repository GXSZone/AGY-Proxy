//go:build windows

package accountauth

import (
	"errors"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func renameSensitiveFileOS(tmpName, path string) error {
	backoffs := []time.Duration{
		2 * time.Millisecond,
		4 * time.Millisecond,
		8 * time.Millisecond,
		16 * time.Millisecond,
		32 * time.Millisecond,
		48 * time.Millisecond,
		64 * time.Millisecond,
	}

	var err error
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		err = os.Rename(tmpName, path)
		if err == nil {
			return nil
		}
		if !isTransientWindowsRenameErr(err) || attempt == len(backoffs) {
			return err
		}
		time.Sleep(backoffs[attempt])
	}
	return err
}

func isTransientWindowsRenameErr(err error) bool {
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, os.ErrPermission) {
		return true
	}
	var sysErrno syscall.Errno
	if errors.As(err, &sysErrno) {
		return sysErrno == syscall.Errno(5) || sysErrno == syscall.Errno(32)
	}
	var winErrno windows.Errno
	if errors.As(err, &winErrno) {
		return winErrno == windows.ERROR_ACCESS_DENIED || winErrno == windows.ERROR_SHARING_VIOLATION
	}
	return false
}
