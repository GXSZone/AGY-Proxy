//go:build windows

package launcher

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func readFileShared(path string) ([]byte, error) {
	winPath := toWindowsLongPath(path)
	ptr, err := windows.UTF16PtrFromString(winPath)
	if err != nil {
		return nil, err
	}

	h, err := windows.CreateFile(
		ptr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_SEQUENTIAL_SCAN,
		0,
	)
	if err != nil {
		if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
			return nil, &os.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	return io.ReadAll(f)
}

func renameFileWithRetry(tmpName, path string) error {
	backoffs := []time.Duration{
		2 * time.Millisecond,
		4 * time.Millisecond,
		8 * time.Millisecond,
		16 * time.Millisecond,
		32 * time.Millisecond,
		48 * time.Millisecond,
		40 * time.Millisecond,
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

func toWindowsLongPath(path string) string {
	clean := filepath.Clean(path)
	if strings.HasPrefix(clean, `\\?\`) {
		return clean
	}
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	}
	if len(clean) < 248 {
		return clean
	}
	if strings.HasPrefix(clean, `\\`) {
		return `\\?\UNC\` + strings.TrimPrefix(clean, `\\`)
	}
	return `\\?\` + clean
}

func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var exitCode uint32
	if err := windows.GetExitCodeProcess(h, &exitCode); err != nil {
		return false
	}
	const stillActive = 259
	return exitCode == stillActive
}
