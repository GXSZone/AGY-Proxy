//go:build windows

package config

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

// readConfigFileOS 在 Windows 下使用三向共享模式只读打开配置文件，
// 避免与并发读取/替换动作或杀毒软件扫描产生共享冲突。
func readConfigFileOS(path string) ([]byte, error) {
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

// renameConfigFileOS 在 Windows 下对原子替换遇到的短暂共享/拒绝访问错误执行指数退避重试。
func renameConfigFileOS(tmpName, path string) error {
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
	abs, err := filepath.Abs(clean)
	if err == nil {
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
