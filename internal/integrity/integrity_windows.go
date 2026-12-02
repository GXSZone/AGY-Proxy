//go:build windows

package integrity

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// openReadOnlyWindows 使用纯只读标志和完整三向共享模式打开文件，避免占用锁或干扰运行中进程。
func openReadOnlyOS(path string) (*os.File, error) {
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
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func isReparsePointOS(path string) bool {
	winPath := toWindowsLongPath(path)
	ptr, err := windows.UTF16PtrFromString(winPath)
	if err != nil {
		return false
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil || attrs == windows.INVALID_FILE_ATTRIBUTES {
		return false
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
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
