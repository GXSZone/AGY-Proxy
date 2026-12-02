//go:build !windows

package integrity

import "os"

func openReadOnlyOS(path string) (*os.File, error) {
	return os.Open(path)
}

func isReparsePointOS(_ string) bool {
	return false
}
