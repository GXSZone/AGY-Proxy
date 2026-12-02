//go:build !windows

package i18n

import "os"

func readFileShared(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func renameFileWithRetry(tmpName, path string) error {
	return os.Rename(tmpName, path)
}
