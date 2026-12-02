//go:build !windows

package config

import "os"

func readConfigFileOS(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func renameConfigFileOS(tmpName, path string) error {
	return os.Rename(tmpName, path)
}
