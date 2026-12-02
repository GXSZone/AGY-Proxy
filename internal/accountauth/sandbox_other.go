//go:build !windows

package accountauth

import "os"

func renameSensitiveFileOS(tmpName, path string) error {
	return os.Rename(tmpName, path)
}
