//go:build linux

package launcher

import "os"

func readProcessEnvReadOnly(pid int) (map[string]string, bool) {
	return readProcEnvironFromFS(os.DirFS("/proc"), pid)
}
