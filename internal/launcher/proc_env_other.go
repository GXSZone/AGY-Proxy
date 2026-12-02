//go:build !windows && !darwin && !linux

package launcher

func readProcessEnvReadOnly(pid int) (map[string]string, bool) {
	return nil, false
}
