//go:build darwin

package launcher

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func readProcessEnvReadOnly(pid int) (map[string]string, bool) {
	if pid <= 0 {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	pidStr := strconv.Itoa(pid)
	expectedCmd := ""
	if argsOut, err := exec.CommandContext(ctx, "ps", "-ww", "-p", pidStr, "-o", "args=").Output(); err == nil {
		expectedCmd = strings.TrimSpace(string(argsOut))
	}

	out, err := exec.CommandContext(ctx, "ps", "eww", "-p", pidStr, "-o", "command=").Output()
	if err != nil {
		return nil, false
	}
	return parseDarwinPSEwwEnvWithCmd(string(out), expectedCmd)
}
