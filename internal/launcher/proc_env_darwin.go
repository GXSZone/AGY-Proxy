//go:build darwin

package launcher

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func resolveDarwinPSBinary() string {
	if st, err := os.Stat("/bin/ps"); err == nil && !st.IsDir() {
		return "/bin/ps"
	}
	if p, err := exec.LookPath("ps"); err == nil && p != "" {
		return p
	}
	return "ps"
}

func readProcessEnvReadOnly(pid int) (map[string]string, bool) {
	if pid <= 0 {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	psBin := resolveDarwinPSBinary()
	pidStr := strconv.Itoa(pid)
	expectedCmd := ""
	if argsOut, err := exec.CommandContext(ctx, psBin, "-ww", "-p", pidStr, "-o", "args=").Output(); err == nil {
		expectedCmd = strings.TrimSpace(string(argsOut))
	}

	out, err := exec.CommandContext(ctx, psBin, "eww", "-p", pidStr, "-o", "command=").Output()
	if err != nil {
		return nil, false
	}
	return parseDarwinPSEwwEnvWithCmd(string(out), expectedCmd)
}
