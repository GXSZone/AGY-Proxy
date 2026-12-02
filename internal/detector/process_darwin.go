//go:build darwin

package detector

import (
	"bytes"
	"context"
	"os/exec"
	"strconv"
	"time"
)

func captureProcessSnapshot(ctx context.Context) (*procSnapshot, []string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	subCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	commOut, err := exec.CommandContext(subCtx, "ps", "-axww", "-o", "pid=,ppid=,comm=").Output()
	if err != nil {
		return buildProcSnapshot(nil), nil, nil
	}
	argsOut, err := exec.CommandContext(subCtx, "ps", "-axww", "-o", "pid=,args=").Output()
	if err != nil {
		return buildProcSnapshot(nil), nil, nil
	}

	readEnv := func(pid int, expectedCmd string) (map[string]string, string, bool) {
		if ctx.Err() != nil {
			return nil, expectedCmd, true
		}
		envCtx, envCancel := context.WithTimeout(ctx, 250*time.Millisecond)
		defer envCancel()
		out, err := exec.CommandContext(envCtx, "ps", "eww", "-p", strconv.Itoa(pid), "-o", "command=").Output()
		if err != nil {
			return nil, expectedCmd, true
		}
		return ParseMacOSPSEnviron(out, expectedCmd)
	}

	return BuildMacOSProcSnapshot(bytes.NewReader(commOut), bytes.NewReader(argsOut), readEnv)
}
