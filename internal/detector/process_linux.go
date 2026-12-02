//go:build linux

package detector

import (
	"context"
	"os"
)

func captureProcessSnapshot(ctx context.Context) (*procSnapshot, []string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return BuildProcSnapshotFromFS(ctx, os.DirFS("/proc"), func(pid string) string {
		target, err := os.Readlink("/proc/" + pid + "/exe")
		if err != nil {
			return ""
		}
		return target
	})
}
