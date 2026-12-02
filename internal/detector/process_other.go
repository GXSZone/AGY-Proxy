//go:build !windows && !darwin && !linux

package detector

import "context"

func captureProcessSnapshot(ctx context.Context) (*procSnapshot, []string, error) {
	return buildProcSnapshot(nil), nil, nil
}
