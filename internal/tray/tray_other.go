//go:build !((windows && (amd64 || arm64)) || (darwin && !ios) || (linux && !android && (amd64 || arm64)))

package tray

import (
	"context"
	"runtime"
)

func runTrayPlatform(ctx context.Context, opts Options) error {
	if runtime.GOOS == "windows" {
		return runWin32FallbackTray(ctx, opts)
	}
	<-ctx.Done()
	return ctx.Err()
}
