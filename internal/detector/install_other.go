//go:build !windows && !darwin && !linux

package detector

import (
	"context"

	"github.com/agy-proxy/agy-proxy/internal/config"
)

func detectDesktopOS(_ context.Context, _ *config.Config, _ bool, _ *procSnapshot) TargetStatus {
	return TargetStatus{ID: TargetDesktop, DisplayName: "Antigravity", Version: "unknown"}
}

func detectIDEOS(_ context.Context, _ *config.Config, _ bool, _ *procSnapshot) TargetStatus {
	return TargetStatus{ID: TargetIDE, DisplayName: "Antigravity IDE", Version: "unknown"}
}

func detectCLIOS(_ context.Context, _ *config.Config, _ bool, _ *procSnapshot, _ TargetStatus) TargetStatus {
	return TargetStatus{ID: TargetCLI, DisplayName: "Antigravity CLI (agy)", Version: "unknown"}
}

func resolveDesktopVersionOS(_, _, regDisplayVer string) string {
	if regDisplayVer != "" {
		return regDisplayVer
	}
	return "unknown"
}
