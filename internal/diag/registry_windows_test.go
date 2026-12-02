//go:build windows

package diag

import (
	"context"
	"testing"
)

func TestWindowsRegistryProxyReadOnlyDoesNotModifyState(t *testing.T) {
	t.Setenv(NoRegistryEnvVar, "1")

	beforeEnabled, beforeServer, _ := readSystemProxySettings()

	_, deadPort := reserveDiagDeadAddr(t)
	_ = ScanLocalUpstreamsWithOptions(context.Background(), ScanOptions{
		NoRegistry: true,
		ProbePorts: []int{deadPort},
	})

	afterEnabled, afterServer, _ := readSystemProxySettings()
	if afterEnabled != beforeEnabled || afterServer != beforeServer {
		t.Fatalf("registry modified! before=(%v,%q) after=(%v,%q)", beforeEnabled, beforeServer, afterEnabled, afterServer)
	}
}
