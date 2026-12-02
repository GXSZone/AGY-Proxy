//go:build windows

package tray

import (
	"testing"
	"unsafe"
)

func TestWindowsTrayIconAndStructSizes(t *testing.T) {
	hIcon, own := createTrayIcon()
	if hIcon == 0 {
		t.Fatalf("expected non-zero HICON")
	}
	if own {
		_, _, _ = procDestroyIcon.Call(hIcon)
	}
	if sz := unsafe.Sizeof(notifyIconDataW{}); sz == 0 {
		t.Fatalf("unexpected zero size notifyIconDataW")
	}
	if sz := unsafe.Sizeof(wndClassExW{}); sz == 0 {
		t.Fatalf("unexpected zero size wndClassExW")
	}
}
