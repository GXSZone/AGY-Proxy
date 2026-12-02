package tray

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultMenuItems(t *testing.T) {
	itemsOff := DefaultMenuItems(false)
	itemsOn := DefaultMenuItems(true)
	if len(itemsOff) != 6 || len(itemsOn) != 6 {
		t.Fatalf("expected 6 menu items, got %d / %d", len(itemsOff), len(itemsOn))
	}
	if itemsOff[0].ID != MenuOpenDashboard || itemsOff[0].Label != "打开控制面板" {
		t.Fatalf("unexpected first menu item: %+v", itemsOff[0])
	}
	if !strings.Contains(itemsOff[1].Label, "已停止") || !strings.Contains(itemsOn[1].Label, "运行中") {
		t.Fatalf("unexpected toggle labels: off=%q on=%q", itemsOff[1].Label, itemsOn[1].Label)
	}
	if itemsOff[5].ID != MenuExit || itemsOff[5].Label != "退出" {
		t.Fatalf("unexpected exit item: %+v", itemsOff[5])
	}
}

func TestBuildAndValidateDashboardURL(t *testing.T) {
	u := BuildDashboardURL("127.0.0.1:54321", "abc+123=")
	if u != "http://127.0.0.1:54321/#token=abc%2B123%3D" {
		t.Fatalf("unexpected dashboard url: %q", u)
	}
	if err := ValidateDashboardURL(u); err != nil {
		t.Fatalf("expected valid loopback dashboard url, got %v", err)
	}
	if err := ValidateDashboardURL("http://localhost:8080/#token=1"); err != nil {
		t.Fatalf("expected valid localhost url, got %v", err)
	}
	for _, bad := range []string{
		"https://127.0.0.1:8080/",
		"http://evil.example.com:8080/",
		"javascript:alert(1)",
	} {
		if err := ValidateDashboardURL(bad); err == nil {
			t.Fatalf("expected error for non-loopback/unsafe url %q", bad)
		}
	}
	if err := OpenDashboard("http://evil.example.com/", t.TempDir()); err == nil {
		t.Fatalf("OpenDashboard must reject non-loopback URL")
	}
}

func TestEdgeCandidatePaths(t *testing.T) {
	env := map[string]string{
		"ProgramFiles(x86)": `C:\Program Files (x86)`,
		"ProgramFiles":      `C:\Program Files`,
		"LOCALAPPDATA":      `C:\Users\yourname\AppData\Local`,
	}
	got := EdgeCandidatePaths(
		func(k string) string { return env[k] },
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, // 重复项应去重
		`D:\CustomEdge\msedge.exe`,
	)
	if len(got) != 4 {
		t.Fatalf("expected 4 deduplicated candidate paths, got %d: %v", len(got), got)
	}
	wantLocal := filepath.Clean(filepath.Join(env["LOCALAPPDATA"], "Microsoft", "Edge", "Application", "msedge.exe"))
	found := false
	for _, p := range got {
		if strings.EqualFold(p, wantLocal) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected %q in candidates %v", wantLocal, got)
	}
}

func TestRunRequiresContext(t *testing.T) {
	if err := Run(nil, Options{}); err == nil {
		t.Fatalf("expected error when nil context passed to Run")
	}
	_ = context.Background()
}

func TestBuildDashboardOpenCommand_CrossPlatform(t *testing.T) {
	url := "http://127.0.0.1:18888/#token=abc"

	// macOS: open
	bin, args, err := buildDashboardOpenCommand("darwin", url, false, func(name string) (string, error) {
		if name == "open" {
			return "/usr/bin/open", nil
		}
		return "", context.DeadlineExceeded
	})
	if err != nil || bin != "/usr/bin/open" || len(args) != 1 || args[0] != url {
		t.Fatalf("darwin open mismatch: bin=%q args=%v err=%v", bin, args, err)
	}

	// Linux: 有 DISPLAY + xdg-open
	binL, argsL, errL := buildDashboardOpenCommand("linux", url, true, func(name string) (string, error) {
		if name == "xdg-open" {
			return "/usr/bin/xdg-open", nil
		}
		return "", context.DeadlineExceeded
	})
	if errL != nil || binL != "/usr/bin/xdg-open" || len(argsL) != 1 || argsL[0] != url {
		t.Fatalf("linux xdg-open mismatch: bin=%q args=%v err=%v", binL, argsL, errL)
	}

	// Linux: 无图形会话报错提示
	if _, _, err := buildDashboardOpenCommand("linux", url, false, func(string) (string, error) {
		return "/usr/bin/xdg-open", nil
	}); err == nil {
		t.Fatalf("expected error when Linux has no graphical display")
	}

	// Linux: 缺少 xdg-open 报错提示
	if _, _, err := buildDashboardOpenCommand("linux", url, true, func(string) (string, error) {
		return "", context.DeadlineExceeded
	}); err == nil {
		t.Fatalf("expected error when xdg-open is missing")
	}

	// 其他未支持平台
	if _, _, err := buildDashboardOpenCommand("freebsd", url, true, func(string) (string, error) {
		return "/bin/true", nil
	}); err == nil {
		t.Fatalf("expected unsupported error on freebsd")
	}
}
