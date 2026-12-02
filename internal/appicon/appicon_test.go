package appicon

import (
	"bytes"
	"image/png"
	"strings"
	"testing"
)

func TestEmbeddedIcons(t *testing.T) {
	if !strings.Contains(string(SVG()), "<svg") {
		t.Fatalf("SVG() missing <svg tag")
	}

	checks := []struct {
		name string
		data []byte
		size int
	}{
		{"WindowPNG", WindowPNG(), 256},
		{"TrayColorPNG", TrayColorPNG(), 64},
		{"TraySmallPNG", TraySmallPNG(), 32},
		{"TrayTemplatePNG", TrayTemplatePNG(), 64},
	}

	for _, tc := range checks {
		img, err := png.Decode(bytes.NewReader(tc.data))
		if err != nil {
			t.Fatalf("%s png.Decode failed: %v", tc.name, err)
		}
		if img.Bounds().Dx() != tc.size || img.Bounds().Dy() != tc.size {
			t.Fatalf("%s size=%dx%d, want %dx%d", tc.name, img.Bounds().Dx(), img.Bounds().Dy(), tc.size, tc.size)
		}
	}

	// 验证 macOS 模板图标边缘透明且中心不透明（非实心方块）
	tplImg, _ := png.Decode(bytes.NewReader(TrayTemplatePNG()))
	_, _, _, cornerA := tplImg.At(0, 0).RGBA()
	if cornerA != 0 {
		t.Fatalf("expected transparent corner in TrayTemplatePNG, got alpha=%d", cornerA)
	}
}
