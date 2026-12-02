package appicon

import _ "embed"

var (
	//go:embed agy-proxy.svg
	svgBytes []byte

	//go:embed agy-proxy-256.png
	windowPNGBytes []byte

	//go:embed agy-proxy-64.png
	trayColor64Bytes []byte

	//go:embed agy-proxy-32.png
	trayColor32Bytes []byte

	//go:embed agy-proxy-tray-template.png
	trayTemplateBytes []byte
)

// SVG 返回 AGY-Proxy 矢量品牌图标字节。
func SVG() []byte {
	return append([]byte(nil), svgBytes...)
}

// WindowPNG 返回高分辨率（256×256）主窗口与任务栏 PNG 图标。
func WindowPNG() []byte {
	return append([]byte(nil), windowPNGBytes...)
}

// TrayColorPNG 返回彩色圆角品牌托盘图标（64×64 PNG，适用于 Windows/Linux）。
func TrayColorPNG() []byte {
	return append([]byte(nil), trayColor64Bytes...)
}

// TraySmallPNG 返回 32×32 彩色品牌 PNG 图标（适用于传统 Win32 托盘绘制）。
func TraySmallPNG() []byte {
	return append([]byte(nil), trayColor32Bytes...)
}

// TrayTemplatePNG 返回透明底单色模板 PNG 图标（64×64，专用于 macOS 菜单栏 IconIsTemplate）。
func TrayTemplatePNG() []byte {
	return append([]byte(nil), trayTemplateBytes...)
}
