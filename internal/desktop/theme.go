package desktop

import "github.com/egoist/mygo/ui"

// UI Design Tokens（含 bg/canvas: #F2F3F6 正式配色）
const (
	CanvasHex = "#F2F3F6"

	FontUI   = "Noto Sans SC, Microsoft YaHei UI, PingFang SC, sans-serif"
	FontMono = "JetBrains Mono, Cascadia Mono, Consolas, monospace"

	WindowWidth  = 760
	WindowHeight = 432
	FlyoutWidth  = 316
	FlyoutHeight = 288
)

var (
	ColorCanvas        = ui.Hex("#F2F3F6")
	ColorSurface       = ui.Hex("#FFFFFF")
	ColorElevated      = ui.Hex("#EAECEF")
	ColorInputCard     = ui.Hex("#F5F7FA")
	ColorBrandPrimary  = ui.Hex("#14171F")
	ColorBrandSoft     = ui.Hex("#E8F1FF")
	ColorAccentBlue    = ui.Hex("#2563EB")
	ColorTextPrimary   = ui.Hex("#09090B")
	ColorTextSecondary = ui.Hex("#52525B")
	ColorTextMuted     = ui.Hex("#71717A")
	ColorWhite         = ui.Hex("#FFFFFF")
	ColorBorderStrong  = ui.Hex("#D1D5DB")
	ColorSuccess       = ui.Hex("#059669")
	ColorSuccessSoft   = ui.Hex("#E6F7F0")
	ColorWarning       = ui.Hex("#D97706")
	ColorWarningSoft   = ui.Hex("#FFFBEB")
	ColorDanger        = ui.Hex("#DC2626")
	ColorDangerSoft    = ui.Hex("#FEF2F2")
	ColorBackdrop      = ui.RGBA(10, 10, 15, 0.36)
	ColorPopoverShadow = ui.RGBA(10, 10, 15, 0.08)
)

// 圆角梯度 Tokens
const (
	RadiusWindow    float32 = 18
	RadiusCard      float32 = 16
	RadiusFlyoutSec float32 = 14
	RadiusSubCard   float32 = 12
	RadiusTabTray   float32 = 10
	RadiusControl   float32 = 8
	RadiusTabActive float32 = 7
	RadiusSegActive float32 = 6
	RadiusPill      float32 = 999
)

// 10 个 18×18 纯离线内联 SVG 矢量图标（零外链，包初始化时解析一次）
var (
	IconOverview = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2.5" y="2.5" width="5" height="5" rx="1.2"/><rect x="10.5" y="2.5" width="5" height="5" rx="1.2"/><rect x="2.5" y="10.5" width="5" height="5" rx="1.2"/><rect x="10.5" y="10.5" width="5" height="5" rx="1.2"/></svg>`))
	IconProxy    = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="4" r="2"/><circle cx="4" cy="14" r="2"/><circle cx="14" cy="14" r="2"/><path d="M7.9 5.7L5.1 12.3M10.1 5.7l2.8 6.6M6 14h6"/></svg>`))
	IconUsers    = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="6.8" cy="5.8" r="2.3"/><path d="M2.5 14.5c0-2.3 1.9-3.8 4.3-3.8s4.3 1.5 4.3 3.8"/><circle cx="12.6" cy="6.4" r="1.8"/><path d="M12.6 10.7c1.7.2 2.9 1.4 2.9 3.3"/></svg>`))
	IconGlobe    = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="9" r="6.5"/><path d="M2.7 9h12.6M9 2.5c1.8 2 2.7 4.2 2.7 6.5S10.8 13.5 9 15.5c-1.8-2-2.7-4.2-2.7-6.5S7.2 4.5 9 2.5z"/></svg>`))
	IconShield   = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M9 2.2L3.5 4.5v4.1c0 3.5 2.3 6.3 5.5 7.2 3.2-.9 5.5-3.7 5.5-7.2V4.5L9 2.2z"/><path d="M6.6 9.1l1.7 1.7 3.3-3.4"/></svg>`))
	IconSettings = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="9" r="2.3"/><path d="M9 2.3v1.5M9 14.2v1.5M2.3 9h1.5M14.2 9h1.5M4.3 4.3l1.1 1.1M12.6 12.6l1.1 1.1M13.7 4.3l-1.1 1.1M5.4 12.6l-1.1 1.1"/></svg>`))
	IconDesktop  = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2.2" y="3.2" width="13.6" height="9.2" rx="1.6"/><path d="M6.2 15h5.6M9 12.4V15"/></svg>`))
	IconIDE      = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M6.2 6L3 9l3.2 3M11.8 6L15 9l-3.2 3M10 4.5l-2 9"/></svg>`))
	IconTerminal = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2.2" y="3.2" width="13.6" height="11.6" rx="1.8"/><path d="M5.4 7.2L7.8 9l-2.4 1.8M9.4 11h3.2"/></svg>`))
	IconBrand    = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4.2 14.5L9 3.5l4.8 11M5.9 10.8h6.2"/></svg>`))
)

// AllIcons 返回全部 10 个内联 SVG 供完整自检测试。
func AllIcons() []*ui.SVG {
	return []*ui.SVG{
		IconOverview,
		IconProxy,
		IconUsers,
		IconGlobe,
		IconShield,
		IconSettings,
		IconDesktop,
		IconIDE,
		IconTerminal,
		IconBrand,
	}
}
