package desktop

import (
	"context"
	"fmt"
	"net"

	"github.com/egoist/mygo/ui"
)

// FlyoutView 为 316×288 系统托盘快捷面板的纯 Go GPU 自绘入口函数。
func (a *DesktopApp) FlyoutView(c *ui.Context) {
	a.bindFlyoutServices(c)

	a.mu.Lock()
	snap := a.snap
	hooks := a.hooks
	a.mu.Unlock()

	ui.Column(c).
		Size(FlyoutWidth, FlyoutHeight).
		Background(ColorCanvas).
		Padding(14).
		Gap(10).
		Children(func() {
			// Head (288×22)
			ui.Row(c).Width(288).Height(22).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "AGY-Proxy").
					Font(FontUI).
					FontSize(15).
					FixedLineHeight(22).
					FontWeight(700).
					TextColor(ColorTextPrimary).
					Grow(1).
					SingleLine()

				mem := snap.MemoryMB
				if mem <= 0 {
					mem = 0.0
				}
				ui.Box(c).
					Background(ColorSuccessSoft).
					Radius(RadiusPill).
					Padding(3, 8).
					Center().
					Children(func() {
						ui.Textf(c, "%.1f MB", mem).
							Font(FontUI).
							FontSize(11).
							FixedLineHeight(15).
							FontWeight(600).
							FontFeatures("tnum").
							TextColor(ColorSuccess).
							SingleLine()
					})
			})

			// Tiles (288×63)
			ui.Row(c).Width(288).Height(63).Gap(8).Children(func() {
				// 磁贴 1：定向代理
				tile1Bg := ColorTextMuted
				tile1Sub := "已暂停"
				if snap.GatewayRunning {
					tile1Bg = ColorAccentBlue
					_, port, err := net.SplitHostPort(snap.ListenAddr)
					if err == nil && port != "" {
						tile1Sub = "已开 · :" + port
					} else {
						tile1Sub = "已开启"
					}
				}
				t1 := ui.ButtonBase(c.Key("flyout-toggle-gw")).
					Grow(1).
					Height(63).
					Background(tile1Bg).
					Radius(RadiusFlyoutSec).
					Padding(12, 14).
					Label("定向代理")
				t1.Children(func() {
					ui.Column(c).Fill().Gap(4).Justify(ui.Center).Children(func() {
						ui.Text(c, "定向代理").Font(FontUI).FontSize(13).FontWeight(700).TextColor(ColorWhite).SingleLine()
						ui.Text(c, tile1Sub).Font(FontUI).FontSize(11).FontFeatures("tnum").TextColor(ColorWhite).SingleLine()
					})
				})
				if t1.Clicked() {
					a.runAsync(func(ctx context.Context) error {
						_, err := a.ctrl.ToggleGateway(ctx)
						return err
					})
				}

				// 磁贴 2：中文汉化
				i18nSub := "未开启"
				if snap.I18n.DesktopOn && snap.I18n.IDEOn {
					i18nSub = "三端已开启"
				} else if snap.I18n.DesktopOn || snap.I18n.IDEOn {
					i18nSub = "部分开启"
				}
				t2 := ui.ButtonBase(c.Key("flyout-toggle-i18n")).
					Grow(1).
					Height(63).
					Background(ColorBrandPrimary).
					Radius(RadiusFlyoutSec).
					Padding(12, 14).
					Label("中文汉化")
				t2.Children(func() {
					ui.Column(c).Fill().Gap(4).Justify(ui.Center).Children(func() {
						ui.Text(c, "中文汉化").Font(FontUI).FontSize(13).FontWeight(700).TextColor(ColorWhite).SingleLine()
						ui.Text(c, i18nSub).Font(FontUI).FontSize(11).TextColor(ColorWhite).SingleLine()
					})
				})
				if t2.Clicked() {
					targetState := !(snap.I18n.DesktopOn && snap.I18n.IDEOn)
					a.runAsync(func(ctx context.Context) error {
						return a.ctrl.SetAllLocalization(ctx, targetState)
					})
				}
			})

			// Quick 白卡 (288×110)
			ui.Column(c).
				Width(288).
				Height(110).
				Background(ColorSurface).
				Radius(RadiusFlyoutSec).
				Padding(10).
				Gap(6).
				Children(func() {
					if len(snap.Profiles) == 0 {
						ui.Box(c).Fill().Background(ColorInputCard).Radius(RadiusTabTray).Center().Children(func() {
							ui.Text(c, "暂无多开档案 · 请在主窗口添加").Font(FontUI).FontSize(11).TextColor(ColorTextMuted)
						})
					} else {
						limit := 2
						if len(snap.Profiles) < limit {
							limit = len(snap.Profiles)
						}
						for i := 0; i < limit; i++ {
							p := snap.Profiles[i]
							ui.Row(c).
								Width(268).
								Height(42).
								Background(ColorInputCard).
								Radius(RadiusTabTray).
								Padding(0, 8, 0, 10).
								Gap(6).
								AlignItems(ui.Center).
								Children(func() {
									ui.Column(c).Grow(1).Gap(1).Children(func() {
										ui.Text(c, p.Name).Font(FontUI).FontSize(12).FontWeight(600).
											TextColor(ColorTextPrimary).SingleLine().Ellipsis("...")
										sub := "空闲"
										if p.RunningCount > 0 {
											sub = fmt.Sprintf("运行 %d 端", p.RunningCount)
										}
										ui.Text(c, sub).Font(FontUI).FontSize(10).TextColor(ColorTextMuted).SingleLine()
									})

									btnLbl := "再开 IDE"
									if !p.IDERunning {
										btnLbl = "开 IDE"
									}
									b := renderSecondaryBtn(c.Key("fly-launch-"+p.ID), btnLbl, 26)
									if b.Clicked() {
										pid := p.ID
										a.runAsync(func(ctx context.Context) error {
											return a.ctrl.LaunchTarget(ctx, pid, "antigravity_ide")
										})
									}
								})
						}
					}
				})

			// Footer (288×35)
			ui.Row(c).Width(288).Height(35).Gap(8).Children(func() {
				openBtn := renderPrimaryBtn(c.Key("flyout-open-main"), "打开主窗口", 35)
				openBtn.Grow(1)
				if openBtn.Clicked() && hooks.ShowMain != nil {
					hooks.ShowMain(TabOverview)
				}

				setBtn := renderSecondaryBtn(c.Key("flyout-open-settings"), "设置", 35)
				if setBtn.Clicked() && hooks.ShowMain != nil {
					hooks.ShowMain(TabSettings)
				}
			})
		})
}
