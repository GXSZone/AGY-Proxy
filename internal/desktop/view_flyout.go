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
		Radius(RadiusWindow).
		Padding(14).
		Gap(10).
		Children(func() {
			// Head (288×22)
			ui.Row(c).Width(288).Height(22).Gap(8).AlignItems(ui.Center).Children(func() {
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
							FixedLineHeight(16).
							FontWeight(400).
							FontFeatures("tnum").
							TextColor(ColorSuccess).
							SingleLine()
					})
			})

			// Tiles (288×63)
			ui.Row(c).Width(288).Height(63).Gap(8).Children(func() {
				// 磁贴 1：定向代理
				tile1Bg := ColorTextMuted
				tile1SubColor := ColorElevated
				tile1Sub := "已暂停"
				if snap.GatewayRunning {
					tile1Bg = ColorAccentBlue
					tile1SubColor = ColorBrandSoft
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
					AlignItems(ui.Start).
					Label("定向代理")
				t1.Children(func() {
					ui.Column(c).Fill().Gap(4).Justify(ui.Center).AlignItems(ui.Start).Children(func() {
						ui.Text(c, "定向代理").Font(FontUI).FontSize(13).FixedLineHeight(19).FontWeight(500).TextColor(ColorWhite).SingleLine()
						ui.Text(c, tile1Sub).Font(FontUI).FontSize(11).FixedLineHeight(16).FontWeight(400).FontFeatures("tnum").TextColor(tile1SubColor).SingleLine()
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
					AlignItems(ui.Start).
					Label("中文汉化")
				t2.Children(func() {
					ui.Column(c).Fill().Gap(4).Justify(ui.Center).AlignItems(ui.Start).Children(func() {
						ui.Text(c, "中文汉化").Font(FontUI).FontSize(13).FixedLineHeight(19).FontWeight(500).TextColor(ColorWhite).SingleLine()
						ui.Text(c, i18nSub).Font(FontUI).FontSize(11).FixedLineHeight(16).FontWeight(400).TextColor(ColorElevated).SingleLine()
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
							ui.Text(c, "暂无多开档案 · 请在主窗口添加").Font(FontUI).FontSize(12).TextColor(ColorTextMuted)
						})
					} else {
						limit := 2
						if len(snap.Profiles) < limit {
							limit = len(snap.Profiles)
						}
						for i := 0; i < limit; i++ {
							p := snap.Profiles[i]
							rowText := fmt.Sprintf("%s · 未运行", p.Name)
							if p.RunningCount > 0 {
								rowText = fmt.Sprintf("%s · %d开", p.Name, p.RunningCount)
							}
							btnLbl := "开 IDE"
							launchTargetID := "antigravity_ide"
							if p.IDERunning {
								btnLbl = "再开 IDE"
								launchTargetID = "antigravity_ide"
							} else if p.DesktopRunning {
								btnLbl = "桌面版"
								launchTargetID = "antigravity"
							}

							ui.Row(c).
								Width(268).
								Height(42).
								Background(ColorInputCard).
								Radius(RadiusTabTray).
								Padding(8, 8, 8, 10).
								Gap(8).
								AlignItems(ui.Center).
								Children(func() {
									ui.Text(c, rowText).
										Font(FontUI).
										FontSize(13).
										FixedLineHeight(19).
										FontWeight(400).
										TextColor(ColorTextPrimary).
										Grow(1).
										SingleLine().
										Ellipsis("...")

									b := ui.ButtonBase(c.Key("fly-launch-"+p.ID)).
										Background(ColorElevated).
										Radius(RadiusControl).
										Padding(5, 10).
										Height(26).
										Center().
										Label(btnLbl)
									b.Children(func() {
										ui.Text(c, btnLbl).
											Font(FontUI).
											FontSize(11).
											FixedLineHeight(16).
											FontWeight(400).
											TextColor(ColorTextPrimary).
											SingleLine()
									})
									if b.Clicked() {
										pid := p.ID
										tid := launchTargetID
										a.runAsync(func(ctx context.Context) error {
											return a.ctrl.LaunchTarget(ctx, pid, tid)
										})
									}
								})
						}
					}
				})

			// Footer (288×35)
			ui.Row(c).Width(288).Height(35).Gap(8).Children(func() {
				openBtn := ui.ButtonBase(c.Key("flyout-open-main")).
					Background(ColorBrandPrimary).
					Radius(RadiusControl).
					Padding(8, 14).
					Height(35).
					Grow(1).
					Center().
					Label("打开主窗口")
				openBtn.Children(func() {
					ui.Text(c, "打开主窗口").
						Font(FontUI).
						FontSize(13).
						FixedLineHeight(19).
						FontWeight(500).
						TextColor(ColorWhite).
						SingleLine()
				})
				if openBtn.Clicked() && hooks.ShowMain != nil {
					hooks.ShowMain(TabOverview)
				}

				setBtn := ui.ButtonBase(c.Key("flyout-open-settings")).
					Background(ColorElevated).
					Radius(RadiusControl).
					Padding(8, 14).
					Height(35).
					Center().
					Label("设置")
				setBtn.Children(func() {
					ui.Text(c, "设置").
						Font(FontUI).
						FontSize(13).
						FixedLineHeight(19).
						FontWeight(500).
						TextColor(ColorTextPrimary).
						SingleLine()
				})
				if setBtn.Clicked() && hooks.ShowMain != nil {
					hooks.ShowMain(TabSettings)
				}
			})
		})
}
