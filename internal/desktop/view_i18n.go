package desktop

import (
	"context"

	"github.com/egoist/mygo/ui"
)

func (a *DesktopApp) renderI18nPage(c *ui.Context, snap Snapshot) {
	ui.Column(c).Width(720).Grow(1).Gap(12).Children(func() {
		// I18n Master Card (720×70)
		ui.Row(c).
			Width(720).
			Height(70).
			Background(ColorSurface).
			Radius(RadiusCard).
			Padding(15, 18).
			Gap(12).
			AlignItems(ui.Center).
			Children(func() {
				dotCol := ColorWarning
				title := "一键中文汉化未开启"
				if snap.I18n.AllEnabled {
					dotCol = ColorSuccess
					title = "一键中文汉化已开启"
				}
				ui.Box(c).Size(9, 9).Background(dotCol).Radius(RadiusPill)

				ui.Column(c).Grow(1).Gap(2).Children(func() {
					ui.Text(c, title).
						Font(FontUI).FontSize(15).FixedLineHeight(22).FontWeight(700).
						TextColor(ColorTextPrimary).SingleLine()
					ui.Text(c, "免修改软件本体与签名 · 内置 MIT 词典已保护代码区不误译").
						Font(FontUI).FontSize(11).FixedLineHeight(16).
						TextColor(ColorTextMuted).SingleLine()
				})

				modeIdx := 1
				if snap.I18n.AllEnabled {
					modeIdx = 0
				}
				if renderSegmented(c, "i18n-master-seg", &modeIdx, []string{"中文汉化", "还原英文"}, 148, 30) {
					enable := modeIdx == 0
					a.runAsync(func(ctx context.Context) error {
						return a.ctrl.SetAllLocalization(ctx, enable)
					})
				}
			})

		// Targets I18n Block (720×249)
		ui.Column(c).
			Width(720).
			Height(249).
			Background(ColorSurface).
			Radius(RadiusCard).
			Padding(16, 18).
			Gap(9).
			Children(func() {
				ui.Row(c).FillWidth().Height(20).AlignItems(ui.Center).Children(func() {
					ui.Text(c, "三端独立控制").
						Font(FontUI).FontSize(13).FixedLineHeight(19).FontWeight(600).
						TextColor(ColorTextPrimary).Grow(1).SingleLine()

					boundBtn := ui.ButtonBase(c).Padding(0, 4).Label("查看三端免改边界")
					boundBtn.Children(func() {
						ui.Text(c, "查看三端免改边界 →").
							Font(FontUI).FontSize(11).FontWeight(500).TextColor(ColorAccentBlue).SingleLine()
					})
					if boundBtn.Clicked() {
						a.ui.boundariesModalOpen = true
					}
				})

				a.renderI18nTargetRow(c, "antigravity", "Antigravity 桌面版", "CDP 实时注入 · 零修改 resources/app.asar", snap.I18n.DesktopOn, true)
				a.renderI18nTargetRow(c, "antigravity_ide", "Antigravity IDE", "用户级 ~/.antigravity-ide/argv.json 与补充语言包", snap.I18n.IDEOn, true)
				a.renderI18nTargetRow(c, "agy", "Antigravity CLI (agy)", "agy-proxy run 中文交互引导封装 · 原二进制零改动", snap.I18n.CLIOn, false)
			})
	})
}

func (a *DesktopApp) renderI18nTargetRow(c *ui.Context, tid, title, desc string, on bool, toggleable bool) {
	ui.Row(c).
		Width(684).
		Height(58).
		Background(ColorInputCard).
		Radius(RadiusSubCard).
		Padding(11, 14).
		Gap(12).
		AlignItems(ui.Center).
		Children(func() {
			ui.Box(c).Size(30, 30).Background(ColorSurface).Radius(9).Center().Children(func() {
				ui.Icon(c, targetIcon(tid)).Size(16, 16).TextColor(ColorTextPrimary)
			})
			ui.Column(c).Grow(1).Gap(2).Children(func() {
				ui.Text(c, title).Font(FontUI).FontSize(13).FontWeight(600).TextColor(ColorTextPrimary).SingleLine()
				ui.Text(c, desc).Font(FontUI).FontSize(11).TextColor(ColorTextMuted).SingleLine().Ellipsis("...")
			})

			if toggleable {
				val := on
				if renderSwitch(c, "i18n-sw-"+tid, &val, "切换 "+title+" 汉化") {
					target := tid
					enable := val
					a.runAsync(func(ctx context.Context) error {
						return a.ctrl.SetTargetLocalization(ctx, target, enable)
					})
				}
			} else {
				ui.Box(c).Background(ColorSuccessSoft).Radius(RadiusPill).Padding(3, 10).Children(func() {
					ui.Text(c, "包装器就绪").Font(FontUI).FontSize(11).FontWeight(500).TextColor(ColorSuccess).SingleLine()
				})
			}
		})
}

func (a *DesktopApp) renderBoundariesModal(c *ui.Context, snap Snapshot) {
	ui.DialogBase(c.Key("i18n-boundaries-dialog"), &a.ui.boundariesModalOpen, func(backdrop ui.Element, panel ui.Element) {
		backdrop.Background(ColorBackdrop)
		panel.Width(520).Height(330).Background(ColorSurface).Radius(RadiusCard).Padding(18).Gap(10).
			Shadow(0, 10, 30, -4, ColorPopoverShadow).
			Children(func() {
				ui.Row(c).FillWidth().AlignItems(ui.Center).Children(func() {
					ui.Text(c, "三端免修改软件本体技术边界").
						Font(FontUI).FontSize(15).FontWeight(700).TextColor(ColorTextPrimary).Grow(1)
					cls := renderSecondaryBtn(c, "关闭", 28)
					if cls.Clicked() {
						a.ui.boundariesModalOpen = false
					}
				})

				ui.Scroll(c.Key("boundaries-scroll")).FillWidth().Grow(1).Clip().Children(func() {
					ui.Column(c).FillWidth().Gap(8).Children(func() {
						for _, b := range snap.I18n.Boundaries {
							ui.Column(c).FillWidth().Background(ColorInputCard).Radius(RadiusSubCard).Padding(10, 12).Gap(3).Children(func() {
								ui.Row(c).FillWidth().AlignItems(ui.Center).Children(func() {
									ui.Text(c, b.TargetName).Font(FontUI).FontSize(13).FontWeight(600).TextColor(ColorTextPrimary).Grow(1)
									ui.Box(c).Background(ColorBrandSoft).Radius(RadiusPill).Padding(2, 8).Children(func() {
										ui.Text(c, b.Level).Font(FontUI).FontSize(10).TextColor(ColorAccentBlue)
									})
								})
								ui.Text(c, "机制: "+b.Mechanism).Font(FontUI).FontSize(11).TextColor(ColorTextSecondary)
								ui.Text(c, "边界: "+b.IntactNote).Font(FontUI).FontSize(11).TextColor(ColorTextMuted)
							})
						}
					})
				})
			})
	})
}
