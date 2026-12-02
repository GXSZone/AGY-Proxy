package desktop

import (
	"context"
	"fmt"

	"github.com/egoist/mygo/ui"
)

func (a *DesktopApp) renderOverviewPage(c *ui.Context, snap Snapshot) {
	ui.Column(c).Width(720).Grow(1).Gap(10).Children(func() {
		// TopGrid: 左卡 476 + Gap 12 + 右卡 232 = 720
		ui.Row(c).Width(720).Height(171).Gap(12).Children(func() {
			a.renderOverviewGatewayCard(c, snap)
			a.renderOverviewTargetsCard(c, snap)
		})

		// R2Title
		ui.Row(c).Width(720).Height(19).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "快速启动账号（一实例一账号）").
				Font(FontUI).
				FontSize(13).
				FixedLineHeight(19).
				FontWeight(500).
				TextColor(ColorTextSecondary).
				Grow(1).
				SingleLine()

			manageBtn := ui.ButtonBase(c).Padding(0, 4).Label("管理全部")
			manageBtn.Children(func() {
				ui.Text(c, "管理全部 →").
					Font(FontUI).
					FontSize(11).
					FixedLineHeight(16).
					FontWeight(500).
					TextColor(ColorAccentBlue).
					SingleLine()
			})
			if manageBtn.Clicked() {
				a.SetTab(TabProfiles)
			}
		})

		// AccountsRow: 最多 3 张卡片 (每卡 232×100, Gap 12)
		a.renderOverviewAccountsRow(c, snap)
	})
}

func (a *DesktopApp) renderOverviewGatewayCard(c *ui.Context, snap Snapshot) {
	ui.Column(c).
		Width(476).
		Height(171).
		Background(ColorSurface).
		Radius(RadiusCard).
		Padding(16, 18).
		Gap(12).
		Children(func() {
			// 顶行：状态点 + 标题 + 测一下 + 开关
			ui.Row(c).FillWidth().Height(24).AlignItems(ui.Center).Gap(8).Children(func() {
				dotCol := ColorWarning
				title := "定向本地代理已暂停"
				if snap.GatewayRunning {
					dotCol = ColorSuccess
					title = "定向本地代理已开启"
				}
				ui.Box(c).Size(9, 9).Background(dotCol).Radius(RadiusPill)
				ui.Text(c, title).
					Font(FontUI).
					FontSize(15).
					FixedLineHeight(22).
					FontWeight(700).
					TextColor(ColorTextPrimary).
					Grow(1).
					SingleLine()

				diagBtn := renderSecondaryBtn(c, "测一下", 24)
				if diagBtn.Clicked() {
					a.runAsync(func(ctx context.Context) error {
						newSnap, err := a.ctrl.RunDiagnostics(ctx, true)
						if err != nil {
							return err
						}
						a.mu.Lock()
						a.applySnapshotLocked(newSnap)
						a.statusMsg = "四级安全诊断已完成"
						a.statusErr = false
						a.mu.Unlock()
						return nil
					})
				}

				gwOn := snap.GatewayRunning
				if renderSwitch(c, "overview-gw-switch", &gwOn, "切换定向本地代理") {
					a.runAsync(func(ctx context.Context) error {
						_, err := a.ctrl.ToggleGateway(ctx)
						return err
					})
				}
			})

			// 指标三卡
			ui.Row(c).FillWidth().Height(68).Gap(10).Children(func() {
				// 卡 1：上游延迟与摘要
				ui.Column(c).Grow(1).Height(68).Background(ColorInputCard).Radius(RadiusSubCard).Padding(10, 12).Gap(3).Children(func() {
					upText := snap.UpstreamSummary
					if upText == "" {
						upText = "未配置上游"
					}
					ui.Text(c, upText).
						Font(FontUI).
						FontSize(11).
						FixedLineHeight(15).
						TextColor(ColorTextMuted).
						SingleLine().
						Ellipsis("...")
					latVal := "--"
					if snap.LatencyMs >= 0 && snap.GatewayRunning {
						latVal = fmt.Sprintf("%d ms", snap.LatencyMs)
					} else if snap.GatewayRunning {
						latVal = "就绪"
					}
					ui.Text(c, latVal).
						Font(FontUI).
						FontSize(18).
						FixedLineHeight(26).
						FontWeight(700).
						FontFeatures("tnum").
						TextColor(ColorTextPrimary).
						SingleLine()
				})

				// 卡 2：累计保护流量
				ui.Column(c).Grow(1).Height(68).Background(ColorInputCard).Radius(RadiusSubCard).Padding(10, 12).Gap(3).Children(func() {
					ui.Text(c, "累计定向流量").
						Font(FontUI).
						FontSize(11).
						FixedLineHeight(15).
						TextColor(ColorTextMuted).
						SingleLine()
					ui.Text(c, formatBytesShort(snap.TrafficBytes)).
						Font(FontUI).
						FontSize(18).
						FixedLineHeight(26).
						FontWeight(700).
						FontFeatures("tnum").
						TextColor(ColorTextPrimary).
						SingleLine()
				})

				// 卡 3：100% 本体零修改
				ui.Column(c).Grow(1).Height(68).Background(ColorSuccessSoft).Radius(RadiusSubCard).Padding(10, 12).Gap(3).Children(func() {
					ui.Text(c, "SHA-256 校验").
						Font(FontUI).
						FontSize(11).
						FixedLineHeight(15).
						TextColor(ColorSuccess).
						SingleLine()
					intactLabel := "100% 本体零修改"
					if snap.IntegrityChecked && !snap.IntegrityIntact {
						intactLabel = "检测到目录变更"
					}
					ui.Text(c, intactLabel).
						Font(FontUI).
						FontSize(13).
						FixedLineHeight(20).
						FontWeight(700).
						TextColor(ColorSuccess).
						SingleLine()
				})
			})

			// 底行合规提示
			ui.Text(c, "进程树定向隔离已启用 · 仅反重力三端流量走本地代理（免 TUN 定向本地代理）").
				Font(FontUI).
				FontSize(11).
				FixedLineHeight(16).
				TextColor(ColorTextMuted).
				SingleLine().
				Ellipsis("...")
		})
}

func (a *DesktopApp) renderOverviewTargetsCard(c *ui.Context, snap Snapshot) {
	ui.Column(c).
		Width(232).
		Height(171).
		Background(ColorSurface).
		Radius(RadiusCard).
		Padding(14, 14).
		Gap(7).
		Children(func() {
			ui.Text(c, "已识别程序").
				Font(FontUI).
				FontSize(11).
				FixedLineHeight(16).
				FontWeight(500).
				TextColor(ColorTextMuted).
				SingleLine()

			items := snap.Targets
			if len(items) == 0 {
				items = []TargetDTO{
					{ID: "antigravity", DisplayName: "桌面版"},
					{ID: "antigravity_ide", DisplayName: "IDE"},
					{ID: "agy", DisplayName: "CLI (agy)"},
				}
			}
			for i := 0; i < len(items) && i < 3; i++ {
				t := items[i]
				name := shortTargetName(t.ID, t.DisplayName)
				stateTxt := "未安装"
				stateCol := ColorTextMuted
				if t.Installed {
					if t.Running {
						stateTxt = "运行中"
						stateCol = ColorSuccess
					} else {
						stateTxt = "已就绪"
						stateCol = ColorAccentBlue
					}
				}
				ui.Row(c).
					Width(204).
					Height(34).
					Background(ColorInputCard).
					Radius(RadiusTabTray).
					Padding(0, 10).
					Gap(8).
					AlignItems(ui.Center).
					Children(func() {
						ui.Icon(c, targetIcon(t.ID)).Size(16, 16).TextColor(ColorTextSecondary)
						ui.Text(c, name).
							Font(FontUI).
							FontSize(12).
							FixedLineHeight(17).
							FontWeight(500).
							TextColor(ColorTextPrimary).
							Grow(1).
							SingleLine()
						ui.Text(c, stateTxt).
							Font(FontUI).
							FontSize(11).
							FixedLineHeight(16).
							TextColor(stateCol).
							SingleLine()
					})
			}
		})
}

func (a *DesktopApp) renderOverviewAccountsRow(c *ui.Context, snap Snapshot) {
	ui.Row(c).Width(720).Height(104).Gap(12).Children(func() {
		if len(snap.Profiles) == 0 {
			// 引导新建卡片
			ui.Column(c).
				Width(232).
				Height(104).
				Background(ColorSurface).
				Radius(RadiusCard).
				Padding(14).
				Gap(10).
				Children(func() {
					ui.Text(c, "尚无隔离账号档案").
						Font(FontUI).
						FontSize(13).
						FixedLineHeight(19).
						FontWeight(600).
						TextColor(ColorTextPrimary).
						SingleLine()
					ui.Text(c, "创建一实例一账号隔离沙盒").
						Font(FontUI).
						FontSize(11).
						FixedLineHeight(16).
						TextColor(ColorTextMuted).
						SingleLine()
					btn := renderPrimaryBtn(c, "+ 添加账号", 30)
					btn.FillWidth()
					if btn.Clicked() {
						a.OpenAddAccount("")
					}
				})
			return
		}

		maxCards := 3
		if len(snap.Profiles) < maxCards {
			maxCards = len(snap.Profiles)
		}
		for i := 0; i < maxCards; i++ {
			prof := snap.Profiles[i]
			a.renderOverviewProfileCard(c, prof)
		}
	})
}

func (a *DesktopApp) renderOverviewProfileCard(c *ui.Context, prof ProfileDTO) {
	ui.Column(c).
		Width(232).
		Height(104).
		Background(ColorSurface).
		Radius(RadiusCard).
		Padding(14).
		Gap(10).
		Children(func() {
			ui.Row(c).FillWidth().Height(34).Gap(9).AlignItems(ui.Center).Children(func() {
				avatarBg := ColorElevated
				avatarFg := ColorTextSecondary
				if prof.RunningCount > 0 {
					avatarBg = ColorBrandSoft
					avatarFg = ColorAccentBlue
				}
				initial := profileInitial(prof.Name, prof.ID)
				ui.Box(c).Size(32, 32).Background(avatarBg).Radius(9).Center().Children(func() {
					ui.Text(c, initial).Font(FontUI).FontSize(13).FontWeight(700).TextColor(avatarFg)
				})
				ui.Column(c).Grow(1).Gap(1).Children(func() {
					ui.Text(c, prof.Name).
						Font(FontUI).
						FontSize(13).
						FixedLineHeight(18).
						FontWeight(600).
						TextColor(ColorTextPrimary).
						SingleLine().
						Ellipsis("...")
					sub := "未运行"
					if prof.RunningCount > 0 {
						sub = fmt.Sprintf("运行 %d 端", prof.RunningCount)
					} else if prof.AccountEmail != "" {
						sub = prof.AccountEmail
					}
					ui.Text(c, sub).
						Font(FontUI).
						FontSize(11).
						FixedLineHeight(15).
						TextColor(ColorTextMuted).
						SingleLine().
						Ellipsis("...")
				})
			})

			actionLabel := "一键启动"
			if prof.IDERunning {
				actionLabel = "再开 IDE"
			} else if prof.DesktopRunning {
				actionLabel = "再开桌面"
			}
			btn := renderSecondaryBtn(c, actionLabel, 30)
			if prof.RunningCount == 0 {
				btn = renderPrimaryBtn(c, actionLabel, 30)
			}
			btn.FillWidth()
			if btn.Clicked() {
				pid := prof.ID
				a.runAsync(func(ctx context.Context) error {
					return a.ctrl.LaunchAllForProfile(ctx, pid)
				})
			}
		})
}

func shortTargetName(id, fallback string) string {
	switch id {
	case "antigravity":
		return "桌面版"
	case "antigravity_ide":
		return "IDE"
	case "agy":
		return "CLI (agy)"
	default:
		if fallback != "" {
			return fallback
		}
		return id
	}
}

func profileInitial(name, id string) string {
	s := name
	if s == "" {
		s = id
	}
	for _, r := range s {
		return string(r)
	}
	return "A"
}
