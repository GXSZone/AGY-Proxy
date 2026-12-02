package desktop

import (
	"fmt"

	"github.com/egoist/mygo/ui"
)

// MainView 为 760×432 主窗口的纯 Go GPU 自绘入口函数。
func (a *DesktopApp) MainView(c *ui.Context) {
	a.bindMainServices(c)

	a.mu.Lock()
	if a.ui.syncedTabSeq != a.tabSeq {
		a.ui.tab = a.tab
		a.ui.syncedTabSeq = a.tabSeq
	}
	if a.pendingAddForm != nil {
		p := a.pendingAddForm
		a.ui.authMode = p.authMode
		a.ui.addName = p.name
		a.ui.addExitMode = p.exitMode
		a.ui.addCustomType = p.customType
		a.ui.addCustomHost = p.customHost
		a.ui.addCustomPort = p.customPort
		a.ui.manualCallback = p.manualCallback
		a.ui.tokenRawInput = p.tokenRawInput
		a.ui.lastAddProxyFP = addProxyFingerprintFromUI(&a.ui)
		a.pendingAddForm = nil
	}
	if a.pendingTokenSet {
		a.ui.tokenRawInput = a.pendingTokenVal
		a.pendingTokenVal = ""
		a.pendingTokenSet = false
	}
	if a.pendingModalClose {
		a.ui.profileModalOpen = false
		a.ui.profileModalErr = ""
		a.ui.profileModalPass = ""
		a.pendingModalClose = false
	}
	if a.pendingModalErrSet {
		a.ui.profileModalErr = a.pendingModalErrVal
		a.pendingModalErrVal = ""
		a.pendingModalErrSet = false
	}
	if a.pendingDeleteClose {
		a.ui.deleteModalOpen = false
		a.ui.deleteModalErr = ""
		a.pendingDeleteClose = false
	}
	if a.pendingDeleteErrSet {
		a.ui.deleteModalErr = a.pendingDeleteErrVal
		a.pendingDeleteErrVal = ""
		a.pendingDeleteErrSet = false
	}
	if a.ui.syncedSetSeq != a.settingsSyncSeq {
		a.ui.manualUpType = a.snapUpType
		a.ui.manualUpAddr = a.snapUpAddr
		a.ui.overrideDesktop = a.snapOvrDesktop
		a.ui.overrideIDE = a.snapOvrIDE
		a.ui.overrideCLI = a.snapOvrCLI
		a.ui.syncedSetSeq = a.settingsSyncSeq
	}
	a.addName = a.ui.addName
	a.advancedOpen = a.ui.advancedOpen

	tab := TabIndex(a.ui.tab)
	adding := a.addingAccount
	reauthID := a.reauthTargetID
	snap := a.snap
	hooks := a.hooks
	msg := a.statusMsg
	msgErr := a.statusErr
	selectedID := a.selectedProfileID
	integrityDisplay := a.integrityDisplay
	authURL := a.oauthAuthURL
	oauthErr := a.oauthErr
	oauthFlowID := a.oauthFlowID
	preparedFP := a.oauthPreparedFP
	var autoOpenURL string
	if a.pendingAutoOpenURL && a.pendingAutoOpenEpoch == a.oauthEpoch && a.addingAccount && tab == TabProfiles && authURL != "" && preparedFP == addProxyFingerprintFromUI(&a.ui) {
		autoOpenURL = authURL
		a.pendingAutoOpenURL = false
		a.pendingAutoOpenEpoch = 0
	}
	localLoaded := a.localSourcesLoaded
	sources := append([]LocalSourceDTO(nil), a.localSources...)
	a.mu.Unlock()

	if autoOpenURL != "" {
		c.OpenURL(autoOpenURL)
	}

	ui.Column(c).
		Size(WindowWidth, WindowHeight).
		Background(ColorCanvas).
		Padding(14, 20, 16, 20).
		Gap(10).
		Children(func() {
			a.renderTopHeader(c, snap, hooks)

			if msg != "" {
				a.renderStatusBanner(c, msg, msgErr)
			}

			switch tab {
			case TabOverview:
				a.renderOverviewPage(c, snap)
			case TabProfiles:
				if adding {
					a.renderAddAccountPage(c, snap, reauthID, authURL, oauthErr, oauthFlowID, preparedFP, localLoaded, sources)
				} else {
					a.renderProfilesPage(c, snap, selectedID)
				}
			case TabI18n:
				a.renderI18nPage(c, snap)
			case TabSettings:
				a.renderSettingsPage(c, snap)
			}

			a.renderAdvancedDrawerModal(c, snap, integrityDisplay)
			a.renderProfileEditModal(c)
			a.renderProfileDeleteModal(c)
			a.renderBoundariesModal(c, snap)
		})

	a.mu.Lock()
	a.addName = a.ui.addName
	a.advancedOpen = a.ui.advancedOpen
	a.mu.Unlock()
}

func (a *DesktopApp) renderTopHeader(c *ui.Context, snap Snapshot, hooks HostHooks) {
	ui.Row(c).
		Width(720).
		Height(35).
		AlignItems(ui.Center).
		DragWindow().
		Children(func() {
			// LeftSlot: Brand Logo + 名称
			ui.Row(c).Width(175).Height(34).AlignItems(ui.Center).Gap(8).Children(func() {
				ui.Box(c).
					Size(26, 26).
					Background(ColorBrandPrimary).
					Radius(RadiusControl).
					Center().
					Children(func() {
						ui.Icon(c, IconBrand).Size(15, 15).TextColor(ColorWhite)
					})
				ui.Text(c, "AGY-Proxy").
					Font(FontUI).
					FontSize(13).
					FixedLineHeight(19).
					FontWeight(600).
					TextColor(ColorTextPrimary).
					SingleLine()
			})

			// CenterSlot: 4 个 Tab 导航
			ui.Box(c).Grow(1).Center().Children(func() {
				tabNames := []string{"总览", "账号多开", "汉化", "设置"}
				tabs := ui.TabsBase(c, &a.ui.tab, len(tabNames))
				tabs.List.
					Background(ColorElevated).
					Padding(3).
					Gap(2).
					Radius(RadiusTabTray).
					Height(34).
					AlignItems(ui.Center).
					Children(func() {
						for i, name := range tabNames {
							active := i == a.ui.tab
							tb := tabs.Tab(i).
								Padding(5, 12).
								Radius(RadiusTabActive).
								Height(28).
								Center()
							if active {
								tb.Background(ColorSurface)
							}
							tb.Children(func() {
								col := ColorTextMuted
								weight := 400
								if active {
									col = ColorTextPrimary
									weight = 500
								}
								ui.Text(c, name).
									Font(FontUI).
									FontSize(12).
									FixedLineHeight(17).
									FontWeight(weight).
									TextColor(col).
									SingleLine()
							})
						}
					})
				if tabs.List.Changed() {
					a.setTabFromUI(TabIndex(a.ui.tab))
				}
			})

			// RightSlot: 实时状态胶囊 + 最小化 + 关闭
			ui.Row(c).
				Width(175).
				Height(34).
				Justify(ui.End).
				AlignItems(ui.Center).
				Gap(6).
				Children(func() {
					pillBg, pillFg, dotCol, label := headerStatusBadge(snap)
					ui.Row(c).
						Background(pillBg).
						Padding(4, 9).
						Radius(RadiusPill).
						AlignItems(ui.Center).
						Gap(5).
						Children(func() {
							ui.Box(c).Size(6, 6).Background(dotCol).Radius(RadiusPill)
							ui.Text(c, label).
								Font(FontUI).
								FontSize(11).
								FixedLineHeight(16).
								FontWeight(500).
								FontFeatures("tnum").
								TextColor(pillFg).
								SingleLine()
						})

					minBtn := ui.ButtonBase(c).
						Size(24, 24).
						Background(ColorElevated).
						Radius(RadiusPill).
						Center().
						Label("最小化")
					minBtn.Children(func() {
						ui.Text(c, "—").Font(FontUI).FontSize(11).TextColor(ColorTextSecondary)
					})
					if minBtn.Clicked() && hooks.Minimize != nil {
						hooks.Minimize()
					}

					clsBtn := ui.ButtonBase(c).
						Size(24, 24).
						Background(ColorElevated).
						Radius(RadiusPill).
						Center().
						Label("关闭窗口")
					clsBtn.Children(func() {
						ui.Text(c, "✕").Font(FontUI).FontSize(11).TextColor(ColorTextSecondary)
					})
					if clsBtn.Clicked() {
						if snap.CloseToTray && hooks.Hide != nil {
							hooks.Hide()
						} else if hooks.Quit != nil {
							hooks.Quit()
						}
					}
				})
		})
}

func (a *DesktopApp) renderStatusBanner(c *ui.Context, msg string, isErr bool) {
	bg := ColorSuccessSoft
	fg := ColorSuccess
	if isErr {
		bg = ColorDangerSoft
		fg = ColorDanger
	}
	ui.Row(c).
		Width(720).
		Background(bg).
		Radius(RadiusControl).
		Padding(5, 10).
		AlignItems(ui.Center).
		Justify(ui.End).
		Children(func() {
			ui.Text(c, msg).
				Font(FontUI).
				FontSize(11).
				FixedLineHeight(15).
				TextColor(fg).
				Grow(1).
				SingleLine().
				Ellipsis("...")
			closeBtn := ui.ButtonBase(c).Padding(0, 6).Label("清除提示")
			closeBtn.Children(func() {
				ui.Text(c, "✕").Font(FontUI).FontSize(10).TextColor(fg)
			})
			if closeBtn.Clicked() {
				a.setMessage("", false)
			}
		})
}

func headerStatusBadge(snap Snapshot) (bg, fg, dot ui.Color, label string) {
	if !snap.GatewayRunning {
		return ColorWarningSoft, ColorWarning, ColorWarning, "已暂停"
	}
	if snap.HealthStatus == "error" {
		return ColorDangerSoft, ColorDanger, ColorDanger, "异常"
	}
	if snap.LatencyMs > 0 {
		return ColorSuccessSoft, ColorSuccess, ColorSuccess, fmt.Sprintf("%d ms", snap.LatencyMs)
	}
	return ColorSuccessSoft, ColorSuccess, ColorSuccess, "就绪"
}

func renderSwitch(c *ui.Context, key any, on *bool, label string) bool {
	sw := ui.SwitchBase(c.Key(key), on).
		Size(40, 22).
		Radius(RadiusPill).
		Padding(2).
		AlignItems(ui.Center).
		Label(label)
	if *on {
		sw.Background(ColorAccentBlue).Justify(ui.End)
	} else {
		sw.Background(ColorBorderStrong).Justify(ui.Start)
	}
	sw.Children(func() {
		ui.Box(c).Size(18, 18).Background(ColorWhite).Radius(RadiusPill)
	})
	return sw.Changed()
}

func renderSegmented(c *ui.Context, key any, selected *int, labels []string, w float32, h float32) bool {
	seg := ui.SegmentedBase(c.Key(key), selected, len(labels))
	track := seg.Track.
		Background(ColorElevated).
		Padding(3).
		Gap(2).
		Radius(RadiusControl).
		Height(h).
		AlignItems(ui.Center)
	if w > 0 {
		track.Width(w)
	}
	track.Children(func() {
		for i, lbl := range labels {
			active := i == *selected
			item := seg.Segment(i).
				Grow(1).
				FillHeight().
				Radius(RadiusSegActive).
				Padding(0, 8).
				Center()
			if active {
				item.Background(ColorSurface)
			}
			item.Children(func() {
				col := ColorTextMuted
				weight := 400
				if active {
					col = ColorTextPrimary
					weight = 500
				}
				ui.Text(c, lbl).
					Font(FontUI).
					FontSize(11).
					FixedLineHeight(15).
					FontWeight(weight).
					TextColor(col).
					SingleLine()
			})
		}
	})
	return seg.Track.Changed()
}

func renderPrimaryBtn(c *ui.Context, label string, h float32) ui.Element {
	btn := ui.ButtonBase(c).
		Background(ColorBrandPrimary).
		Radius(RadiusControl).
		Padding(0, 12).
		Height(h).
		Center().
		Label(label)
	btn.Children(func() {
		ui.Text(c, label).
			Font(FontUI).
			FontSize(12).
			FixedLineHeight(17).
			FontWeight(500).
			TextColor(ColorWhite).
			SingleLine()
	})
	return btn
}

func renderSecondaryBtn(c *ui.Context, label string, h float32) ui.Element {
	btn := ui.ButtonBase(c).
		Background(ColorElevated).
		Radius(RadiusControl).
		Padding(0, 10).
		Height(h).
		Center().
		Label(label)
	btn.Children(func() {
		ui.Text(c, label).
			Font(FontUI).
			FontSize(12).
			FixedLineHeight(17).
			FontWeight(500).
			TextColor(ColorTextPrimary).
			SingleLine()
	})
	return btn
}

func renderDangerSoftBtn(c *ui.Context, label string, h float32) ui.Element {
	btn := ui.ButtonBase(c).
		Background(ColorDangerSoft).
		Radius(RadiusControl).
		Padding(0, 10).
		Height(h).
		Center().
		Label(label)
	btn.Children(func() {
		ui.Text(c, label).
			Font(FontUI).
			FontSize(12).
			FixedLineHeight(17).
			FontWeight(500).
			TextColor(ColorDanger).
			SingleLine()
	})
	return btn
}

func targetIcon(id string) *ui.SVG {
	switch id {
	case "antigravity":
		return IconDesktop
	case "antigravity_ide":
		return IconIDE
	case "agy":
		return IconTerminal
	default:
		return IconOverview
	}
}

func formatBytesShort(b int64) string {
	if b <= 0 {
		return "0 B"
	}
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	units := []string{"KB", "MB", "GB", "TB"}
	if exp >= len(units) {
		exp = len(units) - 1
	}
	return fmt.Sprintf("%.1f %s", float64(b)/float64(div), units[exp])
}
