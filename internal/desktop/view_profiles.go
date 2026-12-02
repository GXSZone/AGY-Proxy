package desktop

import (
	"context"
	"fmt"
	"strings"

	"github.com/egoist/mygo/ui"
)

func (a *DesktopApp) renderProfilesPage(c *ui.Context, snap Snapshot, selectedID string) {
	var current *ProfileDTO
	for i := range snap.Profiles {
		if snap.Profiles[i].ID == selectedID {
			cp := snap.Profiles[i]
			current = &cp
			break
		}
	}
	if current == nil && len(snap.Profiles) > 0 {
		cp := snap.Profiles[0]
		current = &cp
	}

	ui.Row(c).Width(720).Grow(1).Gap(12).Children(func() {
		// 左栏 Account List (232×自适应)
		a.renderAccountSidebar(c, snap, selectedID, false)

		// 右栏 Workspace (476×自适应)
		ui.Column(c).
			Width(476).
			FillHeight().
			Background(ColorSurface).
			Radius(RadiusCard).
			Padding(14, 16).
			Gap(9).
			Children(func() {
				if current == nil {
					ui.Box(c).Grow(1).Center().Children(func() {
						ui.Column(c).AlignItems(ui.Center).Gap(10).Children(func() {
							ui.Text(c, "还没有隔离账号").
								Font(FontUI).FontSize(14).FontWeight(600).TextColor(ColorTextPrimary)
							ui.Text(c, "点击左侧 + 新建，通过 OAuth、本机导入或 Token 添加独立沙盒账号").
								Font(FontUI).FontSize(11).TextColor(ColorTextMuted)
							btn := renderPrimaryBtn(c, "+ 添加第一个账号", 32)
							if btn.Clicked() {
								a.enterAddAccount()
							}
						})
					})
					return
				}

				// 顶行：Profile 名 + 登录已隔离胶囊 + 一键全开
				ui.Row(c).FillWidth().Height(40).AlignItems(ui.Center).Gap(8).Children(func() {
					ui.Column(c).Grow(1).Gap(2).Children(func() {
						ui.Row(c).AlignItems(ui.Center).Gap(6).Children(func() {
							ui.Text(c, current.Name).
								Font(FontUI).FontSize(15).FixedLineHeight(21).FontWeight(700).
								TextColor(ColorTextPrimary).SingleLine().Ellipsis("...")
							badgeText := "登录已隔离"
							badgeBg := ColorSuccessSoft
							badgeFg := ColorSuccess
							if !current.HasCredentials {
								badgeText = "待登录"
								badgeBg = ColorWarningSoft
								badgeFg = ColorWarning
							}
							ui.Box(c).Background(badgeBg).Radius(RadiusPill).Padding(2, 8).Children(func() {
								ui.Text(c, badgeText).Font(FontUI).FontSize(10).FontWeight(500).TextColor(badgeFg).SingleLine()
							})
						})
						sub := "独立登录态 · 切号不串号 · 进程树定向代理"
						if current.AccountEmail != "" {
							sub = current.AccountEmail + " · " + authSourceLabel(current.AuthSource)
						}
						if current.ScopeWarning != "" {
							sub = "⚠ " + current.ScopeWarning
						}
						ui.Text(c, sub).
							Font(FontUI).FontSize(11).FixedLineHeight(15).
							TextColor(ColorTextMuted).SingleLine().Ellipsis("...")
					})

					launchAll := renderPrimaryBtn(c, "一键全开", 30)
					if launchAll.Clicked() {
						pid := current.ID
						a.runAsync(func(ctx context.Context) error {
							return a.ctrl.LaunchAllForProfile(ctx, pid)
						})
					}
				})

				// 三端行：桌面版 / IDE / CLI
				a.renderProfileTargetRow(c, current, "antigravity", "桌面版", current.DesktopRunning, current.DesktopPID)
				a.renderProfileTargetRow(c, current, "antigravity_ide", "IDE", current.IDERunning, current.IDEPID)
				a.renderProfileTargetRow(c, current, "agy", "CLI (agy)", current.CLIRunning, current.CLIPID)

				ui.Spacer(c)

				// 底部账号设置条
				ui.Row(c).
					FillWidth().
					Height(46).
					Background(ColorInputCard).
					Radius(RadiusSubCard).
					Padding(8, 12).
					Gap(8).
					AlignItems(ui.Center).
					Children(func() {
						exitLabel := "全局出口"
						if current.UpstreamMode == "custom" {
							exitLabel = fmt.Sprintf("独立 %s:%d", current.CustomUpstreamHost, current.CustomUpstreamPort)
						}
						ui.Text(c, exitLabel).
							Font(FontUI).FontSize(11).FontWeight(500).TextColor(ColorTextSecondary).
							Grow(1).SingleLine().Ellipsis("...")

						reauthBtn := renderSecondaryBtn(c, "重授权", 28)
						if reauthBtn.Clicked() {
							a.enterReauthAccount(current)
						}

						editBtn := renderSecondaryBtn(c, "编辑", 28)
						if editBtn.Clicked() {
							a.openProfileModal(current)
						}

						delBtn := renderDangerSoftBtn(c, "删除", 28)
						if delBtn.Clicked() {
							a.openDeleteModal(current.ID, current.Name)
						}
					})
			})
	})
}

func (a *DesktopApp) renderAccountSidebar(c *ui.Context, snap Snapshot, selectedID string, isAdding bool) {
	ui.Column(c).
		Width(232).
		FillHeight().
		Background(ColorSurface).
		Radius(RadiusCard).
		Padding(14).
		Gap(8).
		Children(func() {
			ui.Row(c).FillWidth().Height(28).AlignItems(ui.Center).Children(func() {
				ui.Textf(c, "账号 (%d)", len(snap.Profiles)).
					Font(FontUI).FontSize(13).FixedLineHeight(19).FontWeight(600).
					TextColor(ColorTextPrimary).Grow(1).SingleLine()

				if isAdding {
					cancelBtn := renderSecondaryBtn(c, "取消", 26)
					if cancelBtn.Clicked() {
						a.exitAddAccount()
					}
				} else {
					newBtn := renderPrimaryBtn(c, "+ 新建", 26)
					if newBtn.Clicked() {
						a.enterAddAccount()
					}
				}
			})

			ui.Scroll(c.Key("account-list-scroll")).FillWidth().Grow(1).Clip().Children(func() {
				ui.Column(c).FillWidth().Gap(6).Children(func() {
					if isAdding {
						ui.Row(c).
							FillWidth().
							Height(52).
							Background(ColorBrandSoft).
							Radius(RadiusSubCard).
							Padding(8, 10).
							Gap(9).
							AlignItems(ui.Center).
							Children(func() {
								ui.Box(c).Size(30, 30).Background(ColorAccentBlue).Radius(RadiusControl).Center().Children(func() {
									ui.Text(c, "+").Font(FontUI).FontSize(14).FontWeight(700).TextColor(ColorWhite)
								})
								ui.Column(c).Grow(1).Gap(1).Children(func() {
									ui.Text(c, "添加新账号...").
										Font(FontUI).FontSize(12).FontWeight(600).TextColor(ColorAccentBlue).SingleLine()
									ui.Text(c, "等待完成授权或导入").
										Font(FontUI).FontSize(10).TextColor(ColorTextSecondary).SingleLine()
								})
							})
					}

					for _, p := range snap.Profiles {
						prof := p
						sel := !isAdding && prof.ID == selectedID
						rowBg := ColorInputCard
						avatarBg := ColorElevated
						avatarFg := ColorTextSecondary
						if sel {
							rowBg = ColorBrandSoft
							avatarBg = ColorAccentBlue
							avatarFg = ColorWhite
						}
						btn := ui.ButtonBase(c.Key("acct-row-"+prof.ID)).
							FillWidth().
							Height(52).
							Background(rowBg).
							Radius(RadiusSubCard).
							Padding(8, 10).
							Label(prof.Name)
						btn.Children(func() {
							ui.Row(c).Fill().Gap(9).AlignItems(ui.Center).Children(func() {
								ui.Box(c).Size(30, 30).Background(avatarBg).Radius(RadiusControl).Center().Children(func() {
									ui.Text(c, profileInitial(prof.Name, prof.ID)).
										Font(FontUI).FontSize(12).FontWeight(700).TextColor(avatarFg)
								})
								ui.Column(c).Grow(1).Gap(1).Children(func() {
									ui.Text(c, prof.Name).
										Font(FontUI).FontSize(12).FontWeight(600).
										TextColor(ColorTextPrimary).SingleLine().Ellipsis("...")
									metaTxt := "待添加凭据"
									if prof.AccountEmail != "" {
										metaTxt = prof.AccountEmail
									} else if prof.HasCredentials {
										metaTxt = "已绑定凭据"
									}
									if prof.RunningCount > 0 {
										metaTxt = fmt.Sprintf("运行 %d 端 · %s", prof.RunningCount, metaTxt)
									}
									ui.Text(c, metaTxt).
										Font(FontUI).FontSize(10).TextColor(ColorTextMuted).SingleLine().Ellipsis("...")
								})
							})
						})
						if btn.Clicked() {
							a.selectProfileAndExitAdd(prof.ID)
						}
					}
				})
			})
		})
}

func (a *DesktopApp) renderProfileTargetRow(c *ui.Context, prof *ProfileDTO, tid, label string, running bool, pid int) {
	ui.Row(c).
		FillWidth().
		Height(52).
		Background(ColorInputCard).
		Radius(RadiusSubCard).
		Padding(8, 12).
		Gap(10).
		AlignItems(ui.Center).
		Children(func() {
			ui.Box(c).Size(28, 28).Background(ColorSurface).Radius(RadiusControl).Center().Children(func() {
				ui.Icon(c, targetIcon(tid)).Size(16, 16).TextColor(ColorTextPrimary)
			})
			ui.Column(c).Grow(1).Gap(1).Children(func() {
				ui.Text(c, label).Font(FontUI).FontSize(13).FontWeight(500).TextColor(ColorTextPrimary).SingleLine()
				st := "未运行"
				if running && pid > 0 {
					st = fmt.Sprintf("运行中 · PID %d", pid)
				} else if running {
					st = "运行中"
				}
				ui.Text(c, st).Font(FontUI).FontSize(11).FontFeatures("tnum").TextColor(ColorTextMuted).SingleLine()
			})

			launchTxt := "启动"
			if running {
				launchTxt = "再开"
			}
			launchBtn := renderSecondaryBtn(c.Key("launch-"+prof.ID+"-"+tid), launchTxt, 28)
			if launchBtn.Clicked() {
				profID := prof.ID
				tID := tid
				a.runAsync(func(ctx context.Context) error {
					return a.ctrl.LaunchTarget(ctx, profID, tID)
				})
			}

			if running && pid > 0 {
				stopBtn := renderDangerSoftBtn(c.Key("stop-"+prof.ID+"-"+tid), "停止", 28)
				if stopBtn.Clicked() {
					p := pid
					a.runAsync(func(ctx context.Context) error {
						return a.ctrl.StopTargetPID(ctx, p)
					})
				}
			}
		})
}

func (a *DesktopApp) renderAddAccountPage(c *ui.Context, snap Snapshot, reauthID, authURL, oauthErr, oauthFlowID, preparedFP string, localLoaded bool, sources []LocalSourceDTO) {
	mode := AuthMode(a.ui.authMode)
	curMode, curType, curHost, curPort, portValid := readAddProxyStrictFromUI(&a.ui)
	curFP := addProxyFingerprint(curMode, curType, curHost, curPort)

	if curFP != a.ui.lastAddProxyFP {
		a.ui.lastAddProxyFP = curFP
		if mode == AuthModeOAuth {
			if curMode == "custom" && (!portValid || curHost == "") {
				a.invalidateOAuthWithHint("请填写有效的独立上游地址与端口 (1-65535)")
			} else {
				a.prepareOAuthAsyncWith(reauthID, a.ui.addName, curMode, curType, curHost, curPort)
			}
		} else {
			a.invalidateOAuthWithHint("")
		}
		authURL = ""
		oauthFlowID = ""
		preparedFP = ""
	}

	ui.Row(c).Width(720).Grow(1).Gap(12).Children(func() {
		a.renderAccountSidebar(c, snap, "", true)

		ui.Column(c).
			Width(476).
			FillHeight().
			Background(ColorSurface).
			Radius(RadiusCard).
			Padding(14, 16).
			Gap(9).
			Children(func() {
				// Header: 添加账号 + 3 种模式 Segmented
				ui.Row(c).FillWidth().Height(30).AlignItems(ui.Center).Gap(8).Children(func() {
					headerTitle := "添加账号"
					if reauthID != "" {
						headerTitle = "重授权账号"
					}
					ui.Text(c, headerTitle).
						Font(FontUI).FontSize(15).FontWeight(700).TextColor(ColorTextPrimary).Grow(1).SingleLine()
					if renderSegmented(c, "add-auth-mode", &a.ui.authMode, []string{"OAuth 授权", "本机导入", "Token / JSON"}, 272, 30) {
						mode = AuthMode(a.ui.authMode)
						if mode == AuthModeOAuth && (authURL == "" || preparedFP != curFP) {
							m, t, h, p, ok := readAddProxyStrictFromUI(&a.ui)
							if m == "custom" && (!ok || h == "") {
								a.invalidateOAuthWithHint("请填写有效的独立上游地址与端口 (1-65535)")
							} else {
								a.prepareOAuthAsyncWith(reauthID, a.ui.addName, m, t, h, p)
							}
						}
						if mode == AuthModeLocal {
							a.loadLocalSourcesAsync()
						}
					}
				})

				// 名称 + 出口行
				ui.Row(c).
					FillWidth().
					Height(44).
					Background(ColorInputCard).
					Radius(RadiusSubCard).
					Padding(6, 10).
					Gap(8).
					AlignItems(ui.Center).
					Children(func() {
						ui.Text(c, "账号名称").Font(FontUI).FontSize(11).FontWeight(500).TextColor(ColorTextSecondary).SingleLine()
						ui.TextInputBase(c.Key("add-account-name"), &a.ui.addName).
							Grow(1).
							Height(30).
							Background(ColorElevated).
							Radius(RadiusControl).
							Padding(0, 10).
							Font(FontUI).
							FontSize(12).
							TextColor(ColorTextPrimary).
							Label("账号名称输入框").
							Placeholder("工作副号（可选，自动识别邮箱）").
							PlaceholderColor(ColorTextMuted)

						if renderSegmented(c, "add-exit-mode", &a.ui.addExitMode, []string{"全局出口", "独立端口"}, 134, 30) {
							m, t, h, p, ok := readAddProxyStrictFromUI(&a.ui)
							a.ui.lastAddProxyFP = addProxyFingerprint(m, t, h, p)
							if AuthMode(a.ui.authMode) == AuthModeOAuth {
								if m == "custom" && (!ok || h == "") {
									a.invalidateOAuthWithHint("请填写有效的独立上游地址与端口 (1-65535)")
								} else {
									a.prepareOAuthAsyncWith(reauthID, a.ui.addName, m, t, h, p)
								}
							} else {
								a.invalidateOAuthWithHint("")
							}
						}
					})

				if a.ui.addExitMode == 1 {
					ui.Row(c).
						FillWidth().
						Height(38).
						Background(ColorInputCard).
						Radius(RadiusSubCard).
						Padding(4, 10).
						Gap(8).
						AlignItems(ui.Center).
						Children(func() {
							renderSegmented(c, "add-custom-type", &a.ui.addCustomType, []string{"HTTP", "SOCKS5"}, 110, 28)
							ui.TextInputBase(c.Key("add-custom-host"), &a.ui.addCustomHost).
								Width(120).
								Height(28).
								Background(ColorElevated).
								Radius(RadiusControl).
								Padding(0, 8).
								Font(FontMono).
								FontSize(11).
								TextColor(ColorTextPrimary).
								Placeholder("127.0.0.1").
								PlaceholderColor(ColorTextMuted)
							ui.TextInputBase(c.Key("add-custom-port"), &a.ui.addCustomPort).
								Grow(1).
								Height(28).
								Background(ColorElevated).
								Radius(RadiusControl).
								Padding(0, 8).
								Font(FontMono).
								FontSize(11).
								TextColor(ColorTextPrimary).
								Placeholder("上游端口 (1-65535)").
								PlaceholderColor(ColorTextMuted)
						})

					// 同步响应同一帧内对自定义协议/Host/Port 的修改
					newMode, newType, newHost, newPort, newValid := readAddProxyStrictFromUI(&a.ui)
					newFP := addProxyFingerprint(newMode, newType, newHost, newPort)
					if newFP != a.ui.lastAddProxyFP {
						a.ui.lastAddProxyFP = newFP
						if mode == AuthModeOAuth {
							if !newValid || newHost == "" {
								a.invalidateOAuthWithHint("请填写有效的独立上游地址与端口 (1-65535)")
							} else {
								a.prepareOAuthAsyncWith(reauthID, a.ui.addName, newMode, newType, newHost, newPort)
							}
						} else {
							a.invalidateOAuthWithHint("")
						}
						authURL = ""
						oauthFlowID = ""
						preparedFP = ""
						curFP = newFP
					}
				}

				// 主体模式切换区域（外层自适应滚动容器，消除 statusBanner + 独立端口 + oauthErr 叠加挤压）
				ui.Scroll(c.Key(fmt.Sprintf("add-mode-scroll-%d", mode))).FillWidth().Grow(1).Clip().Children(func() {
					ui.Column(c).FillWidth().Gap(8).Children(func() {
						switch mode {
						case AuthModeOAuth:
							a.renderAddOAuthTab(c, reauthID, authURL, oauthErr, oauthFlowID, preparedFP, curFP)
						case AuthModeLocal:
							a.renderAddLocalTab(c, reauthID, localLoaded, sources)
						case AuthModeToken:
							a.renderAddTokenTab(c, reauthID)
						}
					})
				})

				// 底部常驻安全隔离提示
				ui.Box(c).
					FillWidth().
					Height(32).
					Background(ColorInputCard).
					Radius(RadiusSubCard).
					Padding(0, 12).
					AlignItems(ui.Start).
					Justify(ui.Center).
					Children(func() {
						ui.Text(c, "安全隔离 · 添加后自动绑定独立沙盒与定向本地代理出口，多号同开互不串号").
							Font(FontUI).FontSize(11).TextColor(ColorTextMuted).SingleLine().Ellipsis("...")
					})
			})
	})
}

func (a *DesktopApp) renderAddOAuthTab(c *ui.Context, reauthID, authURL, oauthErr, oauthFlowID, preparedFP, curFP string) {
	ui.Column(c).
		FillWidth().
		Background(ColorBrandSoft).
		Radius(RadiusSubCard).
		Padding(12, 14).
		Gap(8).
		Children(func() {
			ui.Row(c).AlignItems(ui.Center).Gap(8).Children(func() {
				ui.Icon(c, IconGlobe).Size(18, 18).TextColor(ColorAccentBlue)
				ui.Text(c, "使用浏览器完成 Google 官方 OAuth 授权").
					Font(FontUI).FontSize(13).FontWeight(700).TextColor(ColorTextPrimary).SingleLine()
			})
			ui.Text(c, "凭据仅保存于此账号独立沙盒，不修改软件本体且换票强制走绑定代理").
				Font(FontUI).FontSize(11).TextColor(ColorTextSecondary).SingleLine().Ellipsis("...")

			ui.Row(c).FillWidth().Gap(8).Children(func() {
				openBtn := renderPrimaryBtn(c.Key("oauth-open-browser"), "打开浏览器授权", 32)
				openBtn.Grow(1)
				if openBtn.Clicked() {
					if authURL != "" && preparedFP == curFP {
						a.mu.Lock()
						a.pendingAutoOpenURL = false
						a.pendingAutoOpenEpoch = 0
						a.mu.Unlock()
						c.OpenURL(authURL)
					} else {
						name := a.ui.addName
						exitMode, uType, host, port, valid := readAddProxyStrictFromUI(&a.ui)
						if exitMode == "custom" && (!valid || host == "") {
							a.setMessage("请填写有效的独立上游主机与端口 (1-65535)", true)
						} else {
							a.prepareOAuthAsync(reauthID, name, exitMode, uType, host, port, true)
						}
					}
				}

				copyBtn := renderSecondaryBtn(c.Key("oauth-copy-url"), "复制授权链接", 32)
				if copyBtn.Clicked() && authURL != "" && preparedFP == curFP {
					c.WriteClipboard(authURL)
					a.setMessage("已复制 OAuth 授权链接到剪贴板", false)
				}
			})

			if oauthErr != "" {
				ui.Text(c, "提示: "+oauthErr).Font(FontUI).FontSize(11).TextColor(ColorDanger).SingleLine().Ellipsis("...")
			}
		})

	ui.Row(c).
		FillWidth().
		Height(44).
		Background(ColorInputCard).
		Radius(RadiusSubCard).
		Padding(6, 10).
		Gap(8).
		AlignItems(ui.Center).
		Children(func() {
			ui.TextInputBase(c.Key("oauth-manual-callback"), &a.ui.manualCallback).
				Grow(1).
				Height(30).
				Background(ColorElevated).
				Radius(RadiusControl).
				Padding(0, 10).
				Font(FontMono).
				FontSize(11).
				TextColor(ColorTextPrimary).
				Label("手动回调输入框").
				Placeholder("未自动跳回？粘贴回调链接 http://localhost:...").
				PlaceholderColor(ColorTextMuted)

			doneBtn := renderPrimaryBtn(c.Key("oauth-submit-callback"), "完成添加", 30)
			if doneBtn.Clicked() {
				flowID := oauthFlowID
				cb := a.ui.manualCallback
				a.runAsync(func(ctx context.Context) error {
					prof, err := a.ctrl.SubmitOAuthCallback(ctx, flowID, cb)
					if err != nil {
						return err
					}
					a.mu.Lock()
					prevFlow, stopCh := a.cancelOAuthLocked()
					a.addingAccount = false
					a.reauthTargetID = ""
					a.pendingAddForm = defaultAddFormPatch("")
					a.selectedProfileID = prof.ID
					a.statusMsg = "已完成 OAuth 回调授权并更新账号沙盒"
					a.statusErr = false
					a.mu.Unlock()
					a.finishOAuthCleanup(prevFlow, stopCh)
					return nil
				})
			}
		})
}

func (a *DesktopApp) renderAddLocalTab(c *ui.Context, reauthID string, loaded bool, sources []LocalSourceDTO) {
	ui.Column(c).FillWidth().Gap(7).Children(func() {
		if !loaded && len(sources) == 0 {
			ui.Text(c, "正在探测本机只读凭据来源...").Font(FontUI).FontSize(12).TextColor(ColorTextMuted)
			return
		}
		for _, src := range sources {
			s := src
			ui.Row(c).
				FillWidth().
				Height(52).
				Background(ColorInputCard).
				Radius(RadiusSubCard).
				Padding(8, 12).
				Gap(8).
				AlignItems(ui.Center).
				Children(func() {
					ui.Column(c).Grow(1).Gap(2).Children(func() {
						ui.Text(c, s.Label).Font(FontUI).FontSize(12).FontWeight(600).
							TextColor(ColorTextPrimary).SingleLine().Ellipsis("...")
						sub := s.Warning
						if s.AccountEmail != "" {
							sub = s.AccountEmail + " · " + sub
						} else if !s.Available && sub == "" {
							sub = "未检测到可用凭据"
						}
						ui.Text(c, sub).Font(FontUI).FontSize(10).
							TextColor(ColorTextMuted).SingleLine().Ellipsis("...")
					})

					if s.Available {
						impBtn := renderPrimaryBtn(c.Key("import-src-"+s.SourceID), "导入", 28)
						if impBtn.Clicked() {
							name := a.ui.addName
							mode, uType, host, port, valid := readAddProxyStrictFromUI(&a.ui)
							if mode == "custom" && (!valid || host == "") {
								a.setMessage("请填写有效的独立上游主机与端口 (1-65535)", true)
								return
							}
							sid := s.SourceID
							targetID := reauthID
							a.runAsync(func(ctx context.Context) error {
								var prof ProfileDTO
								var err error
								if targetID != "" {
									prof, err = a.ctrl.ImportLocalSourceForTarget(ctx, targetID, sid, name, mode, uType, host, port)
								} else {
									prof, err = a.ctrl.ImportLocalSource(ctx, sid, name, mode, uType, host, port)
								}
								if err != nil {
									return err
								}
								a.mu.Lock()
								prevFlow, stopCh := a.cancelOAuthLocked()
								a.addingAccount = false
								a.reauthTargetID = ""
								a.pendingAddForm = defaultAddFormPatch("")
								a.selectedProfileID = prof.ID
								a.statusMsg = "已只读导入本机凭据至独立沙盒"
								a.statusErr = false
								a.mu.Unlock()
								a.finishOAuthCleanup(prevFlow, stopCh)
								return nil
							})
						}
					} else {
						ui.Box(c).Background(ColorElevated).Radius(RadiusControl).Padding(4, 10).Children(func() {
							ui.Text(c, "不可用").Font(FontUI).FontSize(11).TextColor(ColorTextMuted)
						})
					}
				})
		}
	})
}

func (a *DesktopApp) renderAddTokenTab(c *ui.Context, reauthID string) {
	ui.Text(c, "支持 1//... Refresh Token 或官方 JSON；严格拒绝含 ---- 分隔符的批号格式").
		Font(FontUI).FontSize(11).TextColor(ColorTextMuted).SingleLine()

	ui.TextAreaBase(c.Key("token-json-textarea"), &a.ui.tokenRawInput).
		FillWidth().
		MinHeight(104).
		Grow(1).
		Background(ColorElevated).
		Radius(RadiusControl).
		Padding(8, 10).
		Font(FontMono).
		FontSize(11).
		TextColor(ColorTextPrimary).
		Label("Token输入区").
		Placeholder("粘贴 1//... Refresh Token（支持多行，最多 20 条）或 jetski-standalone-oauth-token JSON").
		PlaceholderColor(ColorTextMuted)

	ui.Row(c).FillWidth().Height(32).AlignItems(ui.Center).Gap(8).Children(func() {
		ui.Text(c, "刷新将严格串行 ≥300ms 并强制经由绑定代理出站").
			Font(FontUI).FontSize(10).TextColor(ColorTextMuted).Grow(1).SingleLine()

		impBtn := renderPrimaryBtn(c.Key("token-import-submit"), "验证并添加", 30)
		if impBtn.Clicked() {
			raw := a.ui.tokenRawInput
			name := a.ui.addName
			mode, uType, host, port, valid := readAddProxyStrictFromUI(&a.ui)
			if mode == "custom" && (!valid || host == "") {
				a.setMessage("请填写有效的独立上游主机与端口 (1-65535)", true)
				return
			}
			targetID := reauthID
			a.runAsync(func(ctx context.Context) error {
				res, err := a.ctrl.ImportTokensOrJSON(ctx, TokenImportRequest{
					TargetProfileID: targetID,
					AccountName:     name,
					RawInput:        raw,
					UpstreamMode:    mode,
					CustomType:      uType,
					CustomHost:      host,
					CustomPort:      port,
					VerifyOnline:    true,
				})
				if err != nil {
					return err
				}
				a.mu.Lock()
				prevFlow, stopCh := a.cancelOAuthLocked()
				a.addingAccount = false
				a.reauthTargetID = ""
				a.pendingAddForm = defaultAddFormPatch("")
				a.pendingTokenSet = true
				a.pendingTokenVal = ""
				if len(res.Profiles) > 0 {
					a.selectedProfileID = res.Profiles[0].ID
				}
				a.statusMsg = fmt.Sprintf("成功导入 %d 个账号沙盒", res.ImportedCount)
				if len(res.Warnings) > 0 {
					a.statusMsg += "（" + strings.Join(res.Warnings, "; ") + "）"
				}
				a.statusErr = false
				a.mu.Unlock()
				a.finishOAuthCleanup(prevFlow, stopCh)
				return nil
			})
		}
	})
}

func (a *DesktopApp) openProfileModal(prof *ProfileDTO) {
	a.ui.profileModalOpen = true
	a.ui.profileModalID = prof.ID
	a.ui.profileModalName = prof.Name
	a.ui.profileModalNote = prof.Note
	a.ui.profileModalUser = prof.CustomUpstreamUser
	a.ui.profileModalPass = ""
	a.ui.profileModalHasPass = prof.CustomUpstreamPassSet
	a.ui.profileModalClearPass = false
	a.ui.profileModalInheritGit = prof.InheritGitSSH
	a.ui.profileModalLocalization = prof.LocalizationEnabled
	a.ui.profileModalErr = ""
	a.mu.Lock()
	a.pendingModalClose = false
	a.pendingModalErrSet = false
	a.pendingModalErrVal = ""
	a.mu.Unlock()
	if prof.UpstreamMode == "custom" {
		a.ui.profileModalMode = 1
	} else {
		a.ui.profileModalMode = 0
	}
	if prof.CustomUpstreamType == "socks5" {
		a.ui.profileModalType = 1
	} else {
		a.ui.profileModalType = 0
	}
	a.ui.profileModalHost = prof.CustomUpstreamHost
	if a.ui.profileModalHost == "" {
		a.ui.profileModalHost = "127.0.0.1"
	}
	if prof.CustomUpstreamPort > 0 {
		a.ui.profileModalPort = fmt.Sprintf("%d", prof.CustomUpstreamPort)
	} else {
		a.ui.profileModalPort = ""
	}
}

func (a *DesktopApp) openDeleteModal(id, name string) {
	a.ui.deleteModalOpen = true
	a.ui.deleteModalID = id
	a.ui.deleteModalName = name
	if strings.TrimSpace(a.ui.deleteModalName) == "" {
		a.ui.deleteModalName = id
	}
	a.ui.deleteModalErr = ""
	a.mu.Lock()
	a.pendingDeleteClose = false
	a.pendingDeleteErrSet = false
	a.pendingDeleteErrVal = ""
	a.mu.Unlock()
}

func (a *DesktopApp) renderProfileEditModal(c *ui.Context) {
	ui.DialogBase(c.Key("profile-edit-dialog"), &a.ui.profileModalOpen, func(backdrop ui.Element, panel ui.Element) {
		backdrop.Background(ColorBackdrop)
		panel.Width(460).MaxHeight(398).Background(ColorSurface).Radius(RadiusCard).Padding(14, 16).Gap(9).
			Shadow(0, 10, 30, -4, ColorPopoverShadow).
			Children(func() {
				ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(8).Children(func() {
					ui.Text(c, "编辑账号档案与代理出口").Font(FontUI).FontSize(15).FontWeight(700).TextColor(ColorTextPrimary).Grow(1).SingleLine()
					ui.Box(c).Background(ColorElevated).Radius(RadiusPill).Padding(2, 8).Children(func() {
						ui.Text(c, "ID: "+a.ui.profileModalID).Font(FontMono).FontSize(10).TextColor(ColorTextSecondary).SingleLine()
					})
				})

				ui.Row(c).FillWidth().Gap(8).Children(func() {
					ui.Column(c).Grow(1).Gap(3).Children(func() {
						ui.Text(c, "显示名称").Font(FontUI).FontSize(11).TextColor(ColorTextMuted).SingleLine()
						ui.TextInputBase(c.Key("modal-profile-name"), &a.ui.profileModalName).
							FillWidth().Height(30).Background(ColorElevated).Radius(RadiusControl).Padding(0, 10).
							Font(FontUI).FontSize(12).TextColor(ColorTextPrimary).Label("编辑显示名称")
					})
					ui.Column(c).Grow(1).Gap(3).Children(func() {
						ui.Text(c, "备注标签").Font(FontUI).FontSize(11).TextColor(ColorTextMuted).SingleLine()
						ui.TextInputBase(c.Key("modal-profile-note"), &a.ui.profileModalNote).
							FillWidth().Height(30).Background(ColorElevated).Radius(RadiusControl).Padding(0, 10).
							Font(FontUI).FontSize(12).TextColor(ColorTextPrimary).Label("编辑备注标签").
							Placeholder("可选备注").PlaceholderColor(ColorTextMuted)
					})
				})

				ui.Column(c).FillWidth().Gap(4).Children(func() {
					ui.Text(c, "代理出口模式").Font(FontUI).FontSize(11).TextColor(ColorTextMuted).SingleLine()
					renderSegmented(c, "modal-exit-mode", &a.ui.profileModalMode, []string{"跟随全局出口", "独立专属端口"}, 428, 28)
				})

				if a.ui.profileModalMode == 1 {
					ui.Row(c).FillWidth().Gap(6).Children(func() {
						renderSegmented(c, "modal-up-type", &a.ui.profileModalType, []string{"HTTP", "SOCKS5"}, 110, 28)
						ui.TextInputBase(c.Key("modal-up-host"), &a.ui.profileModalHost).
							Width(170).Height(28).Background(ColorElevated).Radius(RadiusControl).Padding(0, 8).
							Font(FontMono).FontSize(11).TextColor(ColorTextPrimary).Placeholder("127.0.0.1").PlaceholderColor(ColorTextMuted)
						ui.TextInputBase(c.Key("modal-up-port"), &a.ui.profileModalPort).
							Grow(1).Height(28).Background(ColorElevated).Radius(RadiusControl).Padding(0, 8).
							Font(FontMono).FontSize(11).TextColor(ColorTextPrimary).Placeholder("端口").PlaceholderColor(ColorTextMuted)
					})
					ui.Row(c).FillWidth().Gap(6).AlignItems(ui.Center).Children(func() {
						ui.TextInputBase(c.Key("modal-up-user"), &a.ui.profileModalUser).
							Width(138).Height(28).Background(ColorElevated).Radius(RadiusControl).Padding(0, 8).
							Font(FontMono).FontSize(11).TextColor(ColorTextPrimary).Label("代理用户名").
							Placeholder("用户名（可选）").PlaceholderColor(ColorTextMuted)
						passHint := "代理密码（可选）"
						if a.ui.profileModalHasPass && !a.ui.profileModalClearPass {
							passHint = "已设密码，留空保持"
						}
						ui.TextInputBase(c.Key("modal-up-pass"), &a.ui.profileModalPass).
							Password().
							Grow(1).Height(28).Background(ColorElevated).Radius(RadiusControl).Padding(0, 8).
							Font(FontMono).FontSize(11).TextColor(ColorTextPrimary).Label("代理密码").
							Placeholder(passHint).PlaceholderColor(ColorTextMuted)
						if a.ui.profileModalHasPass && a.ui.profileModalPass == "" {
							clrLabel := "清空密码"
							var clrBtn ui.Element
							if a.ui.profileModalClearPass {
								clrLabel = "恢复保留"
								clrBtn = renderDangerSoftBtn(c.Key("modal-clear-pass"), clrLabel, 28)
							} else {
								clrBtn = renderSecondaryBtn(c.Key("modal-clear-pass"), clrLabel, 28)
							}
							if clrBtn.Clicked() {
								a.ui.profileModalClearPass = !a.ui.profileModalClearPass
							}
						}
					})
				}

				ui.Row(c).FillWidth().Height(28).AlignItems(ui.Center).Gap(14).Children(func() {
					ui.Row(c).AlignItems(ui.Center).Gap(6).Children(func() {
						ui.Text(c, "继承宿主 Git/SSH").Font(FontUI).FontSize(11).TextColor(ColorTextSecondary).SingleLine()
						renderSwitch(c, "modal-inherit-git", &a.ui.profileModalInheritGit, "继承宿主 Git/SSH")
					})
					ui.Row(c).AlignItems(ui.Center).Gap(6).Children(func() {
						ui.Text(c, "继承中文汉化").Font(FontUI).FontSize(11).TextColor(ColorTextSecondary).SingleLine()
						renderSwitch(c, "modal-i18n", &a.ui.profileModalLocalization, "继承中文汉化")
					})
				})

				if a.ui.profileModalErr != "" {
					ui.Text(c, a.ui.profileModalErr).Font(FontUI).FontSize(11).TextColor(ColorDanger).SingleLine().Ellipsis("...")
				}

				ui.Row(c).FillWidth().Gap(8).Children(func() {
					delBtn := renderDangerSoftBtn(c, "删除档案", 32)
					if delBtn.Clicked() {
						pid := a.ui.profileModalID
						pname := a.ui.profileModalName
						a.ui.profileModalOpen = false
						a.ui.profileModalErr = ""
						a.ui.profileModalPass = ""
						a.openDeleteModal(pid, pname)
					}
					ui.Spacer(c)
					cancelBtn := renderSecondaryBtn(c.Key("modal-edit-cancel"), "取消", 32)
					if cancelBtn.Clicked() {
						a.ui.profileModalOpen = false
						a.ui.profileModalErr = ""
						a.ui.profileModalPass = ""
					}
					saveBtn := renderPrimaryBtn(c.Key("modal-edit-save"), "保存", 32)
					if saveBtn.Clicked() {
						pid := a.ui.profileModalID
						newName := strings.TrimSpace(a.ui.profileModalName)
						if newName == "" {
							a.ui.profileModalErr = "显示名称不能为空"
							a.setMessage(a.ui.profileModalErr, true)
							return
						}
						mode := "global"
						uType, host, port := "", "", 0
						uUser, uPass := "", ""
						clearPass := false
						if a.ui.profileModalMode == 1 {
							mode = "custom"
							uType = "http"
							if a.ui.profileModalType == 1 {
								uType = "socks5"
							}
							host = strings.TrimSpace(a.ui.profileModalHost)
							parsedPort, ok := parseStrictPort(a.ui.profileModalPort)
							if host == "" || !ok {
								a.ui.profileModalErr = "custom_upstream is required or invalid port (1-65535)"
								a.setMessage(a.ui.profileModalErr, true)
								return
							}
							port = parsedPort
							uUser = strings.TrimSpace(a.ui.profileModalUser)
							uPass = a.ui.profileModalPass
							clearPass = a.ui.profileModalClearPass
						}
						req := ProfileUpdateRequest{
							ProfileID:           pid,
							Name:                newName,
							Note:                strings.TrimSpace(a.ui.profileModalNote),
							UpstreamMode:        mode,
							CustomType:          uType,
							CustomHost:          host,
							CustomPort:          port,
							CustomUser:          uUser,
							CustomPass:          uPass,
							ClearPassword:       clearPass,
							InheritGitSSH:       a.ui.profileModalInheritGit,
							LocalizationEnabled: a.ui.profileModalLocalization,
						}
						a.ui.profileModalErr = ""
						a.runAsync(func(ctx context.Context) error {
							if err := a.ctrl.SaveProfileEdit(ctx, req); err != nil {
								a.mu.Lock()
								a.pendingModalErrSet = true
								a.pendingModalErrVal = err.Error()
								a.mu.Unlock()
								return err
							}
							a.mu.Lock()
							a.pendingModalClose = true
							a.pendingModalErrSet = false
							a.pendingModalErrVal = ""
							a.statusMsg = "已保存账号档案修改"
							a.statusErr = false
							a.mu.Unlock()
							return nil
						})
					}
				})
			})
	})
}

func (a *DesktopApp) renderProfileDeleteModal(c *ui.Context) {
	ui.DialogBase(c.Key("profile-delete-dialog"), &a.ui.deleteModalOpen, func(backdrop ui.Element, panel ui.Element) {
		backdrop.Background(ColorBackdrop)
		panel.Width(380).Background(ColorSurface).Radius(RadiusCard).Padding(18).Gap(10).
			Shadow(0, 10, 30, -4, ColorPopoverShadow).
			Children(func() {
				ui.Text(c, "确认删除账号档案").Font(FontUI).FontSize(15).FontWeight(700).TextColor(ColorTextPrimary)
				ui.Textf(c, "确定删除「%s」(%s) 及其独立沙盒配置吗？", a.ui.deleteModalName, a.ui.deleteModalID).
					Font(FontUI).FontSize(12).TextColor(ColorTextPrimary)
				ui.Text(c, "操作仅清理 AGY-Proxy 沙盒与托管网关，绝不修改官方软件本体；若有运行中实例请先停止。").
					Font(FontUI).FontSize(11).TextColor(ColorTextMuted)

				if a.ui.deleteModalErr != "" {
					ui.Text(c, a.ui.deleteModalErr).Font(FontUI).FontSize(11).TextColor(ColorDanger)
				}

				ui.Row(c).FillWidth().Gap(8).Children(func() {
					ui.Spacer(c)
					cancelBtn := renderSecondaryBtn(c.Key("modal-del-cancel"), "取消", 32)
					if cancelBtn.Clicked() {
						a.ui.deleteModalOpen = false
						a.ui.deleteModalErr = ""
					}
					confirmBtn := renderDangerSoftBtn(c.Key("modal-del-confirm"), "确认删除", 32)
					if confirmBtn.Clicked() {
						pid := a.ui.deleteModalID
						a.ui.deleteModalErr = ""
						a.runAsync(func(ctx context.Context) error {
							if err := a.ctrl.DeleteProfile(ctx, pid); err != nil {
								a.mu.Lock()
								a.pendingDeleteErrSet = true
								a.pendingDeleteErrVal = err.Error()
								a.mu.Unlock()
								return err
							}
							a.mu.Lock()
							a.pendingDeleteClose = true
							a.pendingDeleteErrSet = false
							a.pendingDeleteErrVal = ""
							a.statusMsg = "已删除账号档案: " + pid
							a.statusErr = false
							a.mu.Unlock()
							return nil
						})
					}
				})
			})
	})
}

func authSourceLabel(src string) string {
	switch src {
	case "oauth":
		return "OAuth 授权"
	case "local_import":
		return "本机导入"
	case "token_import":
		return "Token 导入"
	default:
		return "手动配置"
	}
}
