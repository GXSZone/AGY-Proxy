package desktop

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/egoist/mygo/ui"
)

func (a *DesktopApp) renderSettingsPage(c *ui.Context, snap Snapshot) {
	ui.Column(c).Width(720).Grow(1).Gap(10).Children(func() {
		// Settings Grid: 左卡 354 + Gap 12 + 右卡 354 = 720
		ui.Row(c).Width(720).Height(259).Gap(12).Children(func() {
			a.renderSettingsRoutineCard(c, snap)
			a.renderSettingsProxyCard(c, snap)
		})

		// Advanced Bar (720×38)
		advBtn := ui.ButtonBase(c.Key("advanced-drawer-trigger")).
			Width(720).
			Height(38).
			Background(ColorSurface).
			Radius(RadiusSubCard).
			Padding(0, 16).
			Label("高级选项")
		advBtn.Children(func() {
			ui.Row(c).Fill().AlignItems(ui.Center).Children(func() {
				ui.Text(c, "▸ 高级选项（手动指定安装路径 / 代理连接日志 / SHA-256 校验）").
					Font(FontUI).FontSize(12).FontWeight(500).TextColor(ColorTextPrimary).Grow(1).SingleLine()
				ui.Text(c, "修改即自动保存").
					Font(FontUI).FontSize(11).FontWeight(500).TextColor(ColorSuccess).SingleLine()
			})
		})
		if advBtn.Clicked() {
			a.ui.advancedOpen = true
		}
	})
}

func (a *DesktopApp) renderSettingsRoutineCard(c *ui.Context, snap Snapshot) {
	ui.Column(c).
		Width(354).
		Height(259).
		Background(ColorSurface).
		Radius(RadiusCard).
		Padding(16).
		Gap(9).
		Children(func() {
			ui.Text(c, "日常使用").
				Font(FontUI).FontSize(14).FixedLineHeight(20).FontWeight(700).
				TextColor(ColorTextPrimary).SingleLine()

			// 行 1：开机自动运行
			ui.Row(c).FillWidth().Height(58).Background(ColorInputCard).Radius(RadiusSubCard).
				Padding(11, 14).AlignItems(ui.Center).Children(func() {
				ui.Column(c).Grow(1).Gap(2).Children(func() {
					ui.Text(c, "开机自动运行").Font(FontUI).FontSize(13).FontWeight(500).TextColor(ColorTextPrimary).SingleLine()
					ui.Text(c, "受沙盒 NO_REGISTRY 标志安全守卫").Font(FontUI).FontSize(11).TextColor(ColorTextMuted).SingleLine()
				})
				autoOn := snap.AutoStart
				if renderSwitch(c, "settings-autostart-sw", &autoOn, "开机自动运行") {
					en := autoOn
					a.runAsync(func(ctx context.Context) error {
						return a.ctrl.SetAutoStart(ctx, en)
					})
				}
			})

			// 行 2：关闭窗口时
			ui.Row(c).FillWidth().Height(58).Background(ColorInputCard).Radius(RadiusSubCard).
				Padding(11, 14).AlignItems(ui.Center).Children(func() {
				ui.Column(c).Grow(1).Gap(2).Children(func() {
					ui.Text(c, "关闭窗口时").Font(FontUI).FontSize(13).FontWeight(500).TextColor(ColorTextPrimary).SingleLine()
					ui.Text(c, "最小化托盘不中断本地代理").Font(FontUI).FontSize(11).TextColor(ColorTextMuted).SingleLine()
				})
				closeIdx := 1
				if snap.CloseToTray {
					closeIdx = 0
				}
				if renderSegmented(c, "settings-close-seg", &closeIdx, []string{"托盘", "退出"}, 92, 30) {
					toTray := closeIdx == 0
					a.runAsync(func(ctx context.Context) error {
						return a.ctrl.SetCloseToTray(ctx, toTray)
					})
				}
			})

			// 行 3：故障排查
			ui.Row(c).FillWidth().Height(58).Background(ColorInputCard).Radius(RadiusSubCard).
				Padding(11, 14).Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Column(c).Grow(1).Gap(2).Children(func() {
					ui.Text(c, "故障排查").Font(FontUI).FontSize(13).FontWeight(500).TextColor(ColorTextPrimary).SingleLine()
					ui.Text(c, "恢复默认配置或修复隔离环境").Font(FontUI).FontSize(11).TextColor(ColorTextMuted).SingleLine()
				})
				resetBtn := renderSecondaryBtn(c.Key("settings-reset-btn"), "重置", 28)
				if resetBtn.Clicked() {
					a.runAsync(func(ctx context.Context) error {
						if err := a.ctrl.ResetConfig(ctx); err != nil {
							return err
						}
						a.setMessage("已重置为安全默认配置", false)
						return nil
					})
				}
				fixBtn := renderSecondaryBtn(c.Key("settings-repair-btn"), "修复", 28)
				if fixBtn.Clicked() {
					a.runAsync(func(ctx context.Context) error {
						msg, err := a.ctrl.RepairEnvironment(ctx)
						if err != nil {
							return err
						}
						a.setMessage(msg, false)
						return nil
					})
				}
			})
		})
}

func (a *DesktopApp) renderSettingsProxyCard(c *ui.Context, snap Snapshot) {
	ui.Column(c).
		Width(354).
		Height(259).
		Background(ColorSurface).
		Radius(RadiusCard).
		Padding(16).
		Gap(9).
		Children(func() {
			ui.Row(c).FillWidth().Height(24).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "代理出口（免 TUN 定向本地代理）").
					Font(FontUI).FontSize(13).FontWeight(700).TextColor(ColorTextPrimary).Grow(1).SingleLine()
				scanBtn := renderSecondaryBtn(c.Key("settings-scan-btn"), "扫描", 24)
				if scanBtn.Clicked() {
					a.runAsync(func(ctx context.Context) error {
						newSnap, err := a.ctrl.RunDiagnostics(ctx, true)
						if err != nil {
							return err
						}
						a.mu.Lock()
						a.applySnapshotLocked(newSnap)
						a.statusMsg = fmt.Sprintf("扫描完成，发现 %d 个本地候选端口", len(newSnap.DiscoveredProxies))
						a.statusErr = false
						a.mu.Unlock()
						return nil
					})
				}
			})

			// 候选列表（最多展示 2 条，无写死私人端口）
			ui.Column(c).FillWidth().Height(124).Gap(6).Children(func() {
				if len(snap.DiscoveredProxies) == 0 {
					ui.Box(c).Fill().Background(ColorInputCard).Radius(RadiusSubCard).Padding(12).Center().Children(func() {
						ui.Text(c, "点击右上角「扫描」自动发现本地代理，或在下方手动填写").
							Font(FontUI).FontSize(11).TextColor(ColorTextMuted)
					})
				} else {
					limit := 2
					if len(snap.DiscoveredProxies) < limit {
						limit = len(snap.DiscoveredProxies)
					}
					for i := 0; i < limit; i++ {
						cand := snap.DiscoveredProxies[i]
						bg := ColorInputCard
						if cand.Active {
							bg = ColorBrandSoft
						}
						ui.Row(c).FillWidth().Height(58).Background(bg).Radius(RadiusSubCard).
							Padding(10, 12).Gap(8).AlignItems(ui.Center).Children(func() {
							ui.Column(c).Grow(1).Gap(2).Children(func() {
								ui.Textf(c, "%s · %s:%d", strings.ToUpper(cand.Type), cand.Host, cand.Port).
									Font(FontUI).FontSize(12).FontWeight(600).FontFeatures("tnum").
									TextColor(ColorTextPrimary).SingleLine()
								sub := cand.Name
								if cand.LatencyMs >= 0 {
									sub = fmt.Sprintf("%s · %d ms", sub, cand.LatencyMs)
								}
								ui.Text(c, sub).Font(FontUI).FontSize(11).FontFeatures("tnum").TextColor(ColorTextMuted).SingleLine()
							})
							if cand.Active {
								ui.Box(c).Background(ColorSuccessSoft).Radius(RadiusPill).Padding(3, 8).Children(func() {
									ui.Text(c, "使用中 ✓").Font(FontUI).FontSize(11).FontWeight(600).TextColor(ColorSuccess)
								})
							} else {
								useBtn := renderSecondaryBtn(c.Key(fmt.Sprintf("use-cand-%d", i)), "使用", 26)
								if useBtn.Clicked() {
									ct, ch, cp := cand.Type, cand.Host, cand.Port
									a.runAsync(func(ctx context.Context) error {
										return a.ctrl.SaveUpstreamManual(ctx, ct, ch, cp)
									})
								}
							}
						})
					}
				}
			})

			// 底部手动地址行 (58px)
			ui.Row(c).FillWidth().Height(58).Background(ColorInputCard).Radius(RadiusSubCard).
				Padding(10, 12).Gap(6).AlignItems(ui.Center).Children(func() {
				renderSegmented(c, "settings-manual-type", &a.ui.manualUpType, []string{"HTTP", "SOCKS5"}, 96, 30)
				ui.TextInputBase(c.Key("settings-manual-addr"), &a.ui.manualUpAddr).
					Grow(1).
					Height(32).
					Background(ColorElevated).
					Radius(RadiusControl).
					Padding(0, 8).
					Font(FontMono).
					FontSize(11).
					TextColor(ColorTextPrimary).
					Placeholder("127.0.0.1:<port>").
					PlaceholderColor(ColorTextMuted)

				saveBtn := renderPrimaryBtn(c.Key("settings-manual-save"), "保存", 30)
				if saveBtn.Clicked() {
					uType := "http"
					if a.ui.manualUpType == 1 {
						uType = "socks5"
					}
					rawAddr := strings.TrimSpace(a.ui.manualUpAddr)
					a.runAsync(func(ctx context.Context) error {
						if rawAddr == "" {
							return a.ctrl.SaveUpstreamManual(ctx, "", "", 0)
						}
						h, pStr, err := net.SplitHostPort(rawAddr)
						if err != nil {
							return fmt.Errorf("地址格式应为 host:port: %w", err)
						}
						p, err := strconv.Atoi(pStr)
						if err != nil || p < 1 || p > 65535 {
							return fmt.Errorf("无效端口号 %q", pStr)
						}
						return a.ctrl.SaveUpstreamManual(ctx, uType, h, p)
					})
				}
			})
		})
}

func (a *DesktopApp) renderAdvancedDrawerModal(c *ui.Context, snap Snapshot, integrityDisplay string) {
	ui.DialogBase(c.Key("settings-advanced-dialog"), &a.ui.advancedOpen, func(backdrop ui.Element, panel ui.Element) {
		backdrop.Background(ColorBackdrop)
		panel.Width(640).Height(380).Background(ColorSurface).Radius(RadiusCard).Padding(18).Gap(10).
			Shadow(0, 10, 30, -4, ColorPopoverShadow).
			Children(func() {
				ui.Row(c).FillWidth().AlignItems(ui.Center).Children(func() {
					ui.Text(c, "高级选项 · 路径覆盖 / 连接日志 / SHA-256 校验").
						Font(FontUI).FontSize(15).FontWeight(700).TextColor(ColorTextPrimary).Grow(1)
					cls := renderSecondaryBtn(c, "关闭", 28)
					if cls.Clicked() {
						a.ui.advancedOpen = false
					}
				})

				ui.Scroll(c.Key("advanced-drawer-scroll")).FillWidth().Grow(1).Clip().Children(func() {
					ui.Column(c).FillWidth().Gap(10).Children(func() {
						// 1. 基础运行态路径
						ui.Column(c).FillWidth().Background(ColorInputCard).Radius(RadiusSubCard).Padding(10, 12).Gap(3).Children(func() {
							ui.Textf(c, "配置目录: %s", snap.ConfigDir).Font(FontMono).FontSize(11).TextColor(ColorTextSecondary)
							ui.Textf(c, "本地网关监听: %s", snap.ListenAddr).Font(FontMono).FontSize(11).TextColor(ColorTextSecondary)
						})

						// 2. target_overrides 手动覆盖
						ui.Column(c).FillWidth().Background(ColorInputCard).Radius(RadiusSubCard).Padding(10, 12).Gap(6).Children(func() {
							ui.Text(c, "手动指定目标程序路径 (target_overrides)").Font(FontUI).FontSize(12).FontWeight(600).TextColor(ColorTextPrimary)
							a.renderOverrideRow(c, "antigravity", "桌面版路径", &a.ui.overrideDesktop)
							a.renderOverrideRow(c, "antigravity_ide", "IDE 路径", &a.ui.overrideIDE)
							a.renderOverrideRow(c, "agy", "CLI (agy) 路径", &a.ui.overrideCLI)
						})

						// 3. 本体 SHA-256 基线采集与校验
						ui.Column(c).FillWidth().Background(ColorInputCard).Radius(RadiusSubCard).Padding(10, 12).Gap(6).Children(func() {
							ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(8).Children(func() {
								ui.Text(c, "软件本体 SHA-256 完整性校验").Font(FontUI).FontSize(12).FontWeight(600).TextColor(ColorTextPrimary).Grow(1)
								snapBtn := renderPrimaryBtn(c.Key("adv-integrity-snapshot"), "采集基线", 26)
								if snapBtn.Clicked() {
									a.runAsync(func(ctx context.Context) error {
										msg, err := a.ctrl.CaptureIntegrityBaseline(ctx)
										if err != nil {
											return err
										}
										a.mu.Lock()
										a.integrityDisplay = msg
										a.mu.Unlock()
										return nil
									})
								}
								verBtn := renderSecondaryBtn(c.Key("adv-integrity-verify"), "执行校验", 26)
								if verBtn.Clicked() {
									a.runAsync(func(ctx context.Context) error {
										msg, err := a.ctrl.VerifyIntegrity(ctx)
										if err != nil {
											return err
										}
										a.mu.Lock()
										a.integrityDisplay = msg
										a.mu.Unlock()
										return nil
									})
								}
							})
							summary := integrityDisplay
							if summary == "" {
								summary = "尚未执行快照或校验（只读校验安装目录与核心二进制）"
							}
							ui.Text(c, summary).Font(FontUI).FontSize(11).TextColor(ColorTextSecondary)
						})

						// 4. 最近代理连接日志
						ui.Column(c).FillWidth().Background(ColorInputCard).Radius(RadiusSubCard).Padding(10, 12).Gap(4).Children(func() {
							ui.Textf(c, "最近定向代理连接日志 (%d)", len(snap.RecentLogs)).Font(FontUI).FontSize(12).FontWeight(600).TextColor(ColorTextPrimary)
							if len(snap.RecentLogs) == 0 {
								ui.Text(c, "暂无连接记录").Font(FontUI).FontSize(11).TextColor(ColorTextMuted)
							} else {
								limit := 8
								if len(snap.RecentLogs) < limit {
									limit = len(snap.RecentLogs)
								}
								for i := 0; i < limit; i++ {
									lg := snap.RecentLogs[i]
									ui.Textf(c, "%s  [%s]  %s  (%s)", lg.Time.Format("15:04:05"), lg.Protocol, lg.TargetHost, lg.Status).
										Font(FontMono).FontSize(11).FontFeatures("tnum").TextColor(ColorTextSecondary).SingleLine().Ellipsis("...")
								}
							}
						})
					})
				})
			})
	})
}

func (a *DesktopApp) renderOverrideRow(c *ui.Context, tid, label string, val *string) {
	ui.Row(c).FillWidth().Gap(6).AlignItems(ui.Center).Children(func() {
		ui.Text(c, label).Font(FontUI).FontSize(11).TextColor(ColorTextSecondary).Width(84).SingleLine()
		ui.TextInputBase(c.Key("ovr-"+tid), val).
			Grow(1).Height(28).Background(ColorElevated).Radius(RadiusControl).Padding(0, 8).
			Font(FontMono).FontSize(11).TextColor(ColorTextPrimary).Placeholder("留空使用自动探测").PlaceholderColor(ColorTextMuted)
		saveBtn := renderSecondaryBtn(c.Key("ovr-save-"+tid), "应用", 28)
		if saveBtn.Clicked() {
			t := tid
			p := strings.TrimSpace(*val)
			a.runAsync(func(ctx context.Context) error {
				return a.ctrl.SaveTargetOverride(ctx, t, p)
			})
		}
	})
}
