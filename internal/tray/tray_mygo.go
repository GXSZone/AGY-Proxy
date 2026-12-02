//go:build (windows && (amd64 || arm64)) || (darwin && !ios) || (linux && !android && (amd64 || arm64))

package tray

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agy-proxy/agy-proxy/internal/appicon"
	"github.com/agy-proxy/agy-proxy/internal/desktop"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

func runTrayPlatform(ctx context.Context, opts Options) error {
	mygo.App.SetName("AGY-Proxy")
	mygo.App.OnWindowAllClosed(func() {})

	var quitting atomic.Bool
	stopRefresh := make(chan struct{})
	defer close(stopRefresh)

	go func() {
		<-ctx.Done()
		quitting.Store(true)
		mygo.App.Quit()
	}()

	var setupErr error
	mygo.App.WhenReady(func() {
		winIconPNG := appicon.WindowPNG()
		trayImgPNG := appicon.TrayColorPNG()
		if runtime.GOOS == "darwin" {
			trayImgPNG = appicon.TrayTemplatePNG()
		}

		var desktopApp *desktop.DesktopApp
		var mainWin *mygo.Window
		var flyMu sync.Mutex
		var flyoutWin *mygo.Window

		if opts.Desktop != nil {
			desktopApp = desktop.NewDesktopApp(opts.Desktop, opts.InitialTab)
			mainWin = mygo.NewWindow(mygo.WindowOptions{
				Title:           "AGY-Proxy",
				Width:           desktop.WindowWidth,
				Height:          desktop.WindowHeight,
				UseContentSize:  true,
				Frameless:       true,
				CornerRadius:    18,
				DisableResize:   true,
				DisableMaximize: true,
				BackgroundColor: desktop.CanvasHex,
				Content:         ui.View(desktopApp.MainView),
			})
			_ = mainWin.SetIcon(winIconPNG)

			mainWin.OnClose(func(e *mygo.CloseEvent) {
				if quitting.Load() {
					return
				}
				hideToTray := true
				if opts.CloseToTray != nil {
					hideToTray = opts.CloseToTray()
				}
				if hideToTray {
					e.PreventDefault()
					mainWin.Hide()
					return
				}
				quitting.Store(true)
				if opts.Callbacks.OnExit != nil {
					opts.Callbacks.OnExit()
				}
				mygo.App.Quit()
			})
		}

		trayIcon, err := mygo.NewTray(mygo.TrayOptions{
			ID:             "agy-proxy-tray",
			Icon:           trayImgPNG,
			IconIsTemplate: runtime.GOOS == "darwin",
			ToolTip:        opts.Tooltip,
		})
		if err != nil {
			setupErr = err
			mygo.App.Quit()
			return
		}

		showMainTab := func(tab desktop.TabIndex) {
			if mainWin != nil && desktopApp != nil {
				mainWin.Update(func() {
					desktopApp.SetTab(tab)
					mainWin.Show()
					mainWin.Restore()
					mainWin.Focus()
				})
				desktopApp.RefreshAsync()
			} else if opts.Callbacks.OnOpenDashboard != nil {
				opts.Callbacks.OnOpenDashboard()
			}
		}

		closeFlyout := func() {
			flyMu.Lock()
			f := flyoutWin
			flyoutWin = nil
			flyMu.Unlock()
			if f != nil {
				f.Close()
			}
		}

		toggleFlyout := func() {
			if desktopApp == nil {
				showMainTab(desktop.TabOverview)
				return
			}
			flyMu.Lock()
			if flyoutWin != nil {
				f := flyoutWin
				flyoutWin = nil
				flyMu.Unlock()
				f.Close()
				return
			}
			flyOpts := mygo.FlyoutOptions{
				Tray:         trayIcon,
				Placement:    mygo.PlacementBottom,
				Gap:          4,
				Width:        desktop.FlyoutWidth,
				Height:       desktop.FlyoutHeight,
				Focusable:    true,
				Shadow:       true,
				Popover:      true,
				CornerRadius: 18,
				Content:      ui.View(desktopApp.FlyoutView),
			}
			f := mygo.NewFlyout(flyOpts)
			flyoutWin = f
			flyMu.Unlock()

			f.OnClosed(func() {
				flyMu.Lock()
				if flyoutWin == f {
					flyoutWin = nil
				}
				flyMu.Unlock()
			})
			f.Show()
			f.Focus()
			desktopApp.RefreshAsync()
		}

		if desktopApp != nil {
			desktopApp.SetHostHooks(desktop.HostHooks{
				Minimize: func() {
					if mainWin != nil {
						mainWin.Minimize()
					}
				},
				Hide: func() {
					if mainWin != nil {
						mainWin.Hide()
					}
				},
				ShowMain: func(tab desktop.TabIndex) {
					closeFlyout()
					showMainTab(tab)
				},
				Quit: func() {
					quitting.Store(true)
					if opts.Callbacks.OnExit != nil {
						opts.Callbacks.OnExit()
					}
					mygo.App.Quit()
				},
				InvalidateAll: func() {
					if mainWin != nil {
						mainWin.Invalidate()
					}
					flyMu.Lock()
					f := flyoutWin
					flyMu.Unlock()
					if f != nil {
						f.Invalidate()
					}
				},
			})

			// 本地内存态轻量刷新，绝不向外部发起轮询请求
			go func() {
				ticker := time.NewTicker(3 * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-stopRefresh:
						return
					case <-ctx.Done():
						return
					case <-ticker.C:
						desktopApp.RefreshSync()
					}
				}
			}()
		}

		buildMenu := func() *mygo.Menu {
			gwActive := false
			if opts.Callbacks.IsGatewayActive != nil {
				gwActive = opts.Callbacks.IsGatewayActive()
			}
			toggleLbl := "启动代理网关（当前：已停止）"
			if gwActive {
				toggleLbl = "停止代理网关（当前：运行中）"
			}
			items := []*mygo.MenuItem{
				{
					ID:    "open-flyout",
					Label: "打开快捷面板",
					Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
						toggleFlyout()
					},
				},
				{
					ID:    "open-main",
					Label: "打开控制面板",
					Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
						showMainTab(desktop.TabOverview)
					},
				},
				mygo.Separator(),
				{
					ID:    "toggle-gw",
					Label: toggleLbl,
					Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
						if opts.Callbacks.OnToggleGateway != nil {
							go func() {
								_, _ = opts.Callbacks.OnToggleGateway()
								if desktopApp != nil {
									desktopApp.RefreshSync()
								}
							}()
						}
					},
				},
				{
					ID:    "run-diag",
					Label: "运行四级诊断",
					Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
						if opts.Callbacks.OnRunDiag != nil {
							go func() {
								_, _ = opts.Callbacks.OnRunDiag()
								if desktopApp != nil {
									desktopApp.RefreshSync()
								}
							}()
						}
					},
				},
				mygo.Separator(),
				{
					ID:    "exit",
					Label: "退出",
					Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
						quitting.Store(true)
						if opts.Callbacks.OnExit != nil {
							opts.Callbacks.OnExit()
						}
						mygo.App.Quit()
					},
				},
			}
			return mygo.NewMenu(items)
		}

		if runtime.GOOS == "linux" {
			trayIcon.SetMenu(buildMenu())
		} else {
			trayIcon.OnClick(func() {
				toggleFlyout()
			})
			trayIcon.OnRightClick(func() {
				closeFlyout()
				menu := buildMenu()
				trayIcon.SetMenu(menu)
				defer trayIcon.SetMenu(nil)
				trayIcon.PopUpMenu()
			})
		}

		if mainWin != nil {
			mainWin.Show()
			mainWin.Focus()
		}
		if opts.OnOpenMain != nil {
			opts.OnOpenMain()
		}
	})

	if err := mygo.App.Run(); err != nil {
		return err
	}
	return setupErr
}
