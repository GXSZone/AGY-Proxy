//go:build windows

package tray

import (
	"bytes"
	"context"
	"fmt"
	"image/png"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/agy-proxy/agy-proxy/internal/appicon"
	"golang.org/x/sys/windows"
)

const (
	wmDestroy       = 0x0002
	wmClose         = 0x0010
	wmNull          = 0x0000
	wmContextMenu   = 0x007B
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmTrayCallback  = 0x8000 + 1 // WM_APP + 1

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	niifInfo  = 0x00000001
	niifError = 0x00000003

	mfString    = 0x00000000
	mfSeparator = 0x00000800

	tpmRightButton = 0x0002
	tpmReturnCmd   = 0x0100
	tpmNoNotify    = 0x0080

	idiApplication = 32512
	cwUseDefault   = ^uint32(0) >> 1 // 0x7fffffff -> unused here, hidden message window uses 0
)

var (
	user32DLL   = windows.NewLazySystemDLL("user32.dll")
	shell32DLL  = windows.NewLazySystemDLL("shell32.dll")
	kernel32DLL = windows.NewLazySystemDLL("kernel32.dll")
	gdi32DLL    = windows.NewLazySystemDLL("gdi32.dll")

	procRegisterClassExW       = user32DLL.NewProc("RegisterClassExW")
	procCreateWindowExW        = user32DLL.NewProc("CreateWindowExW")
	procDestroyWindow          = user32DLL.NewProc("DestroyWindow")
	procDefWindowProcW         = user32DLL.NewProc("DefWindowProcW")
	procGetMessageW            = user32DLL.NewProc("GetMessageW")
	procTranslateMessage       = user32DLL.NewProc("TranslateMessage")
	procDispatchMessageW       = user32DLL.NewProc("DispatchMessageW")
	procPostMessageW           = user32DLL.NewProc("PostMessageW")
	procPostQuitMessage        = user32DLL.NewProc("PostQuitMessage")
	procLoadIconW              = user32DLL.NewProc("LoadIconW")
	procCreateIconIndirect     = user32DLL.NewProc("CreateIconIndirect")
	procDestroyIcon            = user32DLL.NewProc("DestroyIcon")
	procCreatePopupMenu        = user32DLL.NewProc("CreatePopupMenu")
	procAppendMenuW            = user32DLL.NewProc("AppendMenuW")
	procDestroyMenu            = user32DLL.NewProc("DestroyMenu")
	procSetForegroundWindow    = user32DLL.NewProc("SetForegroundWindow")
	procTrackPopupMenuEx       = user32DLL.NewProc("TrackPopupMenuEx")
	procGetCursorPos           = user32DLL.NewProc("GetCursorPos")
	procRegisterWindowMessageW = user32DLL.NewProc("RegisterWindowMessageW")
	procShellNotifyIconW       = shell32DLL.NewProc("Shell_NotifyIconW")
	procGetModuleHandleW       = kernel32DLL.NewProc("GetModuleHandleW")
	procCreateCompatibleDC     = gdi32DLL.NewProc("CreateCompatibleDC")
	procDeleteDC               = gdi32DLL.NewProc("DeleteDC")
	procCreateDIBSection       = gdi32DLL.NewProc("CreateDIBSection")
	procCreateBitmap           = gdi32DLL.NewProc("CreateBitmap")
	procDeleteObject           = gdi32DLL.NewProc("DeleteObject")
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct {
	X int32
	Y int32
}

type msgStruct struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     uintptr
}

type bitmapInfoHeader struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}

type iconInfo struct {
	fIcon    int32
	xHotspot uint32
	yHotspot uint32
	hbmMask  uintptr
	hbmColor uintptr
}

type trayInstance struct {
	opts              Options
	hwnd              uintptr
	hIcon             uintptr
	ownIcon           bool
	nid               notifyIconDataW
	taskbarCreatedMsg uint32
	mu                sync.Mutex
	removed           bool
}

var (
	activeMu  sync.Mutex
	activeMap = make(map[uintptr]*trayInstance)
)

func runWin32FallbackTray(ctx context.Context, opts Options) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, err := windows.UTF16PtrFromString("AGYProxyTrayWindowClass")
	if err != nil {
		return err
	}
	winTitle, _ := windows.UTF16PtrFromString("AGY-Proxy Tray")

	tbMsgName, _ := windows.UTF16PtrFromString("TaskbarCreated")
	tbMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbMsgName)))

	hIcon, ownIcon := createTrayIcon()

	inst := &trayInstance{
		opts:              opts,
		hIcon:             hIcon,
		ownIcon:           ownIcon,
		taskbarCreatedMsg: uint32(tbMsg),
	}

	wndProc := syscall.NewCallback(trayWndProc)
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProc,
		hInstance:     hInst,
		hIcon:         hIcon,
		lpszClassName: className,
	}
	atom, _, regErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	if atom == 0 && regErr != windows.ERROR_CLASS_ALREADY_EXISTS {
		if ownIcon {
			_, _, _ = procDestroyIcon.Call(hIcon)
		}
		return fmt.Errorf("RegisterClassExW failed: %w", regErr)
	}

	hwnd, _, createErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winTitle)),
		0,
		0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		if ownIcon {
			_, _, _ = procDestroyIcon.Call(hIcon)
		}
		return fmt.Errorf("CreateWindowExW failed: %w", createErr)
	}
	inst.hwnd = hwnd

	activeMu.Lock()
	activeMap[hwnd] = inst
	activeMu.Unlock()

	defer func() {
		inst.removeIcon()
		activeMu.Lock()
		delete(activeMap, hwnd)
		activeMu.Unlock()
		if inst.ownIcon && inst.hIcon != 0 {
			_, _, _ = procDestroyIcon.Call(inst.hIcon)
		}
	}()

	inst.initNID()
	if err := inst.addIcon(); err != nil {
		_, _, _ = procDestroyWindow.Call(hwnd)
		return err
	}

	stopWatcher := make(chan struct{})
	defer close(stopWatcher)
	go func() {
		select {
		case <-ctx.Done():
			_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
		case <-stopWatcher:
		}
	}()

	var m msgStruct
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func (ti *trayInstance) initNID() {
	ti.nid = notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             ti.hwnd,
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmTrayCallback,
		hIcon:            ti.hIcon,
	}
	copyUTF16Fixed(ti.nid.szTip[:], ti.opts.Tooltip)
}

func (ti *trayInstance) addIcon() error {
	ti.mu.Lock()
	defer ti.mu.Unlock()
	ok, _, err := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&ti.nid)))
	if ok == 0 {
		return fmt.Errorf("Shell_NotifyIconW(NIM_ADD) failed: %w", err)
	}
	ti.removed = false
	return nil
}

func (ti *trayInstance) removeIcon() {
	ti.mu.Lock()
	defer ti.mu.Unlock()
	if ti.removed || ti.hwnd == 0 {
		return
	}
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&ti.nid)))
	ti.removed = true
}

func (ti *trayInstance) showBalloon(title, msg string, isErr bool) {
	ti.mu.Lock()
	defer ti.mu.Unlock()
	if ti.removed || ti.hwnd == 0 {
		return
	}
	nid := ti.nid
	nid.uFlags = nifInfo
	nid.dwInfoFlags = niifInfo
	if isErr {
		nid.dwInfoFlags = niifError
	}
	copyUTF16Fixed(nid.szInfoTitle[:], title)
	copyUTF16Fixed(nid.szInfo[:], msg)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (ti *trayInstance) showContextMenu() {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer func() {
		_, _, _ = procDestroyMenu.Call(hMenu)
	}()

	gwRunning := false
	if ti.opts.Callbacks.IsGatewayActive != nil {
		gwRunning = ti.opts.Callbacks.IsGatewayActive()
	}

	items := DefaultMenuItems(gwRunning)
	for _, item := range items {
		if item.ID == MenuExit {
			_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
		}
		ptr, err := windows.UTF16PtrFromString(item.Label)
		if err != nil {
			continue
		}
		_, _, _ = procAppendMenuW.Call(hMenu, mfString, uintptr(item.ID), uintptr(unsafe.Pointer(ptr)))
	}

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(ti.hwnd)

	cmdID, _, _ := procTrackPopupMenuEx.Call(
		hMenu,
		tpmRightButton|tpmReturnCmd|tpmNoNotify,
		uintptr(pt.X),
		uintptr(pt.Y),
		ti.hwnd,
		0,
	)
	_, _, _ = procPostMessageW.Call(ti.hwnd, wmNull, 0, 0)

	if cmdID != 0 {
		ti.dispatchCommand(MenuID(cmdID))
	}
}

func (ti *trayInstance) dispatchCommand(id MenuID) {
	cb := ti.opts.Callbacks
	switch id {
	case MenuOpenDashboard:
		if cb.OnOpenDashboard != nil {
			go cb.OnOpenDashboard()
		}
	case MenuToggleGateway:
		if cb.OnToggleGateway != nil {
			go func() {
				running, err := cb.OnToggleGateway()
				if err != nil {
					ti.showBalloon("AGY-Proxy 网关切换失败", err.Error(), true)
					return
				}
				if running {
					ti.showBalloon("AGY-Proxy 代理网关", "本地混合代理网关已启动", false)
				} else {
					ti.showBalloon("AGY-Proxy 代理网关", "本地混合代理网关已停止", false)
				}
			}()
		}
	case MenuLaunchDesktop:
		if cb.OnLaunchDesktop != nil {
			go func() {
				if err := cb.OnLaunchDesktop(); err != nil {
					ti.showBalloon("启动 Antigravity 失败", err.Error(), true)
				}
			}()
		}
	case MenuLaunchIDE:
		if cb.OnLaunchIDE != nil {
			go func() {
				if err := cb.OnLaunchIDE(); err != nil {
					ti.showBalloon("启动 Antigravity IDE 失败", err.Error(), true)
				}
			}()
		}
	case MenuRunDiag:
		if cb.OnRunDiag != nil {
			go func() {
				summary, err := cb.OnRunDiag()
				if err != nil {
					ti.showBalloon("四级诊断失败", err.Error(), true)
					return
				}
				ti.showBalloon("四级诊断完成", summary, false)
			}()
		}
	case MenuExit:
		if cb.OnExit != nil {
			cb.OnExit()
		}
		_, _, _ = procPostMessageW.Call(ti.hwnd, wmClose, 0, 0)
	}
}

func trayWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	activeMu.Lock()
	inst := activeMap[hwnd]
	activeMu.Unlock()

	if inst != nil && inst.taskbarCreatedMsg != 0 && msg == inst.taskbarCreatedMsg {
		_ = inst.addIcon()
		return 0
	}

	switch msg {
	case wmTrayCallback:
		if inst != nil {
			switch uint32(lParam & 0xFFFF) {
			case wmRButtonUp, wmContextMenu:
				inst.showContextMenu()
			case wmLButtonDblClk:
				inst.dispatchCommand(MenuOpenDashboard)
			}
		}
		return 0

	case wmClose:
		if inst != nil {
			inst.removeIcon()
		}
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0

	case wmDestroy:
		if inst != nil {
			inst.removeIcon()
		}
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func createTrayIcon() (uintptr, bool) {
	img, err := png.Decode(bytes.NewReader(appicon.TraySmallPNG()))
	if err != nil {
		h, _, _ := procLoadIconW.Call(0, idiApplication)
		return h, false
	}
	b := img.Bounds()
	size := b.Dx()
	if size <= 0 || b.Dy() != size {
		h, _, _ := procLoadIconW.Call(0, idiApplication)
		return h, false
	}
	bi := bitmapInfoHeader{
		biSize:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		biWidth:       int32(size),
		biHeight:      -int32(size), // top-down DIB
		biPlanes:      1,
		biBitCount:    32,
		biCompression: 0, // BI_RGB
	}

	hdc, _, _ := procCreateCompatibleDC.Call(0)
	if hdc == 0 {
		h, _, _ := procLoadIconW.Call(0, idiApplication)
		return h, false
	}
	defer func() {
		_, _, _ = procDeleteDC.Call(hdc)
	}()

	var bitsPtr unsafe.Pointer
	hColor, _, _ := procCreateDIBSection.Call(
		hdc,
		uintptr(unsafe.Pointer(&bi)),
		0, // DIB_RGB_COLORS
		uintptr(unsafe.Pointer(&bitsPtr)),
		0,
		0,
	)
	if hColor == 0 || bitsPtr == nil {
		h, _, _ := procLoadIconW.Call(0, idiApplication)
		return h, false
	}
	defer func() {
		_, _, _ = procDeleteObject.Call(hColor)
	}()

	pixels := unsafe.Slice((*uint32)(bitsPtr), size*size)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			r, g, bCol, a := img.At(b.Min.X+x, b.Min.Y+y).RGBA()
			pixels[y*size+x] = (uint32(a>>8) << 24) | (uint32(r>>8) << 16) | (uint32(g>>8) << 8) | uint32(bCol>>8)
		}
	}

	maskStride := ((size + 15) / 16) * 2
	maskBytes := make([]byte, maskStride*size)
	hMask, _, _ := procCreateBitmap.Call(uintptr(size), uintptr(size), 1, 1, uintptr(unsafe.Pointer(&maskBytes[0])))
	if hMask == 0 {
		h, _, _ := procLoadIconW.Call(0, idiApplication)
		return h, false
	}
	defer func() {
		_, _, _ = procDeleteObject.Call(hMask)
	}()

	ii := iconInfo{
		fIcon:    1,
		hbmMask:  hMask,
		hbmColor: hColor,
	}
	hIcon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	if hIcon == 0 {
		h, _, _ := procLoadIconW.Call(0, idiApplication)
		return h, false
	}
	return hIcon, true
}

func copyUTF16Fixed(dst []uint16, s string) {
	if len(dst) == 0 {
		return
	}
	u16, err := windows.UTF16FromString(s)
	if err != nil {
		dst[0] = 0
		return
	}
	n := len(u16)
	if n >= len(dst) {
		n = len(dst) - 1
	}
	copy(dst[:n], u16[:n])
	dst[n] = 0
}
