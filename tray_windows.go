//go:build windows

package main

import (
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

const (
	wmNull          = 0x0000
	wmDestroy       = 0x0002
	wmCommand       = 0x0111
	wmUser          = 0x0400
	wmTrayCallback  = wmUser + 1
	wmTrayUpdate    = wmUser + 2
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205

	nimAdd     = 0x00000000
	nimModify  = 0x00000001
	nimDelete  = 0x00000002
	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString       = 0x00000000
	mfSeparator    = 0x00000800
	tpmBottomAlign = 0x0020
	tpmLeftAlign   = 0x0000

	menuIDShow   = 1001
	menuIDToggle = 1002
	menuIDQuit   = 1003

	idiApplication = 32512
)

var (
	modUser32 = syscall.NewLazyDLL("user32.dll")
	modGdi32  = syscall.NewLazyDLL("gdi32.dll")

	procRegisterClassExW    = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW     = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW      = modUser32.NewProc("DefWindowProcW")
	procGetMessageW         = modUser32.NewProc("GetMessageW")
	procTranslateMessage    = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW    = modUser32.NewProc("DispatchMessageW")
	procPostQuitMessage     = modUser32.NewProc("PostQuitMessage")
	procPostMessageW        = modUser32.NewProc("PostMessageW")
	procCreatePopupMenu     = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW         = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu      = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu         = modUser32.NewProc("DestroyMenu")
	procGetCursorPos        = modUser32.NewProc("GetCursorPos")
	procSetForegroundWindow = modUser32.NewProc("SetForegroundWindow")
	procLoadIconW           = modUser32.NewProc("LoadIconW")
	procCreateIconIndirect  = modUser32.NewProc("CreateIconIndirect")
	procDestroyIcon         = modUser32.NewProc("DestroyIcon")

	procCreateDIBSection = modGdi32.NewProc("CreateDIBSection")
	procCreateBitmap     = modGdi32.NewProc("CreateBitmap")
	procDeleteObject     = modGdi32.NewProc("DeleteObject")

	procShellNotifyIconW = modShell32.NewProc("Shell_NotifyIconW")
	procGetModuleHandleW = modKernel32.NewProc("GetModuleHandleW")
)

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type point struct {
	X int32
	Y int32
}

type winMsg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         [16]byte
	HBalloonIcon     uintptr
}

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type iconInfo struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

type TrayApp struct {
	mu        sync.Mutex
	hwnd      uintptr
	connected bool
	iconOn    uintptr
	iconOff   uintptr
	onShow    func()
	onToggle  func()
	onQuit    func()
}

var globalTray *TrayApp

func createCircleIcon(r, g, b byte) uintptr {
	const size = 16
	var bih bitmapInfoHeader
	bih.BiSize = uint32(unsafe.Sizeof(bih))
	bih.BiWidth = size
	bih.BiHeight = -size
	bih.BiPlanes = 1
	bih.BiBitCount = 32

	var bits unsafe.Pointer
	hColor, _, _ := procCreateDIBSection.Call(0, uintptr(unsafe.Pointer(&bih)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if hColor == 0 || bits == nil {
		h, _, _ := procLoadIconW.Call(0, idiApplication)
		return h
	}
	defer procDeleteObject.Call(hColor)

	pixels := unsafe.Slice((*byte)(bits), size*size*4)
	cx, cy := 7.5, 7.5
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			dx := float64(x) - cx
			dy := float64(y) - cy
			d2 := dx*dx + dy*dy
			idx := (y*size + x) * 4
			if d2 <= 42.0 {
				// Inner bright dot for ring effect
				if d2 <= 9.0 {
					pixels[idx+0] = 255
					pixels[idx+1] = 255
					pixels[idx+2] = 255
					pixels[idx+3] = 255
				} else {
					pixels[idx+0] = b
					pixels[idx+1] = g
					pixels[idx+2] = r
					pixels[idx+3] = 255
				}
			}
		}
	}

	hMask, _, _ := procCreateBitmap.Call(size, size, 1, 1, 0)
	if hMask == 0 {
		h, _, _ := procLoadIconW.Call(0, idiApplication)
		return h
	}
	defer procDeleteObject.Call(hMask)

	ii := iconInfo{
		FIcon:    1,
		HbmMask:  hMask,
		HbmColor: hColor,
	}
	hIcon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	if hIcon == 0 {
		h, _, _ := procLoadIconW.Call(0, idiApplication)
		return h
	}
	return hIcon
}

func setTip(nid *notifyIconDataW, s string) {
	u16, _ := syscall.UTF16FromString(s)
	for i := 0; i < len(u16) && i < len(nid.SzTip)-1; i++ {
		nid.SzTip[i] = u16[i]
	}
}

func (t *TrayApp) updateIcon() {
	t.mu.Lock()
	hwnd := t.hwnd
	conn := t.connected
	icon := t.iconOff
	tip := L("PickGate — Bağlı değil", "PickGate — Not connected")
	if conn {
		icon = t.iconOn
		tip = L("PickGate — Bağlı", "PickGate — Connected")
	}
	t.mu.Unlock()

	if hwnd == 0 {
		return
	}
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = hwnd
	nid.UID = 1
	nid.UFlags = nifIcon | nifTip
	nid.HIcon = icon
	setTip(&nid, tip)
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (t *TrayApp) SetConnected(connected bool) {
	t.mu.Lock()
	t.connected = connected
	hwnd := t.hwnd
	t.mu.Unlock()
	if hwnd != 0 {
		procPostMessageW.Call(hwnd, wmTrayUpdate, 0, 0)
	}
}

// Refresh redraws the tray tooltip, e.g. after a language change.
func (t *TrayApp) Refresh() {
	t.mu.Lock()
	hwnd := t.hwnd
	t.mu.Unlock()
	if hwnd != 0 {
		procPostMessageW.Call(hwnd, wmTrayUpdate, 0, 0)
	}
}

func (t *TrayApp) showMenu(hwnd uintptr) {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	t.mu.Lock()
	conn := t.connected
	t.mu.Unlock()

	showStr, _ := syscall.UTF16PtrFromString(L("Pencereyi Göster", "Show Window"))
	toggleLabel := L("Bağlan", "Connect")
	if conn {
		toggleLabel = L("Bağlantıyı Kes", "Disconnect")
	}
	toggleStr, _ := syscall.UTF16PtrFromString(toggleLabel)
	quitStr, _ := syscall.UTF16PtrFromString(L("Çıkış", "Exit"))

	procAppendMenuW.Call(hMenu, mfString, menuIDShow, uintptr(unsafe.Pointer(showStr)))
	procAppendMenuW.Call(hMenu, mfString, menuIDToggle, uintptr(unsafe.Pointer(toggleStr)))
	procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	procAppendMenuW.Call(hMenu, mfString, menuIDQuit, uintptr(unsafe.Pointer(quitStr)))

	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(hwnd)
	procTrackPopupMenu.Call(hMenu, tpmBottomAlign|tpmLeftAlign, uintptr(pt.X), uintptr(pt.Y), 0, hwnd, 0)
	procPostMessageW.Call(hwnd, wmNull, 0, 0)
}

func trayWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	t := globalTray
	switch msg {
	case wmTrayCallback:
		switch uint32(lParam) {
		case wmLButtonUp, wmLButtonDblClk:
			if t != nil && t.onShow != nil {
				go t.onShow()
			}
		case wmRButtonUp:
			if t != nil {
				t.showMenu(hwnd)
			}
		}
		return 0
	case wmTrayUpdate:
		if t != nil {
			t.updateIcon()
		}
		return 0
	case wmCommand:
		id := uint32(wParam & 0xFFFF)
		if t != nil {
			switch id {
			case menuIDShow:
				if t.onShow != nil {
					go t.onShow()
				}
			case menuIDToggle:
				if t.onToggle != nil {
					go t.onToggle()
				}
			case menuIDQuit:
				if t.onQuit != nil {
					t.onQuit()
				}
				procPostQuitMessage.Call(0)
			}
		}
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func RunTray(onShow, onToggle, onQuit func()) *TrayApp {
	t := &TrayApp{
		onShow:   onShow,
		onToggle: onToggle,
		onQuit:   onQuit,
	}
	globalTray = t

	ready := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		t.iconOn = createCircleIcon(16, 185, 129)   // emerald green
		t.iconOff = createCircleIcon(100, 116, 139) // slate gray

		hInst, _, _ := procGetModuleHandleW.Call(0)
		className, _ := syscall.UTF16PtrFromString("PickGateTrayClass")
		wc := wndClassExW{
			CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			LpfnWndProc:   syscall.NewCallback(trayWndProc),
			HInstance:     hInst,
			LpszClassName: className,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

		winTitle, _ := syscall.UTF16PtrFromString("PickGate")
		hwnd, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(className)),
			uintptr(unsafe.Pointer(winTitle)),
			0, 0, 0, 0, 0, 0, 0, hInst, 0,
		)

		t.mu.Lock()
		t.hwnd = hwnd
		t.mu.Unlock()

		var nid notifyIconDataW
		nid.CbSize = uint32(unsafe.Sizeof(nid))
		nid.HWnd = hwnd
		nid.UID = 1
		nid.UFlags = nifMessage | nifIcon | nifTip
		nid.UCallbackMessage = wmTrayCallback
		nid.HIcon = t.iconOff
		setTip(&nid, L("PickGate — Bağlı değil", "PickGate — Not connected"))
		procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))

		close(ready)

		var m winMsg
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				break
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}

		procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
		procDestroyIcon.Call(t.iconOn)
		procDestroyIcon.Call(t.iconOff)
		osExitFunc()
	}()

	<-ready
	return t
}
