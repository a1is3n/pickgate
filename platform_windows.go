//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

const (
	createNoWindow      = 0x08000000
	th32csSnapProcess   = 0x00000002
	tokenElevationClass = 20
	tokenQueryAccess    = 0x0008
	swShowNormal        = 1
)

var (
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modAdvapi32 = syscall.NewLazyDLL("advapi32.dll")
	modShell32  = syscall.NewLazyDLL("shell32.dll")

	procCreateToolhelp32Snapshot = modKernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = modKernel32.NewProc("Process32FirstW")
	procProcess32NextW           = modKernel32.NewProc("Process32NextW")
	procCloseHandle              = modKernel32.NewProc("CloseHandle")
	procGetCurrentProcess        = modKernel32.NewProc("GetCurrentProcess")

	procOpenProcessToken    = modAdvapi32.NewProc("OpenProcessToken")
	procGetTokenInformation = modAdvapi32.NewProc("GetTokenInformation")
	procShellExecuteW       = modShell32.NewProc("ShellExecuteW")
)

var procGetUserDefaultUILanguage = modKernel32.NewProc("GetUserDefaultUILanguage")

// systemLang returns the Windows display language: Turkish or, for all others, English.
func systemLang() string {
	const langTurkish = 0x1f // primary language ID
	id, _, _ := procGetUserDefaultUILanguage.Call()
	if id&0x3ff == langTurkish {
		return LangTR
	}
	return LangEN
}

type processEntry32W struct {
	Size            uint32
	Usage           uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	Threads         uint32
	ParentProcessID uint32
	PriClassBase    int32
	Flags           uint32
	ExeFile         [260]uint16
}

func configureHiddenProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
}

func IsRunningAsAdmin() bool {
	hProc, _, _ := procGetCurrentProcess.Call()
	var token uintptr
	r, _, _ := procOpenProcessToken.Call(hProc, tokenQueryAccess, uintptr(unsafe.Pointer(&token)))
	if r == 0 {
		return false
	}
	defer procCloseHandle.Call(token)

	var elevation uint32
	var retLen uint32
	r, _, _ = procGetTokenInformation.Call(
		token,
		tokenElevationClass,
		uintptr(unsafe.Pointer(&elevation)),
		unsafe.Sizeof(elevation),
		uintptr(unsafe.Pointer(&retLen)),
	)
	return r != 0 && elevation != 0
}

func RelaunchAsAdmin() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	dir, _ := syscall.UTF16PtrFromString(filepath.Dir(exe))
	argsStr := strings.Join(os.Args[1:], " ")
	var argsPtr *uint16
	if argsStr != "" {
		argsPtr, _ = syscall.UTF16PtrFromString(argsStr)
	}
	ret, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(argsPtr)),
		uintptr(unsafe.Pointer(dir)),
		swShowNormal,
	)
	return ret > 32
}

var systemProcessSkip = map[string]bool{
	"system":                    true,
	"registry":                  true,
	"smss.exe":                  true,
	"csrss.exe":                 true,
	"wininit.exe":               true,
	"services.exe":              true,
	"lsass.exe":                 true,
	"svchost.exe":               true,
	"fontdrvhost.exe":           true,
	"dwm.exe":                   true,
	"conhost.exe":               true,
	"sihost.exe":                true,
	"taskhostw.exe":             true,
	"explorer.exe":              true,
	"searchhost.exe":            true,
	"runtimebroker.exe":         true,
	"dllhost.exe":               true,
	"spoolsv.exe":               true,
	"audiodg.exe":               true,
	"ctfmon.exe":                true,
	"msmpeng.exe":               true,
	"securityhealthservice.exe": true,
	"sing-box.exe":              true,
	"pickgate.exe":              true,
	"domaintunnel.exe":          true,
}

func ListRunningProcesses() []string {
	snap, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snap == 0 || snap == ^uintptr(0) {
		return []string{}
	}
	defer procCloseHandle.Call(snap)

	var pe processEntry32W
	pe.Size = uint32(unsafe.Sizeof(pe))
	r, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&pe)))
	if r == 0 {
		return []string{}
	}

	seen := make(map[string]string)
	for {
		name := syscall.UTF16ToString(pe.ExeFile[:])
		lower := strings.ToLower(name)
		if strings.HasSuffix(lower, ".exe") && !systemProcessSkip[lower] {
			if _, ok := seen[lower]; !ok {
				seen[lower] = name
			}
		}
		pe.Size = uint32(unsafe.Sizeof(pe))
		r, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&pe)))
		if r == 0 {
			break
		}
	}

	out := make([]string, 0, len(seen))
	for _, v := range seen {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i]) < strings.ToLower(out[j])
	})
	return out
}

func findEdgePath() string {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Microsoft", "Edge", "Application", "msedge.exe"),
	}
	for _, c := range candidates {
		if c != "" {
			if _, err := os.Stat(c); err == nil {
				return c
			}
		}
	}
	return ""
}

func OpenUIWindow(url string) {
	edge := findEdgePath()
	if edge != "" {
		profileDir := filepath.Join(AppDataDir(), "ui-profile")
		_ = os.MkdirAll(profileDir, 0o755)
		cmd := exec.Command(
			edge,
			"--app="+url,
			"--window-size=1020,700",
			"--user-data-dir="+profileDir,
			"--no-first-run",
			"--disable-features=msEdgeSidebarV2",
		)
		_ = cmd.Start()
		return
	}
	verb, _ := syscall.UTF16PtrFromString("open")
	target, _ := syscall.UTF16PtrFromString(url)
	procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(target)), 0, 0, swShowNormal)
}
