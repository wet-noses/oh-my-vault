package main

import (
	"golang.org/x/sys/windows"
	"runtime"
	"syscall"
	"unsafe"
)

func publish(from, to string) error {
	a, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	b, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFile(a, b)
}

func downloadFolder(home string) string {
	path, err := windows.KnownFolderPath(windows.FOLDERID_Downloads, 0)
	if err == nil && existingDir(path) {
		return path
	}
	return fallbackDir(home)
}
func wide(s string) *uint16 { v, _ := windows.UTF16PtrFromString(s); return v }
func alert(s string) {
	windows.MessageBox(0, wide(s), wide("Oh My Vault"), windows.MB_OK|windows.MB_ICONERROR)
}
func sta() func() {
	runtime.LockOSThread()
	err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED)
	return func() {
		if err == nil || err == syscall.Errno(1) {
			windows.CoUninitialize()
		}
		runtime.UnlockOSThread()
	}
}
func openDesktop(target string) error {
	defer sta()()
	return windows.ShellExecute(0, wide("open"), wide(target), nil, nil, windows.SW_SHOWNORMAL)
}

type browseInfo struct {
	Owner           windows.HWND
	Root            uintptr
	Display, Title  *uint16
	Flags           uint32
	Callback, Param uintptr
	Image           int32
}

func chooseFolder() string {
	defer sta()()
	shell := windows.NewLazySystemDLL("shell32.dll")
	var display [260]uint16
	// BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE
	bi := browseInfo{Display: &display[0], Title: wide("Куда сохранить результат"), Flags: 0x41}
	pidl, _, _ := shell.NewProc("SHBrowseForFolderW").Call(uintptr(unsafe.Pointer(&bi)))
	if pidl == 0 {
		return ""
	}
	defer windows.NewLazySystemDLL("ole32.dll").NewProc("CoTaskMemFree").Call(pidl)
	buf := make([]uint16, 32768)
	ok, _, _ := shell.NewProc("SHGetPathFromIDListEx").Call(pidl, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0)
	if ok == 0 {
		return ""
	}
	path := windows.UTF16ToString(buf)
	if !existingDir(path) {
		return ""
	}
	return path
}
