package main

/*
#cgo LDFLAGS: -framework AppKit -framework Foundation
#include <stdlib.h>
void omvLaunch(const char *);
void omvStop(void);
void omvAlert(const char *);
void omvShow(const char *);
char *omvPick(void);
int omvDevice(void);
*/
import "C"
import (
	"path/filepath"
	"runtime"
	"unsafe"
)

func init() {
	if webMode == "app" {
		runtime.LockOSThread()
	}
}
func runUI(url string) { s := C.CString(url); defer C.free(unsafe.Pointer(s)); C.omvLaunch(s) }
func quitUI()          { C.omvStop() }
func alert(msg string) { s := C.CString(msg); defer C.free(unsafe.Pointer(s)); C.omvAlert(s) }
func chooseFolder() string {
	s := C.omvPick()
	if s == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(s))
	return C.GoString(s)
}
func showFile(path string)  { s := C.CString(path); defer C.free(unsafe.Pointer(s)); C.omvShow(s) }
func deviceConnected() bool { return C.omvDevice() == 1 }

func downloadFolder(home string) string { return filepath.Join(home, "Downloads") }
