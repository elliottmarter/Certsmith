//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"unsafe"

	"golang.org/x/sys/windows"
)

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// restrictDir limits the data folder to SYSTEM and Administrators, since it
// holds private keys. It is only done from an elevated process: a normal user
// would otherwise lock themselves out of the folder they just created.
func restrictDir(dir string) {
	if !isElevated() {
		return
	}
	_ = exec.Command("icacls", dir, "/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F").Run()
}

// launchedFromExplorer reports whether the exe was double-clicked, in which
// case the console window closes as soon as the process exits.
func launchedFromExplorer() bool {
	var pids [2]uint32
	r, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), 2)
	return r == 1
}

var procGetConsoleProcessList = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleProcessList")

// fatal prints an error and, when double-clicked, keeps the window open.
func fatal(err error) {
	fmt.Fprintln(os.Stderr, "\nError:", err)
	if os.IsPermission(err) || isAccessDenied(err) {
		fmt.Fprintln(os.Stderr, "\nCertsmith needs Administrator rights. Install it as a service from an elevated PowerShell:\n  .\\certsmith.exe install")
	}
	if launchedFromExplorer() {
		pause()
	}
	os.Exit(1)
}

func isAccessDenied(err error) bool {
	for e := err; e != nil; {
		if e == windows.ERROR_ACCESS_DENIED {
			return true
		}
		u, ok := e.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		e = u.Unwrap()
	}
	return false
}

func openBrowser(url string) {
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func adminWarning() string {
	if isElevated() {
		return ""
	}
	return "Not running as Administrator: IIS, RDS and certificate store deploy steps will fail. Use 'certsmith.exe install' for normal use."
}
