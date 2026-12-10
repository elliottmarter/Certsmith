//go:build windows

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/elliottmarter/certsmith/internal/winsvc"
)

// installDir is where double-click setup puts the executable so the service
// does not depend on the Downloads folder.
func installDir() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "Certsmith")
}

// relaunchElevated starts this exe again with the given args through the UAC prompt.
func relaunchElevated(args string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(args)
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	return windows.ShellExecute(0, verb, file, params, dir, windows.SW_NORMAL)
}

// doubleClickSetup runs when the exe is started from Explorer with no
// arguments: it elevates, installs or updates the service, starts it and opens
// the web UI.
func doubleClickSetup(listenAddr string) {
	if !isElevated() {
		fmt.Println("Certsmith needs Administrator rights to install its Windows service.")
		fmt.Println("Please accept the Windows prompt...")
		if err := relaunchElevated("setup"); err != nil {
			fatal(fmt.Errorf("could not get Administrator rights: %w", err))
		}
		return
	}
	if err := setup(listenAddr); err != nil {
		fatal(err)
	}
	fmt.Println("\nThis window will close in 10 seconds.")
	time.Sleep(10 * time.Second)
}

func setup(listenAddr string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	target := filepath.Join(installDir(), "certsmith.exe")
	installed, running, svcPath, err := winsvc.State()
	if err != nil {
		return fmt.Errorf("query service: %w", err)
	}
	if installed && !strings.Contains(strings.ToLower(svcPath), strings.ToLower(target)) {
		// Installed earlier from another folder (e.g. Downloads): move it.
		fmt.Println("Moving the Certsmith service to", target)
		if running {
			_ = winsvc.Stop()
			running = false
		}
		if err := winsvc.Uninstall(); err != nil {
			return fmt.Errorf("remove old service: %w", err)
		}
		installed = false
	}

	if !strings.EqualFold(filepath.Clean(self), filepath.Clean(target)) {
		same, _ := sameFile(self, target)
		if !same {
			if installed && running {
				fmt.Println("Stopping the Certsmith service to update it...")
				if err := winsvc.Stop(); err != nil {
					return fmt.Errorf("stop service: %w", err)
				}
				running = false
			}
			if err := os.MkdirAll(installDir(), 0o755); err != nil {
				return err
			}
			if err := copyFile(self, target); err != nil {
				return fmt.Errorf("copy to %s: %w", target, err)
			}
			fmt.Println("Copied Certsmith to", target)
		}
	}

	switch {
	case !installed:
		fmt.Println("Installing the Certsmith service...")
		if err := installFrom(target); err != nil {
			return err
		}
	case !running:
		fmt.Println("Starting the Certsmith service...")
		if err := winsvc.Start(); err != nil {
			return fmt.Errorf("start service: %w", err)
		}
	default:
		fmt.Println("Certsmith is already installed and running.")
	}

	url := "http://127.0.0.1:8471"
	if _, p, err := net.SplitHostPort(listenAddr); err == nil {
		url = "http://127.0.0.1:" + p
	}
	if !waitForPort(strings.TrimPrefix(url, "http://"), 20*time.Second) {
		return fmt.Errorf("the service started but the web UI did not answer at %s; see %s", url, filepath.Join(defaultDataDir(), "logs", "certsmith.log"))
	}
	fmt.Println("Certsmith is running. Opening", url)
	openBrowser(url)
	return nil
}

// installFrom registers the service using the copy in Program Files.
func installFrom(exe string) error {
	var err error
	for i := 0; i < 20; i++ {
		// A just-removed service can stay "marked for deletion" for a moment.
		if err = winsvc.InstallPath(exe); err == nil || !strings.Contains(err.Error(), "marked for deletion") {
			return err
		}
		time.Sleep(500 * time.Millisecond)
	}
	return err
}

func waitForPort(addr string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.Close()
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

func sameFile(a, b string) (bool, error) {
	x, err := os.ReadFile(a)
	if err != nil {
		return false, err
	}
	y, err := os.ReadFile(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(x, y), nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func pause() {
	fmt.Print("\nPress Enter to close this window.")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}
