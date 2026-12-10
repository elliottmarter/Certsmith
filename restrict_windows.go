//go:build windows

package main

import "os/exec"

// restrictDir limits the data folder to SYSTEM and Administrators, since it
// holds private keys.
func restrictDir(dir string) {
	_ = exec.Command("icacls", dir, "/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F").Run()
}
