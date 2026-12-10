//go:build !windows

package main

import (
	"fmt"
	"os"
)

func restrictDir(dir string) { _ = os.Chmod(dir, 0o700) }

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "Error:", err)
	os.Exit(1)
}

func launchedFromExplorer() bool { return false }
func openBrowser(string)         {}
func adminWarning() string       { return "" }
