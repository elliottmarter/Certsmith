//go:build !windows

package main

import "os"

func restrictDir(dir string) { _ = os.Chmod(dir, 0o700) }
