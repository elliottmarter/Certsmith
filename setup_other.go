//go:build !windows

package main

import "errors"

func doubleClickSetup(string) {}

func setup(string) error { return errors.New("setup is only available on Windows") }
