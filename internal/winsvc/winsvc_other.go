//go:build !windows

package winsvc

import (
	"context"
	"errors"
)

var errNotWindows = errors.New("Windows services are only available on Windows")

func IsService() bool                                  { return false }
func RunService(func(ctx context.Context) error) error { return errNotWindows }
func Install(...string) error                          { return errNotWindows }
func Uninstall() error                                 { return errNotWindows }

func InstallPath(string) error { return errNotWindows }
