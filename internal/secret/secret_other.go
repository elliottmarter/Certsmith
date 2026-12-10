//go:build !windows

package secret

import (
	"encoding/base64"
	"errors"
)

func protect(b []byte) (string, error) {
	return prefixPlain + base64.StdEncoding.EncodeToString(b), nil
}

func unprotectDPAPI([]byte) ([]byte, error) {
	return nil, errors.New("DPAPI-protected values can only be read on Windows")
}
