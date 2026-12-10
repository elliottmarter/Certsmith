// Package secret protects sensitive values (account keys, DNS credentials,
// PFX passwords) at rest. On Windows it uses DPAPI with machine scope so that
// both the Windows service (LocalSystem) and an administrator running the app
// interactively can read them. Other platforms (used only for development)
// store values base64-encoded without encryption.
package secret

import (
	"encoding/base64"
	"fmt"
	"strings"
)

const (
	prefixDPAPI = "dpapi:"
	prefixPlain = "plain:"
)

// Protect encrypts a value for storage. Empty input returns empty output.
func Protect(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	return protect([]byte(v))
}

// Unprotect reverses Protect.
func Unprotect(v string) (string, error) {
	switch {
	case v == "":
		return "", nil
	case strings.HasPrefix(v, prefixPlain):
		b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, prefixPlain))
		return string(b), err
	case strings.HasPrefix(v, prefixDPAPI):
		b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, prefixDPAPI))
		if err != nil {
			return "", err
		}
		out, err := unprotectDPAPI(b)
		return string(out), err
	default:
		return "", fmt.Errorf("unrecognised protected value")
	}
}

// MustUnprotect returns "" on error.
func MustUnprotect(v string) string {
	s, _ := Unprotect(v)
	return s
}
