// Package providers exposes the catalogue of supported DNS providers and
// builds lego DNS-01 providers from per-profile credentials.
package providers

//go:generate go run ./gen

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/providers/dns"
)

//go:embed catalog.json
var catalogJSON []byte

// Field is one configuration variable of a provider.
type Field struct {
	Key         string `json:"key"`
	Description string `json:"description"`
}

// Provider describes a DNS provider.
type Provider struct {
	Code        string  `json:"code"`
	Name        string  `json:"name"`
	URL         string  `json:"url,omitempty"`
	Credentials []Field `json:"credentials"`
	Additional  []Field `json:"additional"`
}

var (
	once    sync.Once
	catalog []Provider
	byCode  map[string]Provider
)

func load() {
	once.Do(func() {
		_ = json.Unmarshal(catalogJSON, &catalog)
		byCode = make(map[string]Provider, len(catalog))
		for _, p := range catalog {
			byCode[p.Code] = p
		}
	})
}

// Catalog returns all known providers.
func Catalog() []Provider { load(); return catalog }

// Lookup returns a provider by code.
func Lookup(code string) (Provider, bool) { load(); p, ok := byCode[code]; return p, ok }

// envMu serialises use of process environment variables, which is how lego
// providers read their configuration.
var envMu sync.Mutex

// WithEnv sets the given variables, runs fn, then restores the previous
// environment. Only one WithEnv may run at a time.
func WithEnv(env map[string]string, fn func() error) error {
	envMu.Lock()
	defer envMu.Unlock()
	type prev struct {
		val string
		set bool
	}
	saved := map[string]prev{}
	for k, v := range env {
		old, ok := os.LookupEnv(k)
		saved[k] = prev{old, ok}
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	defer func() {
		for k, p := range saved {
			if p.set {
				_ = os.Setenv(k, p.val)
			} else {
				_ = os.Unsetenv(k)
			}
		}
	}()
	return fn()
}

// New creates a DNS-01 provider. It must be called inside WithEnv.
func New(code string) (challenge.Provider, error) {
	if _, ok := Lookup(code); !ok {
		return nil, fmt.Errorf("unknown DNS provider %q", code)
	}
	return dns.NewDNSChallengeProviderByName(code)
}
