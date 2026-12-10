package web

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/elliottmarter/certsmith/internal/manager"
	"github.com/elliottmarter/certsmith/internal/store"
)

func newServer(t *testing.T) http.Handler {
	dir := t.TempDir()
	s, err := store.Open(filepath.Join(dir, "db.json"))
	if err != nil {
		t.Fatal(err)
	}
	return (&Server{S: s, M: manager.New(s, dir)}).Handler()
}

func TestGuard(t *testing.T) {
	h := newServer(t)
	do := func(method, host string, hdr bool) int {
		r := httptest.NewRequest(method, "http://"+host+"/api/certificates", strings.NewReader(`{}`))
		if hdr {
			r.Header.Set("X-Certsmith", "1")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := do("POST", "127.0.0.1:8471", false); c != http.StatusForbidden {
		t.Errorf("POST without header: %d", c)
	}
	if c := do("GET", "attacker.example:8471", false); c != http.StatusForbidden {
		t.Errorf("foreign Host header: %d", c)
	}
	if c := do("POST", "localhost:8471", true); c != http.StatusBadRequest {
		t.Errorf("valid request should reach the handler (400 for empty body): %d", c)
	}
}

func TestDomainValidation(t *testing.T) {
	ok := []string{"example.com", "*.example.com", "a-b.c.example.co.uk"}
	bad := []string{"localhost", "-a.example.com", "a..example.com", "*.*.example.com", "exa mple.com"}
	for _, d := range ok {
		if !domainRe.MatchString(d) {
			t.Errorf("%s should be valid", d)
		}
	}
	for _, d := range bad {
		if domainRe.MatchString(d) {
			t.Errorf("%s should be invalid", d)
		}
	}
}
