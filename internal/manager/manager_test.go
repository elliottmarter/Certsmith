package manager

import (
	"testing"
	"time"

	"github.com/elliottmarter/certsmith/internal/store"
)

func cert(notBefore, notAfter time.Time, days int) *store.Certificate {
	return &store.Certificate{
		Domains:         []string{"a.example.com"},
		RenewBeforeDays: days,
		Status:          store.CertStatus{NotBefore: notBefore, NotAfter: notAfter, IssuedDomains: []string{"a.example.com"}},
	}
}

func TestDueForRenewal(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	cases := []struct {
		name string
		c    *store.Certificate
		want bool
	}{
		{"never issued", &store.Certificate{Domains: []string{"a.example.com"}}, true},
		{"fresh 90-day cert", cert(now.Add(-10*day), now.Add(80*day), 0), false},
		{"90-day cert with 29 days left", cert(now.Add(-61*day), now.Add(29*day), 0), true},
		{"fixed 30 days, 31 left", cert(now.Add(-59*day), now.Add(31*day), 30), false},
		{"fixed 30 days, 30 left", cert(now.Add(-60*day), now.Add(30*day), 30), true},
		{"6-day cert, 2 days left", cert(now.Add(-4*day), now.Add(2*day), 0), true},
		{"6-day cert, 3 days left", cert(now.Add(-3*day), now.Add(3*day), 0), false},
	}
	for _, tc := range cases {
		if got, why := DueForRenewal(tc.c, now); got != tc.want {
			t.Errorf("%s: got %v (%s), want %v", tc.name, got, why, tc.want)
		}
	}

	c := cert(now.Add(-10*day), now.Add(80*day), 0)
	c.Domains = append(c.Domains, "b.example.com")
	if due, _ := DueForRenewal(c, now); !due {
		t.Error("changing the domain list should trigger renewal")
	}

	c = cert(now.Add(-10*day), now.Add(80*day), 0)
	c.Status.ARIRenewAt = now.Add(-time.Hour)
	if due, _ := DueForRenewal(c, now); !due {
		t.Error("an ARI window in the past should trigger renewal")
	}

	c = &store.Certificate{Domains: []string{"a.example.com"}, Status: store.CertStatus{NextAttempt: now.Add(time.Hour)}}
	if due, _ := DueForRenewal(c, now); due {
		t.Error("should wait for the retry back-off")
	}
}

func TestBackoff(t *testing.T) {
	if backoff(1) != time.Hour || backoff(2) != 2*time.Hour || backoff(10) != 24*time.Hour {
		t.Errorf("unexpected backoff: %v %v %v", backoff(1), backoff(2), backoff(10))
	}
}
