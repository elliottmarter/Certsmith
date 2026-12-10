package issuer

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
)

// LogFunc receives human-readable progress messages ("info", "warn", "error").
type LogFunc func(level, msg string)

// loggingDNS wraps a DNS provider so each step shows up in the activity log.
type loggingDNS struct {
	p        challenge.Provider
	name     string
	log      LogFunc
	mu       sync.Mutex
	checking map[string]time.Time
}

func (l *loggingDNS) Present(domain, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	rec := strings.TrimSuffix(info.EffectiveFQDN, ".")
	if err := l.p.Present(domain, token, keyAuth); err != nil {
		l.log("error", fmt.Sprintf("Could not create TXT record %s (for %s) at %s: %v", rec, domain, l.name, err))
		return err
	}
	l.log("info", fmt.Sprintf("Created TXT record %s (for %s) at %s", rec, domain, l.name))
	return nil
}

func (l *loggingDNS) CleanUp(domain, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	rec := strings.TrimSuffix(info.EffectiveFQDN, ".")
	if err := l.p.CleanUp(domain, token, keyAuth); err != nil {
		l.log("warn", fmt.Sprintf("Could not remove TXT record %s (for %s) at %s, remove it by hand: %v", rec, domain, l.name, err))
		return err
	}
	l.log("info", fmt.Sprintf("Removed TXT record %s (for %s)", rec, domain))
	return nil
}

func (l *loggingDNS) Timeout() (time.Duration, time.Duration) {
	if t, ok := l.p.(challenge.ProviderTimeout); ok {
		return t.Timeout()
	}
	return dns01.DefaultPropagationTimeout, dns01.DefaultPollingInterval
}

type sequentialProvider interface{ Sequential() time.Duration }

type loggingDNSSeq struct{ *loggingDNS }

func (l loggingDNSSeq) Sequential() time.Duration {
	return l.p.(sequentialProvider).Sequential()
}

func wrapDNS(p challenge.Provider, name string, log LogFunc) (challenge.Provider, *loggingDNS) {
	l := &loggingDNS{p: p, name: name, log: log, checking: map[string]time.Time{}}
	if _, ok := p.(sequentialProvider); ok {
		return loggingDNSSeq{l}, l
	}
	return l, l
}

// preCheck logs the propagation check: when it starts, and when the record is seen.
func (l *loggingDNS) preCheck(skipWait time.Duration) dns01.WrapPreCheckFunc {
	return func(domain, fqdn, value string, check dns01.PreCheckFunc) (bool, error) {
		rec := strings.TrimSuffix(fqdn, ".")
		if skipWait > 0 {
			l.log("info", fmt.Sprintf("Skipping the DNS check for %s (for %s) as configured; waiting %s before asking the CA to validate", rec, domain, skipWait))
			time.Sleep(skipWait)
			return true, nil
		}
		l.mu.Lock()
		start, seen := l.checking[fqdn]
		if !seen {
			start = time.Now()
			l.checking[fqdn] = start
		}
		l.mu.Unlock()
		if !seen {
			timeout, _ := l.Timeout()
			l.log("info", fmt.Sprintf("Checking that %s (for %s) is visible in DNS, for up to %s", rec, domain, timeout))
		}
		ok, err := check(fqdn, value)
		if ok {
			l.log("info", fmt.Sprintf("TXT record %s (for %s) is visible after %s; asking the CA to validate", rec, domain, time.Since(start).Round(time.Second)))
		}
		return ok, err
	}
}
