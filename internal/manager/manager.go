// Package manager schedules certificate renewals and runs issuance + deploy.
package manager

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"

	"github.com/elliottmarter/certsmith/internal/deploy"
	"github.com/elliottmarter/certsmith/internal/issuer"
	"github.com/elliottmarter/certsmith/internal/secret"
	"github.com/elliottmarter/certsmith/internal/store"
)

// Manager owns the work queue.
type Manager struct {
	Store   *store.Store
	DataDir string

	queue   chan job
	mu      sync.Mutex
	pending map[string]bool // cert IDs queued or running
}

type job struct {
	certID     string
	force      bool
	deployOnly bool
}

// New creates a manager.
func New(s *store.Store, dataDir string) *Manager {
	return &Manager{Store: s, DataDir: dataDir, queue: make(chan job, 256), pending: map[string]bool{}}
}

// CertDir is where a certificate's files are stored.
func (m *Manager) CertDir(id string) string { return filepath.Join(m.DataDir, "certs", id) }

// NewPFXPassword returns a random protected password for a new certificate.
func NewPFXPassword() (string, error) {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return secret.Protect(base64.RawURLEncoding.EncodeToString(b))
}

// IsBusy reports whether a certificate is queued or being processed.
func (m *Manager) IsBusy(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pending[id]
}

// Enqueue requests issuance (force=true renews even if not due) or a re-deploy.
func (m *Manager) Enqueue(id string, force, deployOnly bool) bool {
	m.mu.Lock()
	if m.pending[id] {
		m.mu.Unlock()
		return false
	}
	m.pending[id] = true
	m.mu.Unlock()
	m.queue <- job{certID: id, force: force, deployOnly: deployOnly}
	return true
}

// Run processes the queue and periodically checks for due renewals until ctx is done.
func (m *Manager) Run(ctx context.Context) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case j := <-m.queue:
				m.safeProcess(ctx, j)
				m.mu.Lock()
				delete(m.pending, j.certID)
				m.mu.Unlock()
			}
		}
	}()
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			m.CheckAll()
			var minutes int
			m.Store.Read(func(d *store.Data) { minutes = d.Settings.CheckIntervalMinutes })
			if minutes <= 0 {
				minutes = 60
			}
			timer.Reset(time.Duration(minutes) * time.Minute)
		}
	}
}

// CheckAll queues every certificate that is due for renewal or re-deploy.
func (m *Manager) CheckAll() {
	now := time.Now().UTC()
	var certs []*store.Certificate
	var accounts map[string]*store.Account
	m.Store.Read(func(d *store.Data) {
		certs = d.Certificates
		accounts = map[string]*store.Account{}
		for _, a := range d.Accounts {
			accounts[a.ID] = a
		}
	})
	for _, c := range certs {
		if !c.Enabled || m.IsBusy(c.ID) {
			continue
		}
		m.refreshARI(c, accounts[c.AccountID], now)
		due, why := DueForRenewal(c, now)
		if due {
			log.Printf("[%s] renewal due: %s", c.Name, why)
			m.Enqueue(c.ID, false, false)
		} else if c.Status.DeployFailed && !c.Status.NextAttempt.After(now) {
			m.Enqueue(c.ID, false, true)
		}
	}
}

// refreshARI asks the CA (at most daily) whether it wants the cert renewed early.
func (m *Manager) refreshARI(c *store.Certificate, acct *store.Account, now time.Time) {
	if acct == nil || c.Status.Thumbprint == "" || now.Sub(c.Status.LastARICheck) < 24*time.Hour {
		return
	}
	leaf, err := m.loadLeaf(c.ID)
	if err != nil {
		return
	}
	at, err := issuer.RenewalWindow(acct, leaf)
	_ = m.Store.Update(func(d *store.Data) error {
		if dc := d.Cert(c.ID); dc != nil {
			dc.Status.LastARICheck = now
			if err == nil {
				dc.Status.ARIRenewAt = at
				c.Status.ARIRenewAt = at
			}
		}
		return nil
	})
}

// RenewAt returns when a certificate should next be renewed (zero if it has never been issued).
func RenewAt(c *store.Certificate) time.Time {
	s := c.Status
	if s.NotAfter.IsZero() {
		return time.Time{}
	}
	var at time.Time
	if c.RenewBeforeDays > 0 {
		at = s.NotAfter.Add(-time.Duration(c.RenewBeforeDays) * 24 * time.Hour)
	} else {
		life := s.NotAfter.Sub(s.NotBefore)
		at = s.NotAfter.Add(-life / 3)
	}
	if !s.ARIRenewAt.IsZero() && s.ARIRenewAt.Before(at) {
		at = s.ARIRenewAt
	}
	return at
}

// DueForRenewal decides whether a certificate needs (re)issuing now.
func DueForRenewal(c *store.Certificate, now time.Time) (bool, string) {
	s := c.Status
	if !s.NextAttempt.IsZero() && s.NextAttempt.After(now) {
		return false, "waiting for retry"
	}
	if s.NotAfter.IsZero() {
		return true, "not issued yet"
	}
	if !sameDomains(s.IssuedDomains, c.Domains) {
		return true, "domain list changed"
	}
	if at := RenewAt(c); !now.Before(at) {
		return true, "inside renewal window"
	}
	return false, ""
}

func sameDomains(a, b []string) bool {
	a = append([]string(nil), a...)
	b = append([]string(nil), b...)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func backoff(failures int) time.Duration {
	d := time.Hour
	for i := 1; i < failures && d < 24*time.Hour; i++ {
		d *= 2
	}
	if d > 24*time.Hour {
		d = 24 * time.Hour
	}
	return d
}

func (m *Manager) loadLeaf(id string) (*x509.Certificate, error) {
	b, err := os.ReadFile(filepath.Join(m.CertDir(id), "cert.pem"))
	if err != nil {
		return nil, err
	}
	return certcrypto.ParsePEMCertificate(b)
}

func (m *Manager) setStatus(id string, fn func(s *store.CertStatus)) {
	_ = m.Store.Update(func(d *store.Data) error {
		if c := d.Cert(id); c != nil {
			fn(&c.Status)
		}
		return nil
	})
}

func (m *Manager) safeProcess(ctx context.Context, j job) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("internal error processing %s: %v", j.certID, r)
			m.Store.AddLog(j.certID, "error", "Internal error: %v", r)
			m.setStatus(j.certID, func(s *store.CertStatus) {
				s.State = "error"
				s.LastError = fmt.Sprint("internal error: ", r)
				s.FailureCount++
				s.NextAttempt = time.Now().UTC().Add(backoff(s.FailureCount))
			})
		}
	}()
	m.process(ctx, j)
}

func (m *Manager) process(ctx context.Context, j job) {
	var (
		c       *store.Certificate
		acct    *store.Account
		profile *store.DNSProfile
		res     []string
	)
	m.Store.Read(func(d *store.Data) {
		c = d.Cert(j.certID)
		if c != nil {
			acct = d.Account(c.AccountID)
			profile = d.DNSProfile(c.Challenge.DNSProfileID)
		}
		res = d.Settings.DNSResolvers
	})
	if c == nil {
		return
	}
	if j.deployOnly {
		m.runDeploy(ctx, c)
		return
	}
	if !j.force {
		if due, _ := DueForRenewal(c, time.Now().UTC()); !due {
			return
		}
	}
	fail := func(err error) {
		msg := err.Error()
		if hint := issuer.Explain(err, c); hint != "" {
			msg = hint + "\n\nDetails: " + msg
		}
		m.Store.AddLog(c.ID, "error", "Issuance failed: %s", msg)
		log.Printf("[%s] issuance failed: %s", c.Name, msg)
		m.setStatus(c.ID, func(s *store.CertStatus) {
			s.State = "error"
			s.LastError = msg
			s.FailureCount++
			s.NextAttempt = time.Now().UTC().Add(backoff(s.FailureCount))
		})
	}
	if acct == nil {
		fail(errors.New("no ACME account selected"))
		return
	}
	m.setStatus(c.ID, func(s *store.CertStatus) {
		s.State = "renewing"
		s.LastAttempt = time.Now().UTC()
	})
	m.Store.AddLog(c.ID, "info", "Requesting certificate for %s", strings.Join(c.Domains, ", "))

	if acct.Registration == "" {
		if err := issuer.EnsureAccount(acct); err != nil {
			fail(err)
			return
		}
		_ = m.Store.Update(func(d *store.Data) error {
			if a := d.Account(acct.ID); a != nil {
				a.KeyPEM, a.Registration = acct.KeyPEM, acct.Registration
			}
			return nil
		})
	}
	prevLeaf, _ := m.loadLeaf(c.ID)
	logf := func(level, msg string) { m.Store.AddLog(c.ID, level, "%s", msg) }
	result, err := issuer.Issue(issuer.Request{Cert: c, Account: acct, DNSProfile: profile, Resolvers: res, PreviousCert: prevLeaf, Log: logf})
	if err != nil {
		fail(err)
		return
	}
	pfxPass, err := secret.Unprotect(c.PFXPassword)
	if err != nil {
		fail(fmt.Errorf("read PFX password: %w", err))
		return
	}
	bundle, err := deploy.Save(m.CertDir(c.ID), result, pfxPass, c.Domains)
	if err != nil {
		fail(fmt.Errorf("save certificate: %w", err))
		return
	}
	prevThumb := c.Status.Thumbprint
	m.setStatus(c.ID, func(s *store.CertStatus) {
		s.State = "valid"
		s.LastError = ""
		s.FailureCount = 0
		s.NextAttempt = time.Time{}
		s.LastSuccess = time.Now().UTC()
		s.NotBefore = result.Leaf.NotBefore.UTC()
		s.NotAfter = result.Leaf.NotAfter.UTC()
		if prevThumb != bundle.Thumbprint {
			s.PrevThumbprint = prevThumb
		}
		s.Thumbprint = bundle.Thumbprint
		s.Serial = fmt.Sprintf("%X", result.Leaf.SerialNumber)
		s.Issuer = result.Leaf.Issuer.CommonName
		s.CertURL = result.CertURL
		s.IssuedDomains = append([]string(nil), c.Domains...)
		s.ARIRenewAt = time.Time{}
		s.LastARICheck = time.Time{}
	})
	m.Store.AddLog(c.ID, "info", "Issued certificate %s (expires %s, issuer %s)", bundle.Thumbprint, result.Leaf.NotAfter.UTC().Format("2006-01-02"), result.Leaf.Issuer.CommonName)
	log.Printf("[%s] issued %s", c.Name, bundle.Thumbprint)

	m.Store.Read(func(d *store.Data) { c = d.Cert(j.certID) })
	if c != nil {
		m.runDeploy(ctx, c)
	}
}

// runDeploy runs every enabled deploy step for an issued certificate.
func (m *Manager) runDeploy(ctx context.Context, c *store.Certificate) {
	if c.Status.Thumbprint == "" {
		m.Store.AddLog(c.ID, "warn", "Nothing to deploy: certificate has not been issued yet")
		return
	}
	pfxPass, _ := secret.Unprotect(c.PFXPassword)
	b := deploy.Load(m.CertDir(c.ID), pfxPass, c.Status.IssuedDomains, c.Status.Thumbprint, c.Status.PrevThumbprint, c.Status.NotAfter)
	var failed []string
	ran := 0
	for i, st := range c.Deploy {
		if !st.Enabled {
			continue
		}
		ran++
		label := fmt.Sprintf("Step %d (%s)", i+1, deploy.StepTypes[st.Type])
		out, err := deploy.Run(ctx, b, deploy.Step{Type: st.Type, Options: st.Options}, filepath.Join(m.DataDir, "tmp"))
		out = strings.TrimSpace(out)
		if err != nil {
			failed = append(failed, label)
			m.Store.AddLog(c.ID, "error", "%s failed: %v\n%s", label, err, out)
			continue
		}
		m.Store.AddLog(c.ID, "info", "%s succeeded\n%s", label, out)
	}
	m.setStatus(c.ID, func(s *store.CertStatus) {
		switch {
		case ran == 0:
			s.LastDeploy = "No deploy steps configured"
			s.DeployFailed = false
		case len(failed) > 0:
			s.LastDeploy = fmt.Sprintf("%d of %d steps failed: %s", len(failed), ran, strings.Join(failed, ", "))
			s.DeployFailed = true
			s.NextAttempt = time.Now().UTC().Add(time.Hour)
		default:
			s.LastDeploy = fmt.Sprintf("All %d steps succeeded at %s", ran, time.Now().UTC().Format(time.RFC3339))
			s.DeployFailed = false
			s.NextAttempt = time.Time{}
		}
	})
}

// Busy reports whether any work is queued or running.
func (m *Manager) Busy() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pending) > 0
}
