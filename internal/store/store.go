// Package store persists Certsmith's configuration and state as a single JSON
// document. Writes are atomic (write to temp file, then rename).
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Well-known ACME directories.
const (
	LetsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Settings are global application settings.
type Settings struct {
	// ListenAddr is where the web UI listens. Defaults to 127.0.0.1:8471.
	ListenAddr string `json:"listenAddr"`
	// AdminPasswordHash is a bcrypt hash. Required when ListenAddr is not loopback.
	AdminPasswordHash string `json:"adminPasswordHash,omitempty"`
	// CheckIntervalMinutes controls how often the scheduler looks for work.
	CheckIntervalMinutes int `json:"checkIntervalMinutes"`
	// DNSResolvers optionally overrides the resolvers used for DNS-01 propagation checks (host:port).
	DNSResolvers []string `json:"dnsResolvers,omitempty"`
}

// Account is an ACME account (one per e-mail + CA directory pair).
type Account struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Email        string    `json:"email"`
	DirectoryURL string    `json:"directoryUrl"`
	KeyPEM       string    `json:"keyPem"`       // protected (see package secret)
	Registration string    `json:"registration"` // raw JSON of registration.Resource
	EABKeyID     string    `json:"eabKeyId,omitempty"`
	EABHMAC      string    `json:"eabHmac,omitempty"` // protected
	CreatedAt    time.Time `json:"createdAt"`
}

// DNSProfile is a set of credentials for one DNS provider, typically one per client.
type DNSProfile struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Provider string `json:"provider"` // lego provider code, e.g. "cloudflare"
	// Env holds the provider's configuration variables. Values are protected.
	Env map[string]string `json:"env"`
	// Optional per-profile propagation tuning.
	DisableCompletePropagation bool `json:"disableCompletePropagation,omitempty"`
	// SkipPropagationCheckSeconds > 0 skips Certsmith's own DNS lookups and just
	// waits this long before asking the CA to validate. Useful when the local
	// network intercepts or filters outbound DNS.
	SkipPropagationCheckSeconds int `json:"skipPropagationCheckSeconds,omitempty"`
}

// Challenge describes how domain ownership is proven.
type Challenge struct {
	Type         string `json:"type"` // "dns-01" or "http-01"
	DNSProfileID string `json:"dnsProfileId,omitempty"`
	// HTTP-01 options.
	HTTPMode    string `json:"httpMode,omitempty"`    // "webroot" or "standalone"
	WebrootPath string `json:"webrootPath,omitempty"` // site root; challenge files go in .well-known/acme-challenge
	HTTPPort    int    `json:"httpPort,omitempty"`    // standalone listener port (default 80)
}

// DeployStep is an action run after a certificate is issued or renewed.
type DeployStep struct {
	Type    string            `json:"type"` // "certstore", "iis", "rds", "export", "script"
	Enabled bool              `json:"enabled"`
	Options map[string]string `json:"options"`
}

// CertStatus is runtime state for a managed certificate.
type CertStatus struct {
	State          string    `json:"state"` // "pending", "valid", "error", "renewing"
	LastAttempt    time.Time `json:"lastAttempt,omitempty"`
	LastSuccess    time.Time `json:"lastSuccess,omitempty"`
	LastError      string    `json:"lastError,omitempty"`
	FailureCount   int       `json:"failureCount,omitempty"`
	NextAttempt    time.Time `json:"nextAttempt,omitempty"`
	NotBefore      time.Time `json:"notBefore,omitempty"`
	NotAfter       time.Time `json:"notAfter,omitempty"`
	Thumbprint     string    `json:"thumbprint,omitempty"` // SHA-1, upper-case hex (Windows style)
	PrevThumbprint string    `json:"prevThumbprint,omitempty"`
	Serial         string    `json:"serial,omitempty"`
	Issuer         string    `json:"issuer,omitempty"`
	ARIRenewAt     time.Time `json:"ariRenewAt,omitempty"`
	CertURL        string    `json:"certUrl,omitempty"`
	LastDeploy     string    `json:"lastDeploy,omitempty"` // summary of last deploy run
	DeployFailed   bool      `json:"deployFailed,omitempty"`
	IssuedDomains  []string  `json:"issuedDomains,omitempty"`
	LastARICheck   time.Time `json:"lastAriCheck,omitempty"`
}

// Certificate is a managed certificate definition plus its status.
type Certificate struct {
	ID              string       `json:"id"`
	Name            string       `json:"name"`
	Client          string       `json:"client,omitempty"` // free-text grouping label
	Domains         []string     `json:"domains"`
	AccountID       string       `json:"accountId"`
	KeyType         string       `json:"keyType"`           // "rsa2048", "rsa3072", "rsa4096", "ec256", "ec384"
	RenewBeforeDays int          `json:"renewBeforeDays"`   // 0 = automatic (one third of lifetime / ARI)
	Profile         string       `json:"profile,omitempty"` // ACME profile, e.g. "shortlived"
	Enabled         bool         `json:"enabled"`
	PFXPassword     string       `json:"pfxPassword"` // protected
	Challenge       Challenge    `json:"challenge"`
	Deploy          []DeployStep `json:"deploy"`
	Status          CertStatus   `json:"status"`
	CreatedAt       time.Time    `json:"createdAt"`
}

// LogEntry is an activity record.
type LogEntry struct {
	Time    time.Time `json:"time"`
	CertID  string    `json:"certId,omitempty"`
	Level   string    `json:"level"` // "info", "warn", "error"
	Message string    `json:"message"`
}

// Data is the whole persisted document.
type Data struct {
	Version      int            `json:"version"`
	Settings     Settings       `json:"settings"`
	Accounts     []*Account     `json:"accounts"`
	DNSProfiles  []*DNSProfile  `json:"dnsProfiles"`
	Certificates []*Certificate `json:"certificates"`
	Log          []LogEntry     `json:"log"`
}

const maxLogEntries = 2000

// Store is a concurrency-safe JSON-file backed store.
type Store struct {
	mu   sync.RWMutex
	path string
	data *Data
}

// ErrNotFound is returned when an item does not exist.
var ErrNotFound = errors.New("not found")

// Open loads (or initialises) the store at path.
func Open(path string) (*Store, error) {
	s := &Store{path: path}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		s.data = &Data{Version: 1}
	case err != nil:
		return nil, err
	default:
		s.data = &Data{}
		if err := json.Unmarshal(b, s.data); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
	}
	if s.data.Settings.ListenAddr == "" {
		s.data.Settings.ListenAddr = "127.0.0.1:8471"
	}
	if s.data.Settings.CheckIntervalMinutes <= 0 {
		s.data.Settings.CheckIntervalMinutes = 60
	}
	return s, s.saveLocked()
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Read runs fn with a deep copy of the data; changes are discarded.
func (s *Store) Read(fn func(d *Data)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fn(clone(s.data))
}

// Update runs fn against the live data and persists it if fn returns nil.
func (s *Store) Update(fn func(d *Data) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	backup := clone(s.data)
	if err := fn(s.data); err != nil {
		s.data = backup
		return err
	}
	if len(s.data.Log) > maxLogEntries {
		s.data.Log = s.data.Log[len(s.data.Log)-maxLogEntries:]
	}
	return s.saveLocked()
}

// AddLog appends an activity entry.
func (s *Store) AddLog(certID, level, format string, args ...any) {
	_ = s.Update(func(d *Data) error {
		d.Log = append(d.Log, LogEntry{Time: time.Now().UTC(), CertID: certID, Level: level, Message: fmt.Sprintf(format, args...)})
		return nil
	})
}

func clone(d *Data) *Data {
	b, _ := json.Marshal(d)
	out := &Data{}
	_ = json.Unmarshal(b, out)
	return out
}

// NewID returns a short random identifier.
func NewID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Lookup helpers (operate on a *Data obtained from Read/Update).

func (d *Data) Cert(id string) *Certificate {
	for _, c := range d.Certificates {
		if c.ID == id {
			return c
		}
	}
	return nil
}

func (d *Data) Account(id string) *Account {
	for _, a := range d.Accounts {
		if a.ID == id {
			return a
		}
	}
	return nil
}

func (d *Data) DNSProfile(id string) *DNSProfile {
	for _, p := range d.DNSProfiles {
		if p.ID == id {
			return p
		}
	}
	return nil
}

// SortedCerts returns certificates ordered by client then name.
func (d *Data) SortedCerts() []*Certificate {
	out := append([]*Certificate(nil), d.Certificates...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Client != out[j].Client {
			return out[i].Client < out[j].Client
		}
		return out[i].Name < out[j].Name
	})
	return out
}
