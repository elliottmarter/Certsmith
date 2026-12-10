// Package web serves the Certsmith management UI and JSON API.
package web

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/elliottmarter/certsmith/internal/deploy"
	"github.com/elliottmarter/certsmith/internal/issuer"
	"github.com/elliottmarter/certsmith/internal/manager"
	"github.com/elliottmarter/certsmith/internal/providers"
	"github.com/elliottmarter/certsmith/internal/secret"
	"github.com/elliottmarter/certsmith/internal/store"
)

//go:embed static
var static embed.FS

// Version is set by main.
var Version = "dev"

// Server is the HTTP server.
type Server struct {
	M *manager.Manager
	S *store.Store
}

// IsLoopback reports whether a listen address only accepts local connections.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Handler returns the root handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(static, "static")
	mux.Handle("GET /", http.FileServer(http.FS(sub)))

	mux.HandleFunc("GET /api/state", s.getState)
	mux.HandleFunc("GET /api/providers", s.getProviders)
	mux.HandleFunc("GET /api/log", s.getLog)
	mux.HandleFunc("PUT /api/settings", s.putSettings)

	mux.HandleFunc("POST /api/accounts", s.postAccount)
	mux.HandleFunc("DELETE /api/accounts/{id}", s.deleteAccount)

	mux.HandleFunc("POST /api/dns-profiles", s.saveDNSProfile)
	mux.HandleFunc("PUT /api/dns-profiles/{id}", s.saveDNSProfile)
	mux.HandleFunc("DELETE /api/dns-profiles/{id}", s.deleteDNSProfile)

	mux.HandleFunc("POST /api/certificates", s.saveCert)
	mux.HandleFunc("PUT /api/certificates/{id}", s.saveCert)
	mux.HandleFunc("DELETE /api/certificates/{id}", s.deleteCert)
	mux.HandleFunc("POST /api/certificates/{id}/renew", s.renewCert)
	mux.HandleFunc("POST /api/certificates/{id}/redeploy", s.redeployCert)
	mux.HandleFunc("GET /api/certificates/{id}/download/{file}", s.download)
	mux.HandleFunc("GET /api/certificates/{id}/pfx-password", s.pfxPassword)

	return s.guard(mux)
}

// guard enforces: Host header allow-list (DNS rebinding), optional Basic auth,
// and a custom header on state-changing requests (CSRF).
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var settings store.Settings
		s.S.Read(func(d *store.Data) { settings = d.Settings })

		if IsLoopback(settings.ListenAddr) {
			host := r.Host
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			host = strings.Trim(host, "[]")
			if ip := net.ParseIP(host); !(host == "localhost" || (ip != nil && ip.IsLoopback())) {
				http.Error(w, "forbidden host", http.StatusForbidden)
				return
			}
		}
		if settings.AdminPasswordHash != "" {
			_, pass, ok := r.BasicAuth()
			if !ok || bcrypt.CompareHashAndPassword([]byte(settings.AdminPasswordHash), []byte(pass)) != nil {
				w.Header().Set("WWW-Authenticate", `Basic realm="Certsmith"`)
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if r.Header.Get("X-Certsmith") != "1" {
				http.Error(w, "missing X-Certsmith header", http.StatusForbidden)
				return
			}
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(v)
}

// ---- views ----

type accountView struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Email        string    `json:"email"`
	DirectoryURL string    `json:"directoryUrl"`
	Registered   bool      `json:"registered"`
	EAB          bool      `json:"eab"`
	CreatedAt    time.Time `json:"createdAt"`
}

type dnsProfileView struct {
	ID                         string          `json:"id"`
	Name                       string          `json:"name"`
	Provider                   string          `json:"provider"`
	ProviderName               string          `json:"providerName"`
	SetKeys                    map[string]bool `json:"setKeys"`
	DisableCompletePropagation bool            `json:"disableCompletePropagation"`
	SkipPropagationCheckSecs   int             `json:"skipPropagationCheckSeconds"`
}

type certView struct {
	store.Certificate
	RenewAt time.Time `json:"renewAt,omitempty"`
	Busy    bool      `json:"busy"`
}

func (s *Server) getState(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"version": Version, "stepTypes": deploy.StepTypes}
	s.S.Read(func(d *store.Data) {
		set := d.Settings
		out["settings"] = map[string]any{
			"listenAddr":           set.ListenAddr,
			"checkIntervalMinutes": set.CheckIntervalMinutes,
			"dnsResolvers":         set.DNSResolvers,
			"hasPassword":          set.AdminPasswordHash != "",
		}
		accts := []accountView{}
		for _, a := range d.Accounts {
			accts = append(accts, accountView{a.ID, a.Name, a.Email, a.DirectoryURL, a.Registration != "", a.EABKeyID != "", a.CreatedAt})
		}
		out["accounts"] = accts
		profs := []dnsProfileView{}
		for _, p := range d.DNSProfiles {
			v := dnsProfileView{ID: p.ID, Name: p.Name, Provider: p.Provider, SetKeys: map[string]bool{}, DisableCompletePropagation: p.DisableCompletePropagation, SkipPropagationCheckSecs: p.SkipPropagationCheckSeconds}
			if pi, ok := providers.Lookup(p.Provider); ok {
				v.ProviderName = pi.Name
			}
			for k, val := range p.Env {
				v.SetKeys[k] = val != ""
			}
			profs = append(profs, v)
		}
		out["dnsProfiles"] = profs
		certs := []certView{}
		for _, c := range d.SortedCerts() {
			cc := *c
			cc.PFXPassword = ""
			certs = append(certs, certView{Certificate: cc, RenewAt: manager.RenewAt(c), Busy: s.M.IsBusy(c.ID)})
		}
		out["certificates"] = certs
	})
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getProviders(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, providers.Catalog())
}

func (s *Server) getLog(w http.ResponseWriter, r *http.Request) {
	certID := r.URL.Query().Get("cert")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	var out []store.LogEntry
	s.S.Read(func(d *store.Data) {
		for i := len(d.Log) - 1; i >= 0 && len(out) < limit; i-- {
			if certID == "" || d.Log[i].CertID == certID {
				out = append(out, d.Log[i])
			}
		}
	})
	if out == nil {
		out = []store.LogEntry{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ListenAddr           string   `json:"listenAddr"`
		CheckIntervalMinutes int      `json:"checkIntervalMinutes"`
		DNSResolvers         []string `json:"dnsResolvers"`
		NewPassword          string   `json:"newPassword"`
		ClearPassword        bool     `json:"clearPassword"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, 400, err)
		return
	}
	if _, _, err := net.SplitHostPort(in.ListenAddr); err != nil {
		writeErr(w, 400, fmt.Errorf("listen address must look like 127.0.0.1:8471"))
		return
	}
	if in.CheckIntervalMinutes < 5 {
		in.CheckIntervalMinutes = 5
	}
	err := s.S.Update(func(d *store.Data) error {
		if in.NewPassword != "" {
			h, err := bcrypt.GenerateFromPassword([]byte(in.NewPassword), bcrypt.DefaultCost)
			if err != nil {
				return err
			}
			d.Settings.AdminPasswordHash = string(h)
		} else if in.ClearPassword {
			d.Settings.AdminPasswordHash = ""
		}
		if !IsLoopback(in.ListenAddr) && d.Settings.AdminPasswordHash == "" {
			return errors.New("set an admin password before listening on a non-local address")
		}
		d.Settings.ListenAddr = in.ListenAddr
		d.Settings.CheckIntervalMinutes = in.CheckIntervalMinutes
		var res []string
		for _, x := range in.DNSResolvers {
			if x = strings.TrimSpace(x); x != "" {
				res = append(res, x)
			}
		}
		d.Settings.DNSResolvers = res
		return nil
	})
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]string{"status": "saved", "note": "A changed listen address takes effect after restarting Certsmith."})
}

// ---- accounts ----

var emailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

func (s *Server) postAccount(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name         string `json:"name"`
		Email        string `json:"email"`
		DirectoryURL string `json:"directoryUrl"`
		EABKeyID     string `json:"eabKeyId"`
		EABHMAC      string `json:"eabHmac"`
		AcceptTOS    bool   `json:"acceptTos"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, 400, err)
		return
	}
	if !in.AcceptTOS {
		writeErr(w, 400, errors.New("you must accept the CA's terms of service"))
		return
	}
	if in.Email != "" && !emailRe.MatchString(in.Email) {
		writeErr(w, 400, errors.New("invalid e-mail address"))
		return
	}
	if !strings.HasPrefix(in.DirectoryURL, "https://") {
		writeErr(w, 400, errors.New("directory URL must start with https://"))
		return
	}
	acct := &store.Account{ID: store.NewID(), Name: strings.TrimSpace(in.Name), Email: in.Email, DirectoryURL: in.DirectoryURL, EABKeyID: strings.TrimSpace(in.EABKeyID), CreatedAt: time.Now().UTC()}
	if acct.Name == "" {
		acct.Name = acct.Email
	}
	if in.EABHMAC != "" {
		p, err := secret.Protect(strings.TrimSpace(in.EABHMAC))
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		acct.EABHMAC = p
	}
	if err := issuer.EnsureAccount(acct); err != nil {
		writeErr(w, 502, err)
		return
	}
	_ = s.S.Update(func(d *store.Data) error { d.Accounts = append(d.Accounts, acct); return nil })
	s.S.AddLog("", "info", "Registered ACME account %s at %s", acct.Name, acct.DirectoryURL)
	writeJSON(w, 201, map[string]string{"id": acct.ID})
}

func (s *Server) deleteAccount(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.S.Update(func(d *store.Data) error {
		for _, c := range d.Certificates {
			if c.AccountID == id {
				return fmt.Errorf("account is used by certificate %q", c.Name)
			}
		}
		for i, a := range d.Accounts {
			if a.ID == id {
				d.Accounts = append(d.Accounts[:i], d.Accounts[i+1:]...)
				return nil
			}
		}
		return store.ErrNotFound
	})
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

// ---- DNS profiles ----

func (s *Server) saveDNSProfile(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name                       string            `json:"name"`
		Provider                   string            `json:"provider"`
		Env                        map[string]string `json:"env"` // empty value = keep existing
		ClearKeys                  []string          `json:"clearKeys"`
		DisableCompletePropagation bool              `json:"disableCompletePropagation"`
		SkipPropagationCheckSecs   int               `json:"skipPropagationCheckSeconds"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, 400, err)
		return
	}
	if _, ok := providers.Lookup(in.Provider); !ok {
		writeErr(w, 400, fmt.Errorf("unknown DNS provider %q", in.Provider))
		return
	}
	if strings.TrimSpace(in.Name) == "" {
		writeErr(w, 400, errors.New("name is required"))
		return
	}
	envKey := regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	id := r.PathValue("id")
	err := s.S.Update(func(d *store.Data) error {
		var p *store.DNSProfile
		if id == "" {
			p = &store.DNSProfile{ID: store.NewID(), Env: map[string]string{}}
			d.DNSProfiles = append(d.DNSProfiles, p)
		} else if p = d.DNSProfile(id); p == nil {
			return store.ErrNotFound
		}
		if p.Provider != in.Provider {
			p.Env = map[string]string{}
		}
		p.Name = strings.TrimSpace(in.Name)
		p.Provider = in.Provider
		p.DisableCompletePropagation = in.DisableCompletePropagation
		if in.SkipPropagationCheckSecs < 0 || in.SkipPropagationCheckSecs > 3600 {
			return errors.New("wait time must be between 0 and 3600 seconds")
		}
		p.SkipPropagationCheckSeconds = in.SkipPropagationCheckSecs
		for k, v := range in.Env {
			if !envKey.MatchString(k) {
				return fmt.Errorf("invalid variable name %q", k)
			}
			if v == "" {
				continue
			}
			enc, err := secret.Protect(v)
			if err != nil {
				return err
			}
			p.Env[k] = enc
		}
		for _, k := range in.ClearKeys {
			delete(p.Env, k)
		}
		id = p.ID
		return nil
	})
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]string{"id": id})
}

func (s *Server) deleteDNSProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.S.Update(func(d *store.Data) error {
		for _, c := range d.Certificates {
			if c.Challenge.Type == "dns-01" && c.Challenge.DNSProfileID == id {
				return fmt.Errorf("DNS credentials are used by certificate %q", c.Name)
			}
		}
		for i, p := range d.DNSProfiles {
			if p.ID == id {
				d.DNSProfiles = append(d.DNSProfiles[:i], d.DNSProfiles[i+1:]...)
				return nil
			}
		}
		return store.ErrNotFound
	})
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

// ---- certificates ----

var domainRe = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$`)

func (s *Server) saveCert(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name            string             `json:"name"`
		Client          string             `json:"client"`
		Domains         []string           `json:"domains"`
		AccountID       string             `json:"accountId"`
		KeyType         string             `json:"keyType"`
		RenewBeforeDays int                `json:"renewBeforeDays"`
		Profile         string             `json:"profile"`
		Enabled         bool               `json:"enabled"`
		Challenge       store.Challenge    `json:"challenge"`
		Deploy          []store.DeployStep `json:"deploy"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, 400, err)
		return
	}
	var domains []string
	seen := map[string]bool{}
	for _, dmn := range in.Domains {
		dmn = strings.ToLower(strings.TrimSpace(dmn))
		if dmn == "" || seen[dmn] {
			continue
		}
		if !domainRe.MatchString(dmn) {
			writeErr(w, 400, fmt.Errorf("%q is not a valid domain name", dmn))
			return
		}
		seen[dmn] = true
		domains = append(domains, dmn)
	}
	if len(domains) == 0 {
		writeErr(w, 400, errors.New("at least one domain is required"))
		return
	}
	if _, err := issuer.KeyType(in.KeyType); err != nil {
		writeErr(w, 400, err)
		return
	}
	switch in.Challenge.Type {
	case "dns-01":
		in.Challenge = store.Challenge{Type: "dns-01", DNSProfileID: in.Challenge.DNSProfileID}
	case "http-01":
		for _, dmn := range domains {
			if strings.HasPrefix(dmn, "*.") {
				writeErr(w, 400, errors.New("wildcard domains need the DNS-01 challenge"))
				return
			}
		}
		in.Challenge.DNSProfileID = ""
		if in.Challenge.HTTPMode != "standalone" {
			in.Challenge.HTTPMode = "webroot"
		}
	default:
		writeErr(w, 400, errors.New("challenge type must be dns-01 or http-01"))
		return
	}
	for i := range in.Deploy {
		if _, ok := deploy.StepTypes[in.Deploy[i].Type]; !ok {
			writeErr(w, 400, fmt.Errorf("unknown deploy step %q", in.Deploy[i].Type))
			return
		}
		if in.Deploy[i].Options == nil {
			in.Deploy[i].Options = map[string]string{}
		}
	}
	if in.RenewBeforeDays < 0 {
		in.RenewBeforeDays = 0
	}
	id := r.PathValue("id")
	err := s.S.Update(func(d *store.Data) error {
		if d.Account(in.AccountID) == nil {
			return errors.New("choose an ACME account")
		}
		if in.Challenge.Type == "dns-01" && d.DNSProfile(in.Challenge.DNSProfileID) == nil {
			return errors.New("choose DNS credentials for the DNS-01 challenge")
		}
		var c *store.Certificate
		if id == "" {
			pass, err := manager.NewPFXPassword()
			if err != nil {
				return err
			}
			c = &store.Certificate{ID: store.NewID(), CreatedAt: time.Now().UTC(), PFXPassword: pass, Status: store.CertStatus{State: "pending"}}
			d.Certificates = append(d.Certificates, c)
		} else if c = d.Cert(id); c == nil {
			return store.ErrNotFound
		}
		c.Name = strings.TrimSpace(in.Name)
		if c.Name == "" {
			c.Name = domains[0]
		}
		c.Client = strings.TrimSpace(in.Client)
		c.Domains = domains
		c.AccountID = in.AccountID
		c.KeyType = in.KeyType
		c.RenewBeforeDays = in.RenewBeforeDays
		c.Profile = strings.TrimSpace(in.Profile)
		c.Enabled = in.Enabled
		c.Challenge = in.Challenge
		c.Deploy = in.Deploy
		// Configuration changed: allow an immediate retry.
		c.Status.NextAttempt = time.Time{}
		id = c.ID
		return nil
	})
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]string{"id": id})
}

func (s *Server) deleteCert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.M.IsBusy(id) {
		writeErr(w, 409, errors.New("certificate is being processed; try again shortly"))
		return
	}
	err := s.S.Update(func(d *store.Data) error {
		for i, c := range d.Certificates {
			if c.ID == id {
				d.Certificates = append(d.Certificates[:i], d.Certificates[i+1:]...)
				return nil
			}
		}
		return store.ErrNotFound
	})
	if err != nil {
		writeErr(w, 404, err)
		return
	}
	_ = os.RemoveAll(s.M.CertDir(id))
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) renewCert(w http.ResponseWriter, r *http.Request) {
	s.enqueue(w, r.PathValue("id"), false)
}

func (s *Server) redeployCert(w http.ResponseWriter, r *http.Request) {
	s.enqueue(w, r.PathValue("id"), true)
}

func (s *Server) enqueue(w http.ResponseWriter, id string, deployOnly bool) {
	var ok bool
	s.S.Read(func(d *store.Data) { ok = d.Cert(id) != nil })
	if !ok {
		writeErr(w, 404, store.ErrNotFound)
		return
	}
	if !s.M.Enqueue(id, true, deployOnly) {
		writeErr(w, 409, errors.New("already queued"))
		return
	}
	writeJSON(w, 202, map[string]string{"status": "queued"})
}

func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	files := map[string]string{"fullchain.pem": "fullchain.pem", "cert.pem": "cert.pem", "chain.pem": "chain.pem", "certificate.pfx": "certificate.pfx"}
	name, ok := files[r.PathValue("file")]
	if !ok {
		writeErr(w, 404, store.ErrNotFound)
		return
	}
	var c *store.Certificate
	s.S.Read(func(d *store.Data) { c = d.Cert(id) })
	if c == nil {
		writeErr(w, 404, store.ErrNotFound)
		return
	}
	path := filepath.Join(s.M.CertDir(id), name)
	if _, err := os.Stat(path); err != nil {
		writeErr(w, 404, errors.New("certificate not issued yet"))
		return
	}
	base := strings.ReplaceAll(c.Domains[0], "*", "wildcard")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s"`, base, name))
	http.ServeFile(w, r, path)
}

func (s *Server) pfxPassword(w http.ResponseWriter, r *http.Request) {
	var c *store.Certificate
	s.S.Read(func(d *store.Data) { c = d.Cert(r.PathValue("id")) })
	if c == nil {
		writeErr(w, 404, store.ErrNotFound)
		return
	}
	pass, err := secret.Unprotect(c.PFXPassword)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]string{"password": pass})
}
