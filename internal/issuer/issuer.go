// Package issuer talks to ACME CAs (via the lego library) to register
// accounts and obtain certificates.
package issuer

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/challenge/http01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/http/webroot"
	"github.com/go-acme/lego/v4/registration"

	"github.com/elliottmarter/certsmith/internal/providers"
	"github.com/elliottmarter/certsmith/internal/secret"
	"github.com/elliottmarter/certsmith/internal/store"
)

// UserAgent is sent to the ACME server.
var UserAgent = "certsmith"

type acmeUser struct {
	email string
	reg   *registration.Resource
	key   crypto.PrivateKey
}

func (u *acmeUser) GetEmail() string                        { return u.email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.reg }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

// KeyType maps Certsmith key type names to lego's.
func KeyType(s string) (certcrypto.KeyType, error) {
	switch strings.ToLower(s) {
	case "", "rsa2048":
		return certcrypto.RSA2048, nil
	case "rsa3072":
		return certcrypto.RSA3072, nil
	case "rsa4096":
		return certcrypto.RSA4096, nil
	case "ec256":
		return certcrypto.EC256, nil
	case "ec384":
		return certcrypto.EC384, nil
	}
	return "", fmt.Errorf("unknown key type %q", s)
}

// EnsureAccount makes sure the account has a key and is registered with the
// CA. It mutates acct (caller persists it).
func EnsureAccount(acct *store.Account) error {
	user, err := loadUser(acct)
	if err != nil {
		return err
	}
	if user.reg != nil {
		return nil
	}
	cfg := lego.NewConfig(user)
	cfg.CADirURL = acct.DirectoryURL
	cfg.UserAgent = UserAgent
	client, err := lego.NewClient(cfg)
	if err != nil {
		return fmt.Errorf("contact CA: %w", err)
	}
	var reg *registration.Resource
	if acct.EABKeyID != "" {
		hmac, err := secret.Unprotect(acct.EABHMAC)
		if err != nil {
			return err
		}
		reg, err = client.Registration.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{
			TermsOfServiceAgreed: true, Kid: acct.EABKeyID, HmacEncoded: hmac,
		})
		if err != nil {
			return fmt.Errorf("register account: %w", err)
		}
	} else {
		reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return fmt.Errorf("register account: %w", err)
		}
	}
	b, _ := json.Marshal(reg)
	acct.Registration = string(b)
	return nil
}

func loadUser(acct *store.Account) (*acmeUser, error) {
	u := &acmeUser{email: acct.Email}
	if acct.KeyPEM == "" {
		k, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
		if err != nil {
			return nil, err
		}
		p, err := secret.Protect(string(certcrypto.PEMEncode(k)))
		if err != nil {
			return nil, err
		}
		acct.KeyPEM = p
		u.key = k
	} else {
		pemKey, err := secret.Unprotect(acct.KeyPEM)
		if err != nil {
			return nil, fmt.Errorf("read account key: %w", err)
		}
		u.key, err = certcrypto.ParsePEMPrivateKey([]byte(pemKey))
		if err != nil {
			return nil, err
		}
	}
	if acct.Registration != "" {
		u.reg = &registration.Resource{}
		if err := json.Unmarshal([]byte(acct.Registration), u.reg); err != nil {
			return nil, err
		}
	}
	return u, nil
}

// Request is everything needed to issue one certificate.
type Request struct {
	Cert       *store.Certificate
	Account    *store.Account
	DNSProfile *store.DNSProfile // required for dns-01
	Resolvers  []string
	// PreviousCert, when set, is used for the ARI "replaces" field.
	PreviousCert *x509.Certificate
	// Log receives progress messages for the activity log (optional).
	Log LogFunc
}

// Result is a freshly issued certificate.
type Result struct {
	Leaf       *x509.Certificate
	CertPEM    []byte // leaf only
	IssuerPEM  []byte // intermediate chain
	FullPEM    []byte // leaf + chain
	KeyPEM     []byte
	CertURL    string
	PrivateKey crypto.PrivateKey
}

// Issue obtains a certificate. It may take several minutes (DNS propagation).
func Issue(req Request) (*Result, error) {
	c := req.Cert
	if req.Log == nil {
		req.Log = func(string, string) {}
	}
	if len(c.Domains) == 0 {
		return nil, errors.New("no domains configured")
	}
	user, err := loadUser(req.Account)
	if err != nil {
		return nil, err
	}
	if user.reg == nil {
		return nil, errors.New("ACME account is not registered yet")
	}
	kt, err := KeyType(c.KeyType)
	if err != nil {
		return nil, err
	}
	cfg := lego.NewConfig(user)
	cfg.CADirURL = req.Account.DirectoryURL
	cfg.UserAgent = UserAgent
	cfg.Certificate.KeyType = kt
	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("contact CA: %w", err)
	}

	privKey, err := certcrypto.GeneratePrivateKey(kt)
	if err != nil {
		return nil, err
	}
	obtain := func() (*certificate.Resource, error) {
		or := certificate.ObtainRequest{
			Domains:    c.Domains,
			PrivateKey: privKey,
			Bundle:     true,
			Profile:    c.Profile,
		}
		if req.PreviousCert != nil {
			if id, err := certificate.MakeARICertID(req.PreviousCert); err == nil {
				or.ReplacesCertID = id
			}
		}
		res, err := client.Certificate.Obtain(or)
		if err != nil && or.ReplacesCertID != "" && strings.Contains(strings.ToLower(err.Error()), "replace") {
			// The CA rejected the ARI hint (e.g. already replaced); retry without it.
			or.ReplacesCertID = ""
			res, err = client.Certificate.Obtain(or)
		}
		return res, err
	}

	var res *certificate.Resource
	switch c.Challenge.Type {
	case "dns-01":
		p := req.DNSProfile
		if p == nil {
			return nil, errors.New("DNS-01 selected but no DNS credentials profile is set")
		}
		env := map[string]string{}
		for k, v := range p.Env {
			plain, err := secret.Unprotect(v)
			if err != nil {
				return nil, fmt.Errorf("read DNS credential %s: %w", k, err)
			}
			if plain != "" {
				env[k] = plain
			}
		}
		err = providers.WithEnv(env, func() error {
			rawProv, err := providers.New(p.Provider)
			if err != nil {
				return fmt.Errorf("DNS provider %s: %w", p.Provider, err)
			}
			provName := p.Provider
			if info, ok := providers.Lookup(p.Provider); ok {
				provName = info.Name
			}
			prov, logged := wrapDNS(rawProv, provName, req.Log)
			var opts []dns01.ChallengeOption
			if len(req.Resolvers) > 0 {
				opts = append(opts, dns01.AddRecursiveNameservers(dns01.ParseNameservers(req.Resolvers)))
			}
			if p.DisableCompletePropagation {
				opts = append(opts, dns01.DisableAuthoritativeNssPropagationRequirement())
			}
			opts = append(opts, dns01.WrapPreCheck(logged.preCheck(time.Duration(p.SkipPropagationCheckSeconds)*time.Second)))
			if err := client.Challenge.SetDNS01Provider(prov, opts...); err != nil {
				return err
			}
			res, err = obtain()
			return err
		})
	case "http-01":
		switch c.Challenge.HTTPMode {
		case "standalone":
			port := c.Challenge.HTTPPort
			if port == 0 {
				port = 80
			}
			err = client.Challenge.SetHTTP01Provider(http01.NewProviderServer("", fmt.Sprint(port)))
		default: // webroot
			if c.Challenge.WebrootPath == "" {
				return nil, errors.New("HTTP-01 webroot selected but no webroot path is set")
			}
			ensureIISChallengeConfig(c.Challenge.WebrootPath)
			var p *webroot.HTTPProvider
			p, err = webroot.NewHTTPProvider(c.Challenge.WebrootPath)
			if err == nil {
				err = client.Challenge.SetHTTP01Provider(p)
			}
		}
		if err == nil {
			res, err = obtain()
		}
	default:
		return nil, fmt.Errorf("unknown challenge type %q", c.Challenge.Type)
	}
	if err != nil {
		return nil, err
	}

	certs, err := certcrypto.ParsePEMBundle(res.Certificate)
	if err != nil || len(certs) == 0 {
		return nil, fmt.Errorf("parse issued certificate: %v", err)
	}
	out := &Result{
		Leaf:       certs[0],
		FullPEM:    res.Certificate,
		CertPEM:    pemCert(certs[0]),
		KeyPEM:     certcrypto.PEMEncode(privKey),
		CertURL:    res.CertURL,
		PrivateKey: privKey,
	}
	for _, ic := range certs[1:] {
		out.IssuerPEM = append(out.IssuerPEM, pemCert(ic)...)
	}
	if len(out.IssuerPEM) == 0 {
		out.IssuerPEM = res.IssuerCertificate
	}
	return out, nil
}

func pemCert(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// RenewalWindow asks the CA for its suggested renewal time (ARI). It returns
// the zero time if the CA does not support ARI.
func RenewalWindow(acct *store.Account, leaf *x509.Certificate) (time.Time, error) {
	user, err := loadUser(acct)
	if err != nil || user.reg == nil {
		return time.Time{}, err
	}
	cfg := lego.NewConfig(user)
	cfg.CADirURL = acct.DirectoryURL
	cfg.UserAgent = UserAgent
	client, err := lego.NewClient(cfg)
	if err != nil {
		return time.Time{}, err
	}
	info, err := client.Certificate.GetRenewalInfo(certificate.RenewalInfoRequest{Cert: leaf})
	if err != nil {
		return time.Time{}, err
	}
	at := info.ShouldRenewAt(time.Now(), 365*24*time.Hour)
	if at == nil {
		return time.Time{}, nil
	}
	return *at, nil
}

// IIS does not serve extension-less files by default, which breaks HTTP-01
// challenge files. Drop a web.config next to them that allows it.
func ensureIISChallengeConfig(webrootPath string) {
	dir := filepath.Join(webrootPath, ".well-known", "acme-challenge")
	cfg := filepath.Join(dir, "web.config")
	if _, err := os.Stat(cfg); err == nil {
		return
	}
	_ = os.MkdirAll(dir, 0o755)
	_ = os.WriteFile(cfg, []byte(`<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <staticContent>
      <clear />
      <mimeMap fileExtension="." mimeType="text/plain" />
    </staticContent>
    <handlers>
      <clear />
      <add name="StaticFile" path="*" verb="*" modules="StaticFileModule" resourceType="Either" requireAccess="Read" />
    </handlers>
  </system.webServer>
</configuration>
`), 0o644)
}
