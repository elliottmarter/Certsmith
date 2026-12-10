// Package deploy writes issued certificates to disk and runs the configured
// post-issuance steps (Windows certificate store, IIS, RDS, file export,
// custom scripts).
package deploy

import (
	"bytes"
	"context"
	"crypto/sha1"
	"embed"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/elliottmarter/certsmith/internal/issuer"
)

//go:embed scripts/*.ps1
var scripts embed.FS

// StepTypes lists supported deploy step types with human descriptions.
var StepTypes = map[string]string{
	"certstore": "Import into the Windows certificate store",
	"iis":       "Bind to an IIS site",
	"rds":       "Use for Remote Desktop Services",
	"export":    "Export PEM / PFX files to a folder",
	"script":    "Run a PowerShell script",
}

// Bundle is an issued certificate saved on disk.
type Bundle struct {
	Dir            string
	CertPath       string
	ChainPath      string
	FullChainPath  string
	KeyPath        string
	PFXPath        string
	PFXPassword    string
	Thumbprint     string
	PrevThumbprint string
	Domains        []string
	NotAfter       time.Time
}

// Thumbprint returns the Windows-style SHA-1 thumbprint of a DER certificate.
func Thumbprint(der []byte) string {
	h := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

// Save writes the issued certificate to dir (PEM files and a PFX).
func Save(dir string, r *issuer.Result, pfxPassword string, domains []string) (*Bundle, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	b := &Bundle{
		Dir:           dir,
		CertPath:      filepath.Join(dir, "cert.pem"),
		ChainPath:     filepath.Join(dir, "chain.pem"),
		FullChainPath: filepath.Join(dir, "fullchain.pem"),
		KeyPath:       filepath.Join(dir, "privkey.pem"),
		PFXPath:       filepath.Join(dir, "certificate.pfx"),
		PFXPassword:   pfxPassword,
		Thumbprint:    Thumbprint(r.Leaf.Raw),
		Domains:       domains,
		NotAfter:      r.Leaf.NotAfter,
	}
	pfx, err := encodePFX(r, pfxPassword)
	if err != nil {
		return nil, fmt.Errorf("build PFX: %w", err)
	}
	files := map[string][]byte{
		b.CertPath:      r.CertPEM,
		b.ChainPath:     r.IssuerPEM,
		b.FullChainPath: r.FullPEM,
		b.KeyPath:       r.KeyPEM,
		b.PFXPath:       pfx,
	}
	for p, data := range files {
		if err := writeAtomic(p, data); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// Load re-creates a Bundle for an already saved certificate (for re-deploys).
func Load(dir, pfxPassword string, domains []string, thumbprint, prev string, notAfter time.Time) *Bundle {
	return &Bundle{
		Dir:            dir,
		CertPath:       filepath.Join(dir, "cert.pem"),
		ChainPath:      filepath.Join(dir, "chain.pem"),
		FullChainPath:  filepath.Join(dir, "fullchain.pem"),
		KeyPath:        filepath.Join(dir, "privkey.pem"),
		PFXPath:        filepath.Join(dir, "certificate.pfx"),
		PFXPassword:    pfxPassword,
		Thumbprint:     thumbprint,
		PrevThumbprint: prev,
		Domains:        domains,
		NotAfter:       notAfter,
	}
}

func encodePFX(r *issuer.Result, password string) ([]byte, error) {
	chainCerts, err := parseChain(r.IssuerPEM)
	if err != nil {
		return nil, err
	}
	// LegacyDES (3DES) keeps the PFX importable on every supported Windows
	// version, including Server 2016 and older RDS hosts.
	return pkcs12.LegacyDES.Encode(r.PrivateKey, r.Leaf, chainCerts, password)
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Step is one configured deploy action.
type Step struct {
	Type    string
	Options map[string]string
}

// Run executes a single step and returns its log output.
func Run(ctx context.Context, b *Bundle, s Step, workDir string) (string, error) {
	switch s.Type {
	case "export":
		return runExport(b, s.Options)
	case "certstore", "iis", "rds":
		if runtime.GOOS != "windows" {
			return "", fmt.Errorf("%s deploy steps only run on Windows", s.Type)
		}
		body, err := scripts.ReadFile("scripts/" + s.Type + ".ps1")
		if err != nil {
			return "", err
		}
		common, _ := scripts.ReadFile("scripts/common.ps1")
		return runPowerShell(ctx, b, s.Options, workDir, string(common)+"\n"+string(body), "")
	case "script":
		path := strings.TrimSpace(s.Options["path"])
		inline := s.Options["inline"]
		if path == "" && strings.TrimSpace(inline) == "" {
			return "", fmt.Errorf("script step needs a script path or inline script")
		}
		return runPowerShell(ctx, b, s.Options, workDir, inline, path)
	}
	return "", fmt.Errorf("unknown deploy step %q", s.Type)
}

func runExport(b *Bundle, opts map[string]string) (string, error) {
	dest := strings.TrimSpace(opts["path"])
	if dest == "" {
		return "", fmt.Errorf("export step needs a destination folder")
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return "", err
	}
	prefix := strings.TrimSpace(opts["prefix"])
	if prefix == "" && len(b.Domains) > 0 {
		prefix = strings.ReplaceAll(b.Domains[0], "*", "wildcard")
	}
	formats := strings.ToLower(opts["formats"])
	if formats == "" {
		formats = "pem,pfx"
	}
	var out bytes.Buffer
	copyFile := func(src, name string) error {
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		dst := filepath.Join(dest, name)
		if err := writeAtomic(dst, data); err != nil {
			return err
		}
		fmt.Fprintf(&out, "Wrote %s\n", dst)
		return nil
	}
	if strings.Contains(formats, "pem") {
		for _, f := range [][2]string{
			{b.CertPath, prefix + ".crt"},
			{b.ChainPath, prefix + ".chain.crt"},
			{b.FullChainPath, prefix + ".fullchain.crt"},
			{b.KeyPath, prefix + ".key"},
		} {
			if err := copyFile(f[0], f[1]); err != nil {
				return out.String(), err
			}
		}
	}
	if strings.Contains(formats, "pfx") {
		if err := copyFile(b.PFXPath, prefix+".pfx"); err != nil {
			return out.String(), err
		}
	}
	return out.String(), nil
}

// Env returns the environment variables exposed to deploy scripts.
func (b *Bundle) Env(opts map[string]string) []string {
	primary := ""
	if len(b.Domains) > 0 {
		primary = b.Domains[0]
	}
	env := []string{
		"CERTSMITH_THUMBPRINT=" + b.Thumbprint,
		"CERTSMITH_PREV_THUMBPRINT=" + b.PrevThumbprint,
		"CERTSMITH_PFX_PATH=" + b.PFXPath,
		"CERTSMITH_PFX_PASSWORD=" + b.PFXPassword,
		"CERTSMITH_CERT_PEM=" + b.CertPath,
		"CERTSMITH_CHAIN_PEM=" + b.ChainPath,
		"CERTSMITH_FULLCHAIN_PEM=" + b.FullChainPath,
		"CERTSMITH_KEY_PEM=" + b.KeyPath,
		"CERTSMITH_DOMAINS=" + strings.Join(b.Domains, ","),
		"CERTSMITH_PRIMARY_DOMAIN=" + primary,
		"CERTSMITH_NOT_AFTER=" + b.NotAfter.UTC().Format(time.RFC3339),
	}
	keys := make([]string, 0, len(opts))
	for k := range opts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k == "inline" {
			continue
		}
		env = append(env, "CERTSMITH_OPT_"+strings.ToUpper(k)+"="+opts[k])
	}
	return env
}

func runPowerShell(ctx context.Context, b *Bundle, opts map[string]string, workDir, script, scriptPath string) (string, error) {
	if scriptPath == "" {
		if err := os.MkdirAll(workDir, 0o700); err != nil {
			return "", err
		}
		f, err := os.CreateTemp(workDir, "deploy-*.ps1")
		if err != nil {
			return "", err
		}
		// UTF-8 BOM so Windows PowerShell 5.1 reads non-ASCII correctly.
		_, _ = f.Write(append([]byte{0xEF, 0xBB, 0xBF}, script...))
		f.Close()
		scriptPath = f.Name()
		defer os.Remove(scriptPath)
	}
	exe := "powershell.exe"
	if runtime.GOOS != "windows" {
		exe = "pwsh"
	}
	timeout := 10 * time.Minute
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath)
	cmd.Env = append(os.Environ(), b.Env(opts)...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return out.String(), fmt.Errorf("timed out after %s", timeout)
	}
	if err != nil {
		return out.String(), fmt.Errorf("%s failed: %w", filepath.Base(scriptPath), err)
	}
	return out.String(), nil
}
