package issuer

import (
	"strings"

	"github.com/elliottmarter/certsmith/internal/store"
)

// Explain turns a raw ACME / DNS error into a plain-English summary with a
// suggested fix. It returns "" when it has nothing better than the raw error.
func Explain(err error, c *store.Certificate) string {
	if err == nil {
		return ""
	}
	e := strings.ToLower(err.Error())
	dns := c != nil && c.Challenge.Type == "dns-01"
	switch {
	case strings.Contains(e, "propagation: time limit exceeded") || strings.Contains(e, "did not return the expected txt record"):
		return "The TXT record was created at your DNS provider, but Certsmith could not see it from this server before the time limit. " +
			"This usually means the network intercepts or filters DNS lookups (router DNS redirect, Pi-hole/AdGuard, firewall or ISP filtering), " +
			"or the provider is slow to publish. Fix: DNS credentials → edit these credentials → set \"Skip DNS checks and just wait\" to 30, then Renew now."
	case strings.Contains(e, "could not find zone") || strings.Contains(e, "zone could not be found") || strings.Contains(e, "unable to find zone") || strings.Contains(e, "zone not found"):
		return "The DNS provider account behind these credentials does not contain this domain's zone. Check that the domain is hosted there and that the API token is scoped to that zone."
	case dns && (strings.Contains(e, "authentication error") || strings.Contains(e, "invalid api token") || strings.Contains(e, "invalid request headers") ||
		strings.Contains(e, "unauthorized") && !strings.Contains(e, "urn:ietf:params:acme") || strings.Contains(e, "403")) && !strings.Contains(e, "acme:error"):
		return "The DNS provider rejected the credentials. Check the API token/key and its permissions (for Cloudflare: Zone → Zone → Read and Zone → DNS → Edit on this zone)."
	case strings.Contains(e, "acme:error:ratelimited") || strings.Contains(e, "too many"):
		return "The certificate authority's rate limit was hit. Certsmith will retry automatically; use the Let's Encrypt staging account while testing."
	case strings.Contains(e, "acme:error:caa"):
		return "A CAA DNS record on this domain does not allow this certificate authority to issue certificates for it. Add or fix the CAA record."
	case strings.Contains(e, "acme:error:rejectedidentifier") || strings.Contains(e, "policy forbids"):
		return "The certificate authority refuses to issue for this name. Public CAs only issue for public domains you control (not .local or internal names)."
	case dns && (strings.Contains(e, "acme:error:unauthorized") || strings.Contains(e, "incorrect txt record") || strings.Contains(e, "no txt record found")):
		return "The certificate authority looked up the TXT record from the internet and did not find the right value. If the domain uses a CNAME for _acme-challenge or is delegated elsewhere, the record may have been created in the wrong place. Try a longer \"Skip DNS checks and just wait\" time."
	case !dns && (strings.Contains(e, "acme:error:connection") || strings.Contains(e, "acme:error:unauthorized") || strings.Contains(e, "acme:error:dns")):
		return "The certificate authority could not fetch the HTTP-01 challenge file from this server over the internet on port 80. Check public DNS points at this server, port 80 is forwarded/open, and (webroot mode) the folder is the site's root. For internal servers use DNS-01 instead."
	case strings.Contains(e, "bind: address already in use") || strings.Contains(e, "only one usage of each socket address"):
		return "Another program (often IIS) is already using the HTTP-01 port. Use webroot mode with the IIS site folder, or DNS-01."
	case strings.Contains(e, "contact ca") || strings.Contains(e, "get directory at"):
		return "Could not reach the certificate authority. Check this server's internet access and proxy settings."
	}
	return ""
}
