package issuer

import (
	"errors"
	"strings"
	"testing"

	"github.com/elliottmarter/certsmith/internal/store"
)

func TestExplain(t *testing.T) {
	dns := &store.Certificate{Challenge: store.Challenge{Type: "dns-01"}}
	http := &store.Certificate{Challenge: store.Challenge{Type: "http-01"}}
	cases := []struct {
		c    *store.Certificate
		err  string
		want string
	}{
		{dns, "error: one or more domains had a problem:\n[test.themarter.uk] propagation: time limit exceeded: last error: authoritative nameservers: NS alexa.ns.cloudflare.com.:53 did not return the expected TXT record", "Skip DNS checks"},
		{dns, "cloudflare: failed to find zone example.com.: zone could not be found", "does not contain this domain"},
		{dns, "cloudflare: failed to create TXT record: Authentication error (10000)", "rejected the credentials"},
		{http, "acme: error: 400 :: urn:ietf:params:acme:error:connection :: Fetching http://x/.well-known", "port 80"},
		{dns, "acme: error: 429 :: urn:ietf:params:acme:error:rateLimited :: too many certificates", "rate limit"},
		{dns, "something new", ""},
	}
	for _, tc := range cases {
		got := Explain(errors.New(tc.err), tc.c)
		if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
			t.Errorf("%q: got %q, want something containing %q", tc.err, got, tc.want)
		}
	}
}
