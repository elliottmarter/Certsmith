package deploy

import (
	"crypto/x509"

	"github.com/go-acme/lego/v4/certcrypto"
)

func parseChain(pemData []byte) ([]*x509.Certificate, error) {
	if len(pemData) == 0 {
		return nil, nil
	}
	return certcrypto.ParsePEMBundle(pemData)
}
