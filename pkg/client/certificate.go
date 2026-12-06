package client

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
)

// validateIdentityCertificate parses the identity certificate chain and private
// key, then checks that the leaf covers the tunnel hostname, is currently
// valid, and matches the stored expiry.
func validateIdentityCertificate(identity *Identity) (tls.Certificate, *x509.Certificate, error) {
	if identity == nil {
		return tls.Certificate{}, nil, &CryptoError{Message: "missing tunnel identity"}
	}
	pair, err := tls.X509KeyPair([]byte(identity.Certificate+"\n"+identity.Chain), []byte(identity.PrivateKey))
	if err != nil {
		return tls.Certificate{}, nil, &CryptoError{Message: err.Error()}
	}
	if len(pair.Certificate) == 0 {
		return tls.Certificate{}, nil, &CryptoError{Message: "certificate chain is empty"}
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, &CryptoError{Message: err.Error()}
	}
	if err := leaf.VerifyHostname(identity.Hostname); err != nil {
		return tls.Certificate{}, nil, &CryptoError{Message: fmt.Sprintf("certificate does not cover %q: %v", identity.Hostname, err)}
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) {
		return tls.Certificate{}, nil, &CryptoError{Message: fmt.Sprintf("certificate is not valid before %s", leaf.NotBefore.Format(time.RFC3339))}
	}
	if now.After(leaf.NotAfter) {
		return tls.Certificate{}, nil, &CryptoError{Message: fmt.Sprintf("certificate expired at %s", leaf.NotAfter.Format(time.RFC3339))}
	}
	expiry, ok := clock.ParseISO(identity.CertificateExpiry)
	if !ok {
		return tls.Certificate{}, nil, &CryptoError{Message: "certificate expiry is invalid"}
	}
	if expiry != uint64(leaf.NotAfter.UnixMilli()) {
		return tls.Certificate{}, nil, &CryptoError{Message: fmt.Sprintf("certificate expiry %s does not match the leaf %s", identity.CertificateExpiry, clock.ISO(uint64(leaf.NotAfter.UnixMilli())))}
	}
	return pair, leaf, nil
}
