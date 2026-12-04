package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
)

// keyAndCSR holds a generated private key and CSR.
type keyAndCSR struct {
	privateKey string
	csr        string
}

// generateKeyAndCSR creates a P-256 private key and a CSR with CN=hostname and
// SANs for hostname and *.hostname; the private key is PKCS#8 PEM.
func generateKeyAndCSR(hostname string) (*keyAndCSR, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, &CryptoError{Message: err.Error()}
	}
	template := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: hostname},
		DNSNames:           []string{hostname, "*." + hostname},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return nil, &CryptoError{Message: err.Error()}
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, &CryptoError{Message: err.Error()}
	}
	return &keyAndCSR{
		privateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})),
		csr:        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
	}, nil
}
