package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
)

// keyAndCSR 对齐上游 `struct KeyAndCsr`。
type keyAndCSR struct {
	privateKey string
	csr        string
}

// generateKeyAndCSR 对齐上游 `provision::generate`：P-256 私钥 + CN=hostname、
// SAN=hostname 与 `*.hostname` 的 CSR；私钥输出 PKCS#8 PEM。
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
