package issuer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/acme"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
)

// MetaStore is the storage surface LocalCA needs: Meta and SwapMeta.
// `store.Store` satisfies it; narrowing the interface at the call site keeps tests from building a full Store fake.
type MetaStore interface {
	Meta(ctx context.Context, key string) (*string, error)
	SwapMeta(ctx context.Context, key string, expected *string, value string) (bool, error)
}

var _ MetaStore = (*store.Postgres)(nil)

const (
	// localCAKey is the meta key holding the private key and certificate together.
	localCAKey = "test_ca"
	// localCANotBefore is the CA certificate's notBefore date.
	localCANotBefore = "1975-01-01"
	// localCANotAfter is the CA certificate's notAfter date.
	localCANotAfter = "4096-01-01"
	// localCABackdate moves the leaf notBefore back 5 minutes.
	localCABackdate = 5 * time.Minute
	// certificateBegin anchors the split of the meta value.
	certificateBegin = "-----BEGIN CERTIFICATE-----"
	// privateKeyPEMType is the PKCS#8 label used for the private key.
	privateKeyPEMType = "PRIVATE KEY"
)

// LocalCA keeps its private key and certificate in the database; anyone with the database can sign client certificates.
type LocalCA struct {
	key            *ecdsa.PrivateKey
	certificate    *x509.Certificate
	certificatePEM string
	validityDays   uint32

	mu     sync.Mutex
	signed map[string]uint32
}

// LoadLocal loads the CA from meta, generating and racing a swap_meta write when absent
// (first writer wins), then always trusting the stored value; the private key and certificate
// are split at `-----BEGIN CERTIFICATE-----`. Anyone can generate this key pair, so it is never used in production.
func LoadLocal(ctx context.Context, st MetaStore, validityDays uint32, commonName string) (*LocalCA, error) {
	stored, err := st.Meta(ctx, localCAKey)
	if err != nil {
		return nil, err
	}
	if stored == nil {
		created, err := createLocalCA(commonName)
		if err != nil {
			return nil, err
		}
		if _, err := st.SwapMeta(ctx, localCAKey, nil, created); err != nil {
			return nil, err
		}
		// It may be ours or another server's write; the stored value always wins.
		stored, err = st.Meta(ctx, localCAKey)
		if err != nil {
			return nil, err
		}
		if stored == nil {
			return nil, errors.New("the local test CA disappeared")
		}
	}
	split := strings.Index(*stored, certificateBegin)
	if split < 0 {
		return nil, errors.New("the stored local test CA has no certificate")
	}
	key, err := parseKeyPEM((*stored)[:split])
	if err != nil {
		return nil, err
	}
	certificate, err := parseCertificatePEM((*stored)[split:])
	if err != nil {
		return nil, err
	}
	return &LocalCA{
		key:            key,
		certificate:    certificate,
		certificatePEM: (*stored)[split:],
		validityDays:   validityDays,
		signed:         make(map[string]uint32),
	}, nil
}

// CertificatePEM returns the local test CA certificate in PEM.
func (ca *LocalCA) CertificatePEM() string {
	return ca.certificatePEM
}

// sign signs a leaf certificate without a DNS challenge, using the CA key in the database
// and the CSR public key, DN, and caller-supplied identifiers, then builds the [leaf, CA] chain.
// It is private and only called by Issue.
func (ca *LocalCA) sign(identifiers []string, csrText string) (*acme.Issued, error) {
	request, err := parseRequest(csrText)
	if err != nil {
		return nil, fmt.Errorf("ACME order ended in invalid: %w", err)
	}
	serial := crypto.RandomBytes(16)
	serial[0] &= 0x7f
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serial),
		Subject:      request.Subject,
		DNSNames:     identifiers,
		NotBefore:    now.Add(-localCABackdate),
		NotAfter:     now.Add(time.Duration(ca.validityDays) * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.certificate, request.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("signing the request: %w", err)
	}
	if len(identifiers) > 0 {
		ca.mu.Lock()
		ca.signed[identifiers[0]]++
		ca.mu.Unlock()
	}
	leaf := acme.ToPEM(der)
	return acme.ChainFromPEM(leaf + "\n" + ca.certificatePEM)
}

// SignedCount reports how many times this identifier has been signed by the local CA
// (exposed for test observation only).
func (ca *LocalCA) SignedCount(identifier string) uint32 {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.signed[identifier]
}

// createLocalCA generates a P-256 key and returns a fixed-DN, fixed-validity self-signed
// CA as "PKCS#8 private key PEM + certificate PEM".
func createLocalCA(commonName string) (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	notBefore, err := time.Parse(time.RFC3339, localCANotBefore+"T00:00:00Z")
	if err != nil {
		return "", err
	}
	notAfter, err := time.Parse(time.RFC3339, localCANotAfter+"T00:00:00Z")
	if err != nil {
		return "", err
	}
	serial := crypto.RandomBytes(8)
	serial[0] &= 0x7f
	template := &x509.Certificate{
		SerialNumber:          new(big.Int).SetBytes(serial),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            -1,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: privateKeyPEMType, Bytes: keyDER})
	return string(keyPEM) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// parseKeyPEM accepts both PKCS#8 (the usual output shape) and SEC 1
// (`EC PRIVATE KEY`) private key PEM.
func parseKeyPEM(text string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("the stored local test CA has no key")
	}
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if key, ok := parsed.(*ecdsa.PrivateKey); ok {
			return key, nil
		}
		return nil, errors.New("the stored local test CA key is not an ECDSA key")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the stored local test CA key: %w", err)
	}
	return key, nil
}

// parseCertificatePEM returns the first CA certificate in the PEM.
func parseCertificatePEM(text string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("the stored local test CA has no certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the stored local test CA certificate: %w", err)
	}
	return certificate, nil
}

// parseRequest parses only the public key and DN of a CSR (the CSR signature is not checked
// here, because earlier CSR validation handles it); the caller's identifiers override the SANs.
// It is used by sign to build the leaf template.
func parseRequest(text string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("invalid PEM")
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	return request, nil
}
