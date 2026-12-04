package issuer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/acme"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// fakeMetaStore implements only Meta and SwapMeta: enough to cover LocalCA's reads and writes.
type fakeMetaStore struct {
	mu         sync.Mutex
	values     map[string]string
	dropOnSwap bool
}

func newFakeMetaStore() *fakeMetaStore {
	return &fakeMetaStore{values: make(map[string]string)}
}

func (s *fakeMetaStore) Meta(_ context.Context, key string) (*string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, ok := s.values[key]
	if !ok {
		return nil, nil
	}
	return &value, nil
}

func (s *fakeMetaStore) SwapMeta(_ context.Context, key string, expected *string, value string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.values[key]
	if expected == nil {
		if ok {
			return false, nil
		}
		if s.dropOnSwap {
			return true, nil
		}
		s.values[key] = value
		return true, nil
	}
	if !ok || current != *expected {
		return false, nil
	}
	s.values[key] = value
	return true, nil
}

func tunnelCSR(t *testing.T, commonName string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: commonName},
		DNSNames: []string{commonName},
	}, key)
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestLocalCAIsSharedAcrossLoads(t *testing.T) {
	store := newFakeMetaStore()
	first, err := LoadLocal(context.Background(), store, 30, protocol.DefaultBrand().LocalCACommonName)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	second, err := LoadLocal(context.Background(), store, 30, protocol.DefaultBrand().LocalCACommonName)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if first.CertificatePEM() != second.CertificatePEM() {
		t.Fatalf("reload produced a different CA")
	}
	if !strings.HasPrefix(first.CertificatePEM(), certificateBegin) {
		t.Fatalf("stored CA certificate is not PEM")
	}
	if got := first.certificate.Subject.CommonName; got != protocol.DefaultBrand().LocalCACommonName {
		t.Fatalf("common name = %q", got)
	}
}

func TestLocalCARejectsStoredValueWithoutCertificate(t *testing.T) {
	store := newFakeMetaStore()
	store.values[localCAKey] = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	if _, err := LoadLocal(context.Background(), store, 30, protocol.DefaultBrand().LocalCACommonName); err == nil {
		t.Fatal("load accepted a CA without a certificate")
	} else if !strings.Contains(err.Error(), "has no certificate") {
		t.Fatalf("error = %v", err)
	}
}

func TestLocalCARejectsStoredValueWithoutKey(t *testing.T) {
	store := newFakeMetaStore()
	store.values[localCAKey] = "garbage\n" + certificateBegin + "\nAAAA\n-----END CERTIFICATE-----\n"
	if _, err := LoadLocal(context.Background(), store, 30, protocol.DefaultBrand().LocalCACommonName); err == nil {
		t.Fatal("load accepted a CA without a key")
	} else if !strings.Contains(err.Error(), "has no key") {
		t.Fatalf("error = %v", err)
	}
}

func TestLocalCAErrorsWhenTheStoredCAVanishes(t *testing.T) {
	store := newFakeMetaStore()
	store.dropOnSwap = true
	if _, err := LoadLocal(context.Background(), store, 30, protocol.DefaultBrand().LocalCACommonName); err == nil {
		t.Fatal("load accepted a vanished CA")
	} else if !strings.Contains(err.Error(), "disappeared") {
		t.Fatalf("error = %v", err)
	}
}

func TestLocalCASignsVerifiableLeaf(t *testing.T) {
	store := newFakeMetaStore()
	ca, err := LoadLocal(context.Background(), store, 30, protocol.DefaultBrand().LocalCACommonName)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	identifiers := []string{"a.example.com", "b.example.com"}
	issued, err := ca.sign(identifiers, tunnelCSR(t, "a.example.com"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	leafBlock, _ := pem.Decode([]byte(issued.Certificate))
	if leafBlock == nil {
		t.Fatalf("leaf is not PEM: %q", issued.Certificate)
	}
	leaf, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if err := leaf.CheckSignatureFrom(ca.certificate); err != nil {
		t.Fatalf("leaf is not signed by the CA: %v", err)
	}
	if strings.Join(leaf.DNSNames, ",") != strings.Join(identifiers, ",") {
		t.Fatalf("identifiers = %v", leaf.DNSNames)
	}
	if leaf.Subject.CommonName != "a.example.com" {
		t.Fatalf("common name = %q", leaf.Subject.CommonName)
	}
	if !strings.HasPrefix(issued.Chain, certificateBegin) {
		t.Fatalf("chain = %q", issued.Chain)
	}
	if count := strings.Count(issued.Chain, certificateBegin); count != 1 {
		t.Fatalf("chain has %d certificates, want 1 (the CA)", count)
	}
	now := time.Now().UTC()
	if backdate := now.Sub(leaf.NotBefore); backdate < localCABackdate-time.Minute || backdate > localCABackdate+time.Minute {
		t.Fatalf("notBefore backdate = %v", backdate)
	}
	if span := leaf.NotAfter.Sub(now); span < 29*24*time.Hour || span > 31*24*time.Hour {
		t.Fatalf("notAfter span = %v", span)
	}
	if issued.Expiry == "" {
		t.Fatal("expiry is empty")
	}
	if got := ca.SignedCount(identifiers[0]); got != 1 {
		t.Fatalf("signed count = %d", got)
	}
	if got := ca.SignedCount(identifiers[1]); got != 0 {
		t.Fatalf("counted the wrong identifier: %d", got)
	}
}

func TestLocalCARejectsGarbageCSR(t *testing.T) {
	store := newFakeMetaStore()
	ca, err := LoadLocal(context.Background(), store, 30, protocol.DefaultBrand().LocalCACommonName)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, err := ca.sign([]string{"a.example.com"}, "not a certificate request"); err == nil {
		t.Fatal("signed garbage")
	} else if !strings.HasPrefix(err.Error(), "ACME order ended in invalid: ") {
		t.Fatalf("error = %v", err)
	}
}

func TestLocalIssuerSkipsChallengesAndStop(t *testing.T) {
	store := newFakeMetaStore()
	ca, err := LoadLocal(context.Background(), store, 30, protocol.DefaultBrand().LocalCACommonName)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	issuer := NewLocal(ca)
	challenged := false
	issued, err := issuer.Issue(context.Background(), []string{"a.example.com"}, tunnelCSR(t, "a.example.com"), func(acme.Challenge) error {
		challenged = true
		return nil
	})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if challenged {
		t.Fatal("the local CA asked for a DNS challenge")
	}
	if issued.Certificate == "" {
		t.Fatal("no certificate")
	}
	issuer.Stop()

	if _, err := NewAcme(nil).Issue(context.Background(), []string{"a.example.com"}, "", nil); err == nil {
		t.Fatal("issued without an ACME client")
	}
	if _, err := (&Issuer{Kind: "bogus"}).Issue(context.Background(), []string{"a.example.com"}, "", nil); err == nil {
		t.Fatal("issued from an unknown kind")
	}
}

// Checks that the local CA uses the expected CA parameters.
func TestLocalCAHasUpstreamShape(t *testing.T) {
	ca, err := LoadLocal(context.Background(), newFakeMetaStore(), 30, protocol.DefaultBrand().LocalCACommonName)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	certificate := ca.certificate
	if certificate.Subject.CommonName != protocol.DefaultBrand().LocalCACommonName {
		t.Errorf("CN = %q, want %q", certificate.Subject.CommonName, protocol.DefaultBrand().LocalCACommonName)
	}
	if !certificate.IsCA || !certificate.BasicConstraintsValid {
		t.Error("CA certificate is not marked as a valid CA")
	}
	wantUsage := x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
	if certificate.KeyUsage&wantUsage != wantUsage {
		t.Errorf("KeyUsage = %d, want at least %d", certificate.KeyUsage, wantUsage)
	}
	if len(certificate.DNSNames) != 0 || len(certificate.IPAddresses) != 0 {
		t.Errorf("CA SAN = DNS %v / IP %v, want empty", certificate.DNSNames, certificate.IPAddresses)
	}
	if serial := certificate.SerialNumber.Bytes(); len(serial) == 0 || serial[0]&0x80 != 0 {
		t.Errorf("CA serial = %x, want a positive top bit", serial)
	}

	issued, err := ca.sign([]string{"a.example.com"}, tunnelCSR(t, "a.example.com"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	block, _ := pem.Decode([]byte(issued.Certificate))
	if block == nil {
		t.Fatal("leaf is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if serial := leaf.SerialNumber.Bytes(); len(serial) == 0 || serial[0]&0x80 != 0 {
		t.Errorf("leaf serial = %x, want a positive top bit", serial)
	}
}
