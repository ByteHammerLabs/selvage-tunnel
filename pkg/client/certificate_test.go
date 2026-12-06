package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
)

func testCertificateIdentity(t *testing.T, hostname string, notBefore, notAfter time.Time) *Identity {
	t.Helper()
	notBefore = notBefore.Truncate(time.Second)
	notAfter = notAfter.Truncate(time.Second)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCertificate, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: hostname},
		DNSNames:     []string{hostname},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCertificate, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return &Identity{
		Hostname:          hostname,
		PrivateKey:        string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		Certificate:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		Chain:             string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		CertificateExpiry: clock.ISO(uint64(notAfter.UnixMilli())),
	}
}

func TestValidateIdentityCertificate(t *testing.T) {
	now := time.Now()
	identity := testCertificateIdentity(t, "demo.example", now.Add(-time.Hour), now.Add(24*time.Hour))
	if _, _, err := validateIdentityCertificate(identity); err != nil {
		t.Fatalf("valid certificate rejected: %v", err)
	}
}

func TestValidateIdentityCertificateRejectsWrongHostname(t *testing.T) {
	now := time.Now()
	identity := testCertificateIdentity(t, "right.example", now.Add(-time.Hour), now.Add(time.Hour))
	identity.Hostname = "wrong.example"
	if _, _, err := validateIdentityCertificate(identity); err == nil || !strings.Contains(err.Error(), "does not cover") {
		t.Fatalf("wrong hostname error = %v", err)
	}
}

func TestValidateIdentityCertificateRejectsExpired(t *testing.T) {
	now := time.Now()
	identity := testCertificateIdentity(t, "demo.example", now.Add(-2*time.Hour), now.Add(-time.Hour))
	if _, _, err := validateIdentityCertificate(identity); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired certificate error = %v", err)
	}
}

func TestValidateIdentityCertificateRejectsKeyMismatch(t *testing.T) {
	now := time.Now()
	identity := testCertificateIdentity(t, "demo.example", now.Add(-time.Hour), now.Add(time.Hour))
	other := testCertificateIdentity(t, "other.example", now.Add(-time.Hour), now.Add(time.Hour))
	identity.PrivateKey = other.PrivateKey
	if _, _, err := validateIdentityCertificate(identity); err == nil {
		t.Fatal("mismatched private key was accepted")
	}
}

func TestValidateIdentityCertificateRejectsExpiryMismatch(t *testing.T) {
	now := time.Now()
	identity := testCertificateIdentity(t, "demo.example", now.Add(-time.Hour), now.Add(time.Hour))
	identity.CertificateExpiry = clock.ISO(uint64(now.Add(2 * time.Hour).UnixMilli()))
	if _, _, err := validateIdentityCertificate(identity); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expiry mismatch error = %v", err)
	}
}

func TestEnsureDoesNotSaveInvalidReadyCertificate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"id":"cert_bad","state":{"type":"ready","certificate":"not a certificate","chain":"","expiry":"2099-01-01T00:00:00.000Z"}}`))
	}))
	t.Cleanup(server.Close)
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	storage := NewStorage(t.TempDir())
	existing := testCertificateIdentity(t, "demo.example", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	existing.ID, existing.Token = "tunnel", "token"
	if err := storage.Save("default", existing); err != nil {
		t.Fatal(err)
	}
	apiClient := NewClient(ClientOptions{API: base, Storage: storage})
	if _, err := apiClient.Ensure(context.Background(), "default"); err == nil {
		t.Fatal("Ensure accepted an invalid ready certificate")
	}
	loaded, err := storage.Load("default")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Certificate != existing.Certificate {
		t.Fatal("Ensure saved the invalid certificate")
	}
}
