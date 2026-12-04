package acme

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
)

// PEMDER parses a CSR from PEM (`CERTIFICATE REQUEST` / `NEW CERTIFICATE REQUEST`);
// on failure it drops lines starting with `-----`, removes all whitespace, and
// decodes with STANDARD base64. internal/csr has a private version of the same logic.
func PEMDER(text string) ([]byte, bool) {
	rest := []byte(text)
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE REQUEST" || block.Type == "NEW CERTIFICATE REQUEST" {
			return block.Bytes, true
		}
		rest = next
	}
	var body strings.Builder
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "-----") {
			continue
		}
		body.WriteString(line)
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body.String()), ""))
	if err != nil {
		return nil, false
	}
	return der, true
}

// ToPEM encodes with STANDARD base64, 64 columns per line, and no trailing newline.
func ToPEM(der []byte) string {
	body := base64.StdEncoding.EncodeToString(der)
	lines := make([]string, 0, (len(body)+63)/64)
	for start := 0; start < len(body); start += 64 {
		end := start + 64
		if end > len(body) {
			end = len(body)
		}
		lines = append(lines, body[start:end])
	}
	return "-----BEGIN CERTIFICATE-----\n" + strings.Join(lines, "\n") + "\n-----END CERTIFICATE-----"
}

// ChainFromPEM treats the first certificate as the leaf, reformats the rest with
// `to_pem`, and joins them with a newline; Chain and Certificate have no trailing newline.
func ChainFromPEM(text string) (*Issued, error) {
	rest := []byte(text)
	certificates := make([][]byte, 0, 2)
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			certificates = append(certificates, block.Bytes)
		}
		rest = next
	}
	if len(certificates) == 0 {
		return nil, errors.New("ACME response did not contain a certificate")
	}
	expiry, err := Expiry(certificates[0])
	if err != nil {
		return nil, err
	}
	pems := make([]string, 0, len(certificates))
	for _, der := range certificates {
		pems = append(pems, ToPEM(der))
	}
	return &Issued{
		Certificate: pems[0],
		Chain:       strings.Join(pems[1:], "\n"),
		Expiry:      expiry,
	}, nil
}

// Expiry returns the certificate notAfter as Unix seconds (clamped to 0), multiplied
// by 1000 and formatted as an ISO string.
func Expiry(der []byte) (string, error) {
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return "", fmt.Errorf("invalid certificate: %w", err)
	}
	seconds := certificate.NotAfter.Unix()
	if seconds < 0 {
		seconds = 0
	}
	return clock.ISO(uint64(seconds) * 1000), nil
}

// GenerateAccountJWK generates a P-256 account key and returns its private JWK.
// Go encodes the private scalar directly; the result is semantically equivalent.
func GenerateAccountJWK() (string, error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", errors.New("generating a key failed")
	}
	key, err := keyFromPair(private)
	if err != nil {
		return "", errors.New("reading the generated key failed")
	}
	scalar, err := private.Bytes()
	if err != nil {
		return "", errors.New("reading the generated key failed")
	}
	document := privateJWK{
		CRV: "P-256",
		D:   crypto.Base64URL(scalar),
		Kty: "EC",
		X:   key.JWK.X,
		Y:   key.JWK.Y,
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

// certifiesKey requires the leaf certificate's raw SPKI DER to equal the CSR's raw SPKI DER.
func certifiesKey(text string, csrDER []byte) bool {
	rest := []byte(text)
	var leaf []byte
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			leaf = block.Bytes
			break
		}
		rest = next
	}
	if leaf == nil {
		return false
	}
	certificate, err := x509.ParseCertificate(leaf)
	if err != nil {
		return false
	}
	request, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return false
	}
	return bytes.Equal(certificate.RawSubjectPublicKeyInfo, request.RawSubjectPublicKeyInfo)
}
