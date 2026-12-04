// Package tls terminates TLS only for the API domain; tenant TLS never terminates here.
//
// ServerCertificate holds the current certificate and replaces it in place on
// renewal; Acceptor produces a *crypto/tls.Config that serves only the API
// domain; Replay replays ClientHello bytes already read during SNI sniffing.
package tls

import (
	cryptotls "crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
)

// String returns a fixed name and does not reveal certificate contents.
func (certificate *ServerCertificate) String() string {
	return "ServerCertificate"
}

// ServerCertificate holds the current certificate and replaces it in place on renewal.
// The zero value is usable.
type ServerCertificate struct {
	current atomic.Pointer[cryptotls.Certificate]
}

// Install parses the PEM chain, rejects an empty chain, parses the private key, and replaces the certificate atomically.
func (certificate *ServerCertificate) Install(chainPEM, keyPEM string) error {
	chain, err := certificateChain(chainPEM)
	if err != nil {
		return fmt.Errorf("invalid certificate chain: %w", err)
	}
	if len(chain) == 0 {
		return errors.New("certificate chain is empty")
	}
	pair, err := cryptotls.X509KeyPair([]byte(chainPEM), []byte(keyPEM))
	if err != nil {
		return fmt.Errorf("invalid private key: %w", err)
	}
	certificate.current.Store(&pair)
	return nil
}

// IsInstalled reports whether a certificate has been installed.
func (certificate *ServerCertificate) IsInstalled() bool {
	return certificate.current.Load() != nil
}

// GetCertificate always returns the current certificate; when none is
// installed it returns (nil, nil).
func (certificate *ServerCertificate) GetCertificate(*cryptotls.ClientHelloInfo) (*cryptotls.Certificate, error) {
	return certificate.current.Load(), nil
}

// Acceptor serves only the API domain.
//   - protocol versions: TLS 1.2 and 1.3;
//   - ALPN is fixed to `h2` / `http/1.1`;
//   - cipher suite order is chosen by the standard library (Go ignores an explicit order);
//   - session tickets are enabled and rotated by the standard library;
//   - client authentication is disabled.
func Acceptor(certificate *ServerCertificate) *cryptotls.Config {
	return &cryptotls.Config{
		MinVersion:     cryptotls.VersionTLS12,
		GetCertificate: certificate.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
	}
}

// certificateChain parses PEM blocks one by one and accepts only `CERTIFICATE`
// blocks; trailing non-whitespace data is a chain parsing error.
func certificateChain(chainPEM string) ([][]byte, error) {
	var chain [][]byte
	rest := []byte(chainPEM)
	for {
		block, remainder := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remainder
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
		}
		chain = append(chain, block.Bytes)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("trailing data after the certificate chain")
	}
	return chain, nil
}
