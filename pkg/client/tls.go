package client

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// ReadCACertificates reads all certificates from a PEM file;
// no certificates or invalid PEM is an error.
func ReadCACertificates(path string) ([]*x509.Certificate, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, ioError("reading CA certificates from "+path, err)
	}
	certificates := make([]*x509.Certificate, 0, 2)
	rest := content
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, invalid("invalid CA certificates in %s: %v", path, err)
		}
		certificates = append(certificates, certificate)
	}
	if len(certificates) == 0 {
		return nil, invalid("no PEM certificates in %s", path)
	}
	return certificates, nil
}

// Roots returns the system root pool plus the brand CA variable (or an explicit path).
// Extra CA read failures only log a warning.
func Roots(caCert string) *x509.CertPool {
	return RootsForBrand(protocol.MustLoadBrand(os.LookupEnv), caCert)
}

// RootsForBrand is Roots for an explicit brand.
func RootsForBrand(brand protocol.Brand, caCert string) *x509.CertPool {
	if caCert == "" {
		caCert = os.Getenv(brand.Env("CA_CERT"))
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	// SSL_CERT_FILE and SSL_CERT_DIR are honored on Linux and macOS;
	// Go's SystemCertPool only reads them on some platforms, so add them explicitly.
	if file := os.Getenv("SSL_CERT_FILE"); file != "" {
		if certificates, err := ReadCACertificates(file); err == nil {
			for _, certificate := range certificates {
				roots.AddCert(certificate)
			}
		} else {
			slog.Warn("ignoring SSL_CERT_FILE", "error", err)
		}
	}
	if directory := os.Getenv("SSL_CERT_DIR"); directory != "" {
		entries, err := os.ReadDir(directory)
		if err != nil {
			slog.Warn("ignoring SSL_CERT_DIR", "error", err)
		} else {
			for _, entry := range entries {
				if entry.IsDir() {
					continue
				}
				if certificates, err := ReadCACertificates(filepath.Join(directory, entry.Name())); err == nil {
					for _, certificate := range certificates {
						roots.AddCert(certificate)
					}
				}
			}
		}
	}
	if caCert != "" {
		certificates, err := ReadCACertificates(caCert)
		if err != nil {
			slog.Warn("ignoring the configured CA certificates", "error", err)
		} else {
			for _, certificate := range certificates {
				roots.AddCert(certificate)
			}
		}
	}
	return roots
}

// Trust holds the root pool shared by API and bridge, with different ALPN settings.
type Trust struct {
	HTTP      *tls.Config
	WebSocket *tls.Config
}

// NewTrust returns a Trust: bridge offers no ALPN, while API offers h2 then http/1.1.
func NewTrust(roots *x509.CertPool) *Trust {
	websocket := &tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
	}
	http := websocket.Clone()
	http.NextProtos = []string{"h2", "http/1.1"}
	return &Trust{HTTP: http, WebSocket: websocket}
}

// acceptorConfig returns a TLS config that terminates local TLS with the identity's certificate chain and private key.
func acceptorConfig(identity *Identity) (*tls.Config, error) {
	chain := identity.Certificate + "\n" + identity.Chain
	pair, err := tls.X509KeyPair([]byte(chain), []byte(identity.PrivateKey))
	if err != nil {
		return nil, &CryptoError{Message: err.Error()}
	}
	return &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS12,
	}, nil
}
