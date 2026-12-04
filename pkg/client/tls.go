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

// ReadCACertificates 对齐上游 `read_ca_certificates`：读取 PEM 文件中的全部证书；
// 没有证书或 PEM 非法都报错。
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

// Roots 对齐上游 `tls::roots`：系统根池 + 品牌 CA 变量（或显式路径）追加。
// 额外 CA 读取失败只 warn，与上游一致。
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
	// rustls-native-certs 在 Linux/macOS 都尊重 SSL_CERT_FILE / SSL_CERT_DIR；
	// Go 的 SystemCertPool 只在部分平台读取它们，这里显式补齐。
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

// Trust 对齐上游 `struct Trust`：API 与 bridge 共用根池，ALPN 不同。
type Trust struct {
	HTTP      *tls.Config
	WebSocket *tls.Config
}

// NewTrust 对齐上游 `Trust::new`：bridge 不 offer ALPN，API 依次 offer h2 / http/1.1。
func NewTrust(roots *x509.CertPool) *Trust {
	websocket := &tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
	}
	http := websocket.Clone()
	http.NextProtos = []string{"h2", "http/1.1"}
	return &Trust{HTTP: http, WebSocket: websocket}
}

// acceptorConfig 对齐上游 `acceptor()`：用 identity 的证书链与私钥终止本地 TLS。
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
