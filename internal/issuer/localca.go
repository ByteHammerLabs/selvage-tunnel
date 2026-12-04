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

// MetaStore 是 LocalCA 需要的存储面，正好是上游 `Store::meta` / `Store::swap_meta` 两项。
// `store.Store` 满足它；在调用点收窄接口，测试无需构造整套 Store 假件。
type MetaStore interface {
	Meta(ctx context.Context, key string) (*string, error)
	SwapMeta(ctx context.Context, key string, expected *string, value string) (bool, error)
}

var _ MetaStore = (*store.Postgres)(nil)

const (
	// localCAKey 对齐上游 `test_ca`：私钥与证书拼成一个 meta 值存放。
	localCAKey = "test_ca"
	// localCANotBefore 对齐上游 `1975-01-01`。
	localCANotBefore = "1975-01-01"
	// localCANotAfter 对齐上游 `4096-01-01`。
	localCANotAfter = "4096-01-01"
	// localCABackdate 对齐上游 `Duration::minutes(5)`：叶子 notBefore 回拨 5 分钟。
	localCABackdate = 5 * time.Minute
	// certificateBegin 是切分 meta 值的锚点，对齐上游 `find("-----BEGIN CERTIFICATE-----")`。
	certificateBegin = "-----BEGIN CERTIFICATE-----"
	// privateKeyPEMType 对齐 rcgen `KeyPair::serialize_pem()` 的 PKCS#8 标签。
	privateKeyPEMType = "PRIVATE KEY"
)

// LocalCA 对齐上游 `LocalCa`：私钥与证书都在数据库里，拿到数据库的人即可签发客户端
type LocalCA struct {
	key            *ecdsa.PrivateKey
	certificate    *x509.Certificate
	certificatePEM string
	validityDays   uint32

	mu     sync.Mutex
	signed map[string]uint32
}

// LoadLocal 对齐上游 `LocalCa::load`：meta 里没有就现场生成并 `swap_meta` 抢写
// （先写者胜），随后一律以库里的值为准；私钥与证书按 `-----BEGIN CERTIFICATE-----`
// 切分。任何人都能生成这对密钥，所以它从不用于生产。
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
		// 可能是我们写的，也可能是别的服务器先写的；都以库里的为准。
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

// CertificatePEM 对齐上游 `pub certificate_pem` 字段：本地测试 CA 的证书 PEM。
func (ca *LocalCA) CertificatePEM() string {
	return ca.certificatePEM
}

// sign 对齐上游 `LocalCa::sign`：不做 DNS 挑战，直接用库里的 CA 密钥按 CSR 的公钥、
// DN 与调用方给出的 identifiers 签发叶子证书，再把 `[叶子, CA]` 重新拼成链。
// 上游此函数私有，仅 `Issuer::issue` 调用。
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

// SignedCount 对齐上游 `pub signed` 字段（doc hidden，仅供测试观察）：
// 这个 identifier 被本地 CA 签过几次。
func (ca *LocalCA) SignedCount(identifier string) uint32 {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.signed[identifier]
}

// createLocalCA 对齐上游 `CertificateParams::new(Vec::<String>::new())` + 固定 DN +
// 固定有效期 + `self_signed`：生成 P-256 密钥，返回「PKCS#8 私钥 PEM + 证书 PEM」。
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

// parseKeyPEM 对齐上游 `KeyPair::from_pem`：接受 PKCS#8（rcgen 输出形态）与
// SEC 1（`EC PRIVATE KEY`）两种私钥 PEM。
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

// parseCertificatePEM 对齐上游 `Issuer::from_ca_cert_pem`：从 PEM 取第一张 CA 证书。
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

// parseRequest 对齐上游 `CertificateSigningRequestParams::from_pem`：只解析 CSR 的
// 公钥与 DN（rcgen 同样不校验 CSR 签名，由更早的 CSR 校验负责），
// SAN 由调用方给出的 identifiers 覆盖。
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
