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

// PEMDER 对齐上游 `pem_der`：先按 PEM 解析 CSR（`CERTIFICATE REQUEST` /
// `NEW CERTIFICATE REQUEST`）；失败则删掉所有 `-----` 开头的行、去掉全部空白，
// 用 STANDARD base64 解码。D19：`internal/csr` 有同语义私有版本，本包独立实现。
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

// ToPEM 对齐上游 `to_pem`：STANDARD base64、每 64 列换行、无尾随换行。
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

// ChainFromPEM 对齐上游 `chain_from_pem`：第一张证书是叶子，其余按 `to_pem` 重排后用
// 一个换行连接；`Chain` 与 `Certificate` 都无尾随换行。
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

// Expiry 对齐上游 `expiry`：证书 notAfter 的 Unix 秒（负数夹到 0）再乘 1000，
// 交给 `clock::iso` 格式化为 ISO 字符串。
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

// GenerateAccountJWK 对齐上游 `generate_account_jwk`：生成 P-256 账户私钥并输出私有 JWK
// Go 直接用私钥标量编码，产物语义等价。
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

// certifiesKey 对齐上游 `certifies_key`：叶子证书的 SPKI 原始 DER 必须等于 CSR 的 SPKI 原始 DER。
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
