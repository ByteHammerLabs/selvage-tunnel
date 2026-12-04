package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
)

// jwk 对齐上游 `key_from_pair` 里的 `json!({ "crv": "P-256", "kty": "EC", "x": …, "y": … })`：
// 键序即 serde_json 的字典序（crv / kty / x / y）。
type jwk struct {
	CRV string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// key 对齐上游 `struct Key`：私钥、公开 JWK 与 RFC 7638 指纹。
type key struct {
	Pair       *ecdsa.PrivateKey
	JWK        jwk
	Thumbprint string
}

// protectedWithKID 对齐上游 `{"alg","kid","nonce","url"}` 的 serde 字典序。
type protectedWithKID struct {
	Alg   string `json:"alg"`
	KID   string `json:"kid"`
	Nonce string `json:"nonce"`
	URL   string `json:"url"`
}

// protectedWithJWK 对齐上游 `{"alg","jwk","nonce","url"}` 的 serde 字典序。
type protectedWithJWK struct {
	Alg   string `json:"alg"`
	JWK   jwk    `json:"jwk"`
	Nonce string `json:"nonce"`
	URL   string `json:"url"`
}

// eabProtected 对齐上游 EAB `{"alg","kid","url"}` 的 serde 字典序。
type eabProtected struct {
	Alg string `json:"alg"`
	KID string `json:"kid"`
	URL string `json:"url"`
}

// jws 对齐上游 JWS 信封 `{"payload","protected","signature"}` 的 serde 字典序。
type jws struct {
	Payload   string `json:"payload"`
	Protected string `json:"protected"`
	Signature string `json:"signature"`
}

// privateJWK 对齐上游 `generate_account_jwk` 输出的 `json!`（serde 字典序 crv / d / kty / x / y）。
type privateJWK struct {
	CRV string `json:"crv"`
	D   string `json:"d"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// accountKey 对齐上游 `account_key`：从 P-256 私有 JWK 读账户私钥。
// `kty` 必须是 `EC`、`crv` 必须是 `P-256`，`x` / `y` / `d` 各自 base64url 解码后长度必须是 32；
// 任何不符都报同一句话。
func accountKey(text *string) (*key, error) {
	invalid := errors.New("ACME_ACCOUNT_KEY_JWK is not a P-256 private JWK")
	if text == nil {
		return nil, invalid
	}
	var raw struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
		D   string `json:"d"`
	}
	if err := json.Unmarshal([]byte(*text), &raw); err != nil {
		return nil, invalid
	}
	if raw.Kty != "EC" || raw.Crv != "P-256" {
		return nil, invalid
	}
	x, ok := field32(raw.X)
	if !ok {
		return nil, invalid
	}
	y, ok := field32(raw.Y)
	if !ok {
		return nil, invalid
	}
	d, ok := field32(raw.D)
	if !ok {
		return nil, invalid
	}
	private, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		return nil, invalid
	}
	point := make([]byte, 0, 65)
	point = append(point, 4)
	point = append(point, x...)
	point = append(point, y...)
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, invalid
	}
	// ring 的 `from_private_key_and_public_key` 会校验私钥与公钥一致；Go 侧比较两个解析结果。
	if !public.Equal(&private.PublicKey) {
		return nil, invalid
	}
	return keyFromPair(private)
}

// field32 对齐上游 `field`：取字符串、base64url 解码、长度必须 32。
func field32(value string) ([]byte, bool) {
	decoded, ok := crypto.DecodeBase64URL(value)
	if !ok || len(decoded) != 32 {
		return nil, false
	}
	return decoded, true
}

// keyFromPair 对齐上游 `key_from_pair`：由私钥导出公开 JWK 与 RFC 7638 指纹。
// 公钥点按 SEC 1 非压缩格式导出（`0x04 || x || y`，P-256 恒 65 字节）。
func keyFromPair(private *ecdsa.PrivateKey) (*key, error) {
	point, err := private.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	x := crypto.Base64URL(point[1:33])
	y := crypto.Base64URL(point[33:65])
	// RFC 7638：必需成员按字典序、无空白。
	thumbprintInput := `{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`
	sum := sha256.Sum256([]byte(thumbprintInput))
	return &key{
		Pair:       private,
		JWK:        jwk{CRV: "P-256", Kty: "EC", X: x, Y: y},
		Thumbprint: crypto.Base64URL(sum[:]),
	}, nil
}

func (key *key) sign(input string) ([]byte, error) {
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key.Pair, digest[:])
	if err != nil {
		return nil, err
	}
	output := make([]byte, 64)
	rb := r.Bytes()
	sb := s.Bytes()
	copy(output[32-len(rb):32], rb)
	copy(output[64-len(sb):64], sb)
	return output, nil
}

// externalAccountBinding 对齐上游 `external_account_binding`：账户公开 JWK 作为 payload，
// 用 CA 给 `kid` 签发的 HMAC 密钥做 HS256 MAC。
func externalAccountBinding(key *key, kid, hmacKey, target string) (json.RawMessage, error) {
	secret, ok := crypto.DecodeBase64URL(hmacKey)
	if !ok {
		return nil, errors.New("ACME_EAB_HMAC_KEY is not base64url")
	}
	protected, err := json.Marshal(eabProtected{Alg: "HS256", KID: kid, URL: target})
	if err != nil {
		return nil, err
	}
	protectedText := crypto.Base64URL(protected)
	payload, err := json.Marshal(key.JWK)
	if err != nil {
		return nil, err
	}
	payloadText := crypto.Base64URL(payload)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(protectedText + "." + payloadText))
	tag := mac.Sum(nil)
	envelope, err := json.Marshal(jws{
		Payload:   payloadText,
		Protected: protectedText,
		Signature: crypto.Base64URL(tag),
	})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(envelope), nil
}
