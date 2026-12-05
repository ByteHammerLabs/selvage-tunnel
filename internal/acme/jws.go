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

// jwk is the public JWK `{ "crv": "P-256", "kty": "EC", "x": ..., "y": ... }`:
// keys are in sorted order (crv / kty / x / y).
type jwk struct {
	CRV string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// key holds the private key, public JWK, and RFC 7638 thumbprint.
type key struct {
	Pair       *ecdsa.PrivateKey
	JWK        jwk
	Thumbprint string
}

// protectedWithKID is the `{"alg","kid","nonce","url"}` header in sorted order.
type protectedWithKID struct {
	Alg   string `json:"alg"`
	KID   string `json:"kid"`
	Nonce string `json:"nonce"`
	URL   string `json:"url"`
}

// protectedWithJWK is the `{"alg","jwk","nonce","url"}` header in sorted order.
type protectedWithJWK struct {
	Alg   string `json:"alg"`
	JWK   jwk    `json:"jwk"`
	Nonce string `json:"nonce"`
	URL   string `json:"url"`
}

// eabProtected is the EAB `{"alg","kid","url"}` header in sorted order.
type eabProtected struct {
	Alg string `json:"alg"`
	KID string `json:"kid"`
	URL string `json:"url"`
}

// jws is the JWS envelope `{"payload","protected","signature"}` in sorted order.
type jws struct {
	Payload   string `json:"payload"`
	Protected string `json:"protected"`
	Signature string `json:"signature"`
}

// privateJWK is the output of account key generation (sorted crv / d / kty / x / y).
type privateJWK struct {
	CRV string `json:"crv"`
	D   string `json:"d"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// accountKey reads an account private key from a P-256 private JWK.
// `kty` must be `EC` and `crv` must be `P-256`; `x`, `y`, and `d` must each decode
// from base64url to 32 bytes. Anything else returns the same error.
// ValidateAccountKey reports whether text is a usable P-256 private JWK.
func ValidateAccountKey(text *string) error {
	_, err := accountKey(text)
	return err
}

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
	// The parsed public key must match the private key.
	if !public.Equal(&private.PublicKey) {
		return nil, invalid
	}
	return keyFromPair(private)
}

// field32 takes a string, decodes base64url, and requires a 32-byte result.
func field32(value string) ([]byte, bool) {
	decoded, ok := crypto.DecodeBase64URL(value)
	if !ok || len(decoded) != 32 {
		return nil, false
	}
	return decoded, true
}

// keyFromPair derives the public JWK and RFC 7638 thumbprint from a private key.
// The public point uses the uncompressed SEC 1 encoding (`0x04 || x || y`, always 65 bytes for P-256).
func keyFromPair(private *ecdsa.PrivateKey) (*key, error) {
	point, err := private.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	x := crypto.Base64URL(point[1:33])
	y := crypto.Base64URL(point[33:65])
	// RFC 7638: required members in sorted order, with no whitespace.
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

// externalAccountBinding builds the account public JWK as the payload and signs it
// with the HMAC key the CA issued for `kid` using HS256.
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
