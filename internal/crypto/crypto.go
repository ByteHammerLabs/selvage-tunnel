// Generates identifiers, bearer tokens, and UUIDs.
//
// Boundary: pure functions and constants only; no I/O, no state, and no third-party dependencies.
package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// SlugAlphabet is the tunnel ID charset
// (lowercase base32: a-z and 2-7, without 0/1/8/9).
const SlugAlphabet = "abcdefghijklmnopqrstuvwxyz234567"

const (
	// SlugLength is the number of characters in a tunnel ID.
	SlugLength = 12
	// TokenBytes is the number of random bytes in a bearer token.
	TokenBytes = 32
)

// RandomBytes returns n system-random bytes. Since Go 1.24, crypto/rand.Read
// panics on failure, so this function panics too instead of returning an error.
// The panic keeps the contract simple and matches that behavior.
func RandomBytes(n int) []byte {
	bytes := make([]byte, n)
	if _, err := rand.Read(bytes); err != nil {
		panic("crypto: system random number generator unavailable: " + err.Error())
	}
	return bytes
}

// Base64URL returns unpadded URL-safe base64.
func Base64URL(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// DecodeBase64URL decodes URL-safe base64 and tolerates any amount of trailing '=' padding.
// It trims trailing '=' before decoding and reports failure with ok=false.
func DecodeBase64URL(value string) ([]byte, bool) {
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(value, "="))
	if err != nil {
		return nil, false
	}
	return data, true
}

// Slug generates a 12-character tunnel ID:
// take the low 5 bits (&31) of each random byte and index into SlugAlphabet.
func Slug() string {
	bytes := RandomBytes(SlugLength)
	slug := make([]byte, SlugLength)
	for i, b := range bytes {
		slug[i] = SlugAlphabet[b&31]
	}
	return string(slug)
}

// Token generates a bearer token: "rly_" plus unpadded base64url of 32 random bytes.
func Token() string {
	return "rly_" + Base64URL(RandomBytes(TokenBytes))
}

// HashToken returns the lowercase hex SHA-256 of a token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return Hex(sum[:])
}

// TokenMatches compares a token hash with hash in constant time.
// It compares lengths and then uses subtle.ConstantTimeCompare so the comparison
// never degrades to ==.
func TokenMatches(token, hash string) bool {
	actual := HashToken(token)
	if len(actual) != len(hash) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(hash)) == 1
}

// Hex returns lowercase two-digit-per-byte hex encoding.
func Hex(data []byte) string {
	return hex.EncodeToString(data)
}

// UUID generates a random v4 UUID in the 8-4-4-4-4 format.
func UUID() string {
	bytes := RandomBytes(16)
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	h := Hex(bytes)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
