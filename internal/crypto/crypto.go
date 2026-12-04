// 生成与 Worker 完全一致的标识符、bearer token 与 UUID。
//
// 边界：只做纯函数与常量，不做 I/O、不持有状态、不引第三方依赖。
package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// SlugAlphabet 是 tunnel ID 的字符集，对齐上游 SLUG_ALPHABET
// （base32 小写：a-z 与 2-7，不含 0/1/8/9）。
const SlugAlphabet = "abcdefghijklmnopqrstuvwxyz234567"

const (
	// SlugLength 是 tunnel ID 的字符数，对应上游内联字面量 12。
	SlugLength = 12
	// TokenBytes 是 bearer token 的随机字节数，对应上游内联字面量 32。
	TokenBytes = 32
)

// RandomBytes 返回 n 个系统随机字节，对齐上游 random_bytes。
// 上游用 ring::SystemRandom::fill + expect 失败即 panic；Go 1.24 起 crypto/rand.Read
// 失败亦 panic，故此处显式 panic 与之等价，不引入 error 返回值。
func RandomBytes(n int) []byte {
	bytes := make([]byte, n)
	if _, err := rand.Read(bytes); err != nil {
		panic("crypto: 系统随机数生成器不可用: " + err.Error())
	}
	return bytes
}

// Base64URL 返回无 padding 的 URL-safe base64，对齐上游 base64url（URL_SAFE_NO_PAD）。
func Base64URL(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// DecodeBase64URL 解码 URL-safe base64，容忍任意数量的尾部 '=' padding。
// 上游先 trim_end_matches('=') 再解码、失败返回 None；Go 用 ok=false 表达。
func DecodeBase64URL(value string) ([]byte, bool) {
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(value, "="))
	if err != nil {
		return nil, false
	}
	return data, true
}

// Slug 生成 12 字符的 tunnel ID，对齐上游 slug：
// 每个随机字节取低 5 位（&31）后查 SlugAlphabet。
func Slug() string {
	bytes := RandomBytes(SlugLength)
	slug := make([]byte, SlugLength)
	for i, b := range bytes {
		slug[i] = SlugAlphabet[b&31]
	}
	return string(slug)
}

// Token 生成 bearer token："rly_" + 32 随机字节的无 padding base64url，对齐上游 token。
func Token() string {
	return "rly_" + Base64URL(RandomBytes(TokenBytes))
}

// HashToken 返回 token 的小写 hex SHA-256，对齐上游 hash_token。
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return Hex(sum[:])
}

// TokenMatches 以常量时间比较 token 的哈希与 hash，对齐上游 token_matches。
// 上游用长度比较 + fold-xor；Go 用 subtle.ConstantTimeCompare 保持常量时间性质，
// 禁止退化为 == 比较。
func TokenMatches(token, hash string) bool {
	actual := HashToken(token)
	if len(actual) != len(hash) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(hash)) == 1
}

// Hex 返回小写、每字节两位的 hex 编码，对齐上游 hex。
func Hex(data []byte) string {
	return hex.EncodeToString(data)
}

// UUID 生成 v4 随机 UUID，对齐上游 uuid（crypto.randomUUID() 的 8-4-4-4-4 格式）。
func UUID() string {
	bytes := RandomBytes(16)
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	h := Hex(bytes)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
