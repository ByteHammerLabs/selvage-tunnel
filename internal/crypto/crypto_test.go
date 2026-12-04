package crypto

import (
	"strings"
	"testing"
)

// TestHashToken 对齐上游 crypto.rs::hashes_like_the_worker。
// 期望值是 Worker crypto.subtle.digest 实测的 sha256("token")，不是手写 oracle。
func TestHashToken(t *testing.T) {
	const want = "3c469e9d6c5875d37a43f353d4f88e61fcf812c66eee3457465a40b0da4153e0"
	if got := HashToken("token"); got != want {
		t.Fatalf("HashToken(\"token\") = %q, 期望 %q", got, want)
	}
	if !TokenMatches("token", HashToken("token")) {
		t.Fatal("TokenMatches(\"token\", hash) 期望 true")
	}
	if TokenMatches("other", HashToken("token")) {
		t.Fatal("TokenMatches(\"other\", hash) 期望 false")
	}
}

// TestGeneratesIdentifiers 对齐上游 crypto.rs::generates_identifiers。
func TestGeneratesIdentifiers(t *testing.T) {
	slug := Slug()
	if len(slug) != SlugLength {
		t.Fatalf("Slug() 长度 %d, 期望 %d", len(slug), SlugLength)
	}
	for i := 0; i < len(slug); i++ {
		if strings.IndexByte(SlugAlphabet, slug[i]) < 0 {
			t.Fatalf("Slug() = %q 含字母表外字符 %q", slug, slug[i])
		}
	}

	token := Token()
	if !strings.HasPrefix(token, "rly_") || len(token) != 4+43 {
		t.Fatalf("Token() = %q, 期望前缀 rly_ 且长度 %d", token, 4+43)
	}

	id := UUID()
	if len(id) != 36 {
		t.Fatalf("UUID() = %q 长度 %d, 期望 36", id, len(id))
	}
	if id[14] != '4' {
		t.Fatalf("UUID() = %q 版本位 %q, 期望 '4'", id, id[14])
	}
}

// TestDecodeBase64URL 锁定上游 decode_base64url 的 trim_end_matches('=') 宽松 padding 语义。
func TestDecodeBase64URL(t *testing.T) {
	for _, value := range []string{"YWJj", "YWJj=", "YWJj=="} {
		got, ok := DecodeBase64URL(value)
		if !ok {
			t.Fatalf("DecodeBase64URL(%q) 期望 ok=true", value)
		}
		if string(got) != "abc" {
			t.Fatalf("DecodeBase64URL(%q) = %q, 期望 \"abc\"", value, got)
		}
	}
	if _, ok := DecodeBase64URL("!!!!"); ok {
		t.Fatal("DecodeBase64URL(\"!!!!\") 期望 ok=false")
	}
}
