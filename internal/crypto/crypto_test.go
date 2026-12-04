package crypto

import (
	"strings"
	"testing"
)

// TestHashToken checks token hashing.
// The expected value is a known SHA-256 of "token", not a hand-written oracle.
func TestHashToken(t *testing.T) {
	const want = "3c469e9d6c5875d37a43f353d4f88e61fcf812c66eee3457465a40b0da4153e0"
	if got := HashToken("token"); got != want {
		t.Fatalf("HashToken(\"token\") = %q, want %q", got, want)
	}
	if !TokenMatches("token", HashToken("token")) {
		t.Fatal("TokenMatches(\"token\", hash) should be true")
	}
	if TokenMatches("other", HashToken("token")) {
		t.Fatal("TokenMatches(\"other\", hash) should be false")
	}
}

// TestGeneratesIdentifiers checks generated identifiers.
func TestGeneratesIdentifiers(t *testing.T) {
	slug := Slug()
	if len(slug) != SlugLength {
		t.Fatalf("Slug() length = %d, want %d", len(slug), SlugLength)
	}
	for i := 0; i < len(slug); i++ {
		if strings.IndexByte(SlugAlphabet, slug[i]) < 0 {
			t.Fatalf("Slug() = %q contains character %q outside the alphabet", slug, slug[i])
		}
	}

	token := Token()
	if !strings.HasPrefix(token, "rly_") || len(token) != 4+43 {
		t.Fatalf("Token() = %q, want the rly_ prefix and length %d", token, 4+43)
	}

	id := UUID()
	if len(id) != 36 {
		t.Fatalf("UUID() = %q has length %d, want 36", id, len(id))
	}
	if id[14] != '4' {
		t.Fatalf("UUID() = %q has version bits %q, want '4'", id, id[14])
	}
}

// TestDecodeBase64URL locks down the lenient padding behavior of trimming trailing '='.
func TestDecodeBase64URL(t *testing.T) {
	for _, value := range []string{"YWJj", "YWJj=", "YWJj=="} {
		got, ok := DecodeBase64URL(value)
		if !ok {
			t.Fatalf("DecodeBase64URL(%q) expected ok=true", value)
		}
		if string(got) != "abc" {
			t.Fatalf("DecodeBase64URL(%q) = %q, want \"abc\"", value, got)
		}
	}
	if _, ok := DecodeBase64URL("!!!!"); ok {
		t.Fatal("DecodeBase64URL(\"!!!!\") expected ok=false")
	}
}
