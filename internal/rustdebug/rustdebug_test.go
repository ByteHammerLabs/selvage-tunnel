package rustdebug

import "testing"

// TestQuoteMatchesRustDebug uses expectations generated with
// `format!("{value:?}")`; it covers control characters, NBSP, C1, U+2028/29,
// combining marks, zero-width characters, soft hyphen, variation selectors, and emoji.
func TestQuoteMatchesRustDebug(t *testing.T) {
	cases := []struct {
		value string
		want  string
	}{
		{"abc", `"abc"`},
		{"a b", `"a b"`},
		{"a'b", `"a'b"`},
		{"a\"b", `"a\"b"`},
		{"a\\b", `"a\\b"`},
		{"a\tb", `"a\tb"`},
		{"a\nb", `"a\nb"`},
		{"a\rb", `"a\rb"`},
		{"a\x00b", `"a\0b"`},
		{"a\u00a0b", `"a\u{a0}b"`},
		{"a\u0085b", `"a\u{85}b"`},
		{"a\u2028b", `"a\u{2028}b"`},
		{"a\u2029b", `"a\u{2029}b"`},
		{"a\u0307b", `"a\u{307}b"`},
		{"a\u200bb", `"a\u{200b}b"`},
		{"a\u00adb", `"a\u{ad}b"`},
		{"a\u061cb", `"a\u{61c}b"`},
		{"a\ufe0fb", `"a\u{fe0f}b"`},
		{"a\u0903b", "\"a\u0903b\""},
		{"a😀b", `"a😀b"`},
		{"a🏻b", `"a🏻b"`},
		{"a\U0010FFFFb", `"a\u{10ffff}b"`},
	}
	for _, testCase := range cases {
		if got := Quote(testCase.value); got != testCase.want {
			t.Errorf("Quote(%q) = %q, want %q", testCase.value, got, testCase.want)
		}
	}
}

func TestListMatchesRustDebug(t *testing.T) {
	got := List([]string{"a", "b\u00a0c"})
	want := `["a", "b\u{a0}c"]`
	if got != want {
		t.Fatalf("List = %q, want %q", got, want)
	}
}
