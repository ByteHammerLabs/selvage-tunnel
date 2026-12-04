package sni

import (
	"testing"
)

func u16be(n int) []byte {
	return []byte{byte(n >> 8), byte(n)}
}

func clientHello(sni string, alpn []string) []byte {
	extensions := []byte{}
	name := []byte(sni)
	names := []byte{0}
	names = append(names, u16be(len(name))...)
	names = append(names, name...)
	list := u16be(len(names))
	list = append(list, names...)
	extensions = append(extensions, 0, 0)
	extensions = append(extensions, u16be(len(list))...)
	extensions = append(extensions, list...)
	if len(alpn) > 0 {
		protocols := []byte{}
		for _, protocol := range alpn {
			protocols = append(protocols, byte(len(protocol)))
			protocols = append(protocols, []byte(protocol)...)
		}
		body := u16be(len(protocols))
		body = append(body, protocols...)
		extensions = append(extensions, 0, 16)
		extensions = append(extensions, u16be(len(body))...)
		extensions = append(extensions, body...)
	}
	hello := []byte{3, 3}
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 0, 0, 2, 0x13, 1, 1, 0)
	hello = append(hello, u16be(len(extensions))...)
	hello = append(hello, extensions...)
	handshake := []byte{1, 0}
	handshake = append(handshake, u16be(len(hello))...)
	handshake = append(handshake, hello...)
	record := []byte{0x16, 3, 1}
	record = append(record, u16be(len(handshake))...)
	record = append(record, handshake...)
	return record
}

func TestReadsSNIAndALPN(t *testing.T) {
	hello := clientHello("API.Example.Test", []string{"h2", "http/1.1"})
	got := ParseClientHello(hello)
	want := Hello{Kind: HelloComplete, ServerName: "api.example.test", ALPN: "h2"}
	if got != want {
		t.Errorf("ParseClientHello = %+v; want %+v", got, want)
	}
}

func TestWaitsForMoreBytes(t *testing.T) {
	hello := clientHello("example.test", nil)
	for _, cut := range []int{0, 3, 5, len(hello) - 1} {
		got := ParseClientHello(hello[:cut])
		if got.Kind != HelloIncomplete {
			t.Errorf("cut %d: Kind = %d; want Incomplete", cut, got.Kind)
		}
	}
}

func TestHandlesAHelloSplitAcrossRecords(t *testing.T) {
	hello := clientHello("split.example.test", []string{"http/1.1"})
	handshake := hello[5:]
	first, second := handshake[:20], handshake[20:]
	data := []byte{0x16, 3, 1, 0, byte(len(first))}
	data = append(data, first...)
	data = append(data, 0x16, 3, 1)
	data = append(data, u16be(len(second))...)
	data = append(data, second...)
	got := ParseClientHello(data)
	want := Hello{Kind: HelloComplete, ServerName: "split.example.test", ALPN: "http/1.1"}
	if got != want {
		t.Errorf("ParseClientHello = %+v; want %+v", got, want)
	}
}

func TestParsesAHelloArrivingByteByByteOnce(t *testing.T) {
	hello := clientHello("trickle.example.test", []string{"h2"})
	data := []byte{}
	for _, value := range hello[5:] {
		data = append(data, 0x16, 3, 1, 0, 1, value)
	}
	var parser HelloParser
	for end := 1; end < len(data); end++ {
		got := parser.Parse(data[:end])
		if got.Kind != HelloIncomplete {
			t.Errorf("at %d: Kind = %d; want Incomplete", end, got.Kind)
		}
	}
	if parser.recordOffset != len(data)-6 {
		t.Errorf("recordOffset = %d; want %d", parser.recordOffset, len(data)-6)
	}
	got := parser.Parse(data)
	want := Hello{Kind: HelloComplete, ServerName: "trickle.example.test", ALPN: "h2"}
	if got != want {
		t.Errorf("Parse = %+v; want %+v", got, want)
	}
}

func TestRejectsNonTLSAndMissingSNI(t *testing.T) {
	got := ParseClientHello([]byte("GET / HTTP/1.1\r\n\r\n"))
	if got.Kind != HelloInvalid || got.Reason != "expected TLS handshake record" {
		t.Errorf("plain HTTP: %+v; want Invalid(expected TLS handshake record)", got)
	}
	hello := []byte{3, 3}
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 0, 0, 2, 0x13, 1, 1, 0)
	handshake := []byte{1, 0}
	handshake = append(handshake, u16be(len(hello))...)
	handshake = append(handshake, hello...)
	record := []byte{0x16, 3, 1}
	record = append(record, u16be(len(handshake))...)
	record = append(record, handshake...)
	got = ParseClientHello(record)
	if got.Kind != HelloInvalid || got.Reason != "ClientHello has no SNI" {
		t.Errorf("no extensions: %+v; want Invalid(ClientHello has no SNI)", got)
	}
}

func TestRejectsOtherHandshakeMessages(t *testing.T) {
	hello := clientHello("example.test", nil)
	hello[5] = 2
	got := ParseClientHello(hello)
	if got.Kind != HelloInvalid || got.Reason != "expected TLS ClientHello" {
		t.Errorf("handshake type 2: %+v; want Invalid(expected TLS ClientHello)", got)
	}
}

func TestNeverPanicsOnGarbage(t *testing.T) {
	hello := clientHello("fuzz.example.test", []string{"h2"})
	for index := 5; index < len(hello); index++ {
		for _, value := range []byte{0, 1, 0x7f, 0xff} {
			mutated := append([]byte{}, hello...)
			mutated[index] = value
			_ = ParseClientHello(mutated)
			_ = ParseClientHello(mutated[:index])
		}
	}
}

// TestLowercasesSNILikeRustFullMapping checks full lowercase mapping:
// U+0130 expands to `i` + U+0307 rather than Go's simple `i`.
func TestLowercasesSNILikeRustFullMapping(t *testing.T) {
	hello := clientHello("\u0130.Example.Test", nil)
	got := ParseClientHello(hello)
	want := Hello{Kind: HelloComplete, ServerName: "i\u0307.example.test"}
	if got != want {
		t.Fatalf("ParseClientHello = %+v; want %+v", got, want)
	}
}

// TestReplacesInvalidUTF8LikeRust checks lossy UTF-8 handling: invalid SNI
// and ALPN bytes become U+FFFD instead of being preserved.
func TestReplacesInvalidUTF8LikeRust(t *testing.T) {
	sni := string([]byte{0xff, 'a', 0xfe})
	alpn := string([]byte{0xff, 'h'})
	got := ParseClientHello(clientHello(sni, []string{alpn}))
	want := Hello{
		Kind:       HelloComplete,
		ServerName: "\uFFFD" + "a" + "\uFFFD",
		ALPN:       "\uFFFDh",
	}
	if got != want {
		t.Fatalf("ParseClientHello = %+v; want %+v", got, want)
	}
}
