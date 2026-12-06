package peer

import (
	"net/url"
	"testing"
)

func FuzzDecodePrivateCell(f *testing.F) {
	key := [32]byte{1, 2, 3, 4}
	frame, err := encodePrivateCell([]byte("seed"), key)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(frame)
	f.Add(make([]byte, privateCellSize))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		decoded, err := decodePrivateCell(data, key)
		if err == nil && len(decoded) > privateCellPayload {
			t.Fatalf("decoded %d bytes, limit %d", len(decoded), privateCellPayload)
		}
	})
}

func FuzzRelayPoolTarget(f *testing.F) {
	base, err := url.Parse("https://api.example.com/prefix")
	if err != nil {
		f.Fatal(err)
	}
	f.Add("/mirror")
	f.Add("wss://relay.example.com")
	f.Add("http://127.0.0.1:8080")
	f.Add("wss://@")
	f.Fuzz(func(t *testing.T, value string) {
		target, err := relayPoolTarget(base, value, "/api/peer/x/relay")
		if err != nil {
			return
		}
		parsed, err := url.Parse(target)
		if err != nil {
			t.Fatalf("target %q: %v", target, err)
		}
		if parsed.Host == "" {
			t.Fatalf("target %q has no host", target)
		}
	})
}
