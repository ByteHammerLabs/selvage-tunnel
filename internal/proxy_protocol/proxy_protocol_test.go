package proxy_protocol

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

func TestParsesV1(t *testing.T) {
	data := []byte("PROXY TCP4 192.0.2.1 198.51.100.2 51234 443\r\n\x16\x03")
	got := Parse(data)
	if got.Kind != HeaderComplete {
		t.Fatalf("Kind = %d; want Complete", got.Kind)
	}
	if got.Length != len(data)-2 {
		t.Errorf("Length = %d; want %d", got.Length, len(data)-2)
	}
	if got.Source == nil || got.Source.String() != "192.0.2.1:51234" {
		t.Errorf("Source = %v; want 192.0.2.1:51234", got.Source)
	}

	if got := Parse([]byte("PROXY TCP4 192.0")); got.Kind != HeaderIncomplete {
		t.Errorf("Kind = %d; want Incomplete", got.Kind)
	}
	if got := Parse([]byte("\x16\x03\x01")); got.Kind != HeaderInvalid {
		t.Errorf("Kind = %d; want Invalid", got.Kind)
	}
}

func TestParsesV2(t *testing.T) {
	data := append([]byte{}, protocol.V2Signature[:]...)
	data = append(data, 0x21, 0x11, 0, 12)
	data = append(data, 203, 0, 113, 7, 10, 0, 0, 1)
	data = binary.BigEndian.AppendUint16(data, 4433)
	data = binary.BigEndian.AppendUint16(data, 443)
	data = append(data, 0x16, 3, 1)

	got := Parse(data)
	if got.Kind != HeaderComplete {
		t.Fatalf("Kind = %d; want Complete", got.Kind)
	}
	if got.Length != 28 {
		t.Errorf("Length = %d; want 28", got.Length)
	}
	if got.Source == nil || got.Source.String() != "203.0.113.7:4433" {
		t.Errorf("Source = %v; want 203.0.113.7:4433", got.Source)
	}

	if got := Parse(data[:20]); got.Kind != HeaderIncomplete {
		t.Errorf("Kind = %d; want Incomplete", got.Kind)
	}

	local := append([]byte{}, protocol.V2Signature[:]...)
	local = append(local, 0x20, 0x00, 0, 0)
	got = Parse(local)
	if got.Kind != HeaderComplete || got.Length != 16 || got.Source != nil {
		t.Errorf("local = %+v; want Complete{16, nil}", got)
	}
}

// TestParsesV1IPv4MappedSource checks that an IPv4-mapped source address is
// accepted; the textual form is normalized, and the address semantics are the same.
func TestParsesV1IPv4MappedSource(t *testing.T) {
	data := []byte("PROXY TCP4 ::ffff:192.0.2.1 198.51.100.2 51234 443\r\n")
	got := Parse(data)
	if got.Kind != HeaderComplete || got.Source == nil {
		t.Fatalf("header = %+v, want complete with source", got)
	}
	if !got.Source.IP.Equal(net.ParseIP("192.0.2.1")) || got.Source.Port != 51234 {
		t.Fatalf("source = %v, want 192.0.2.1:51234", got.Source)
	}
}

// TestAcceptsRustPlusSourcePort checks that a source port with a leading '+'
// is accepted.
func TestAcceptsRustPlusSourcePort(t *testing.T) {
	data := []byte("PROXY TCP4 192.0.2.1 198.51.100.2 +51234 443\r\n")
	got := Parse(data)
	if got.Kind != HeaderComplete || got.Source == nil || got.Source.Port != 51234 {
		t.Fatalf("header = %+v, want complete source 192.0.2.1:51234", got)
	}
	if got := Parse([]byte("PROXY TCP4 192.0.2.1 198.51.100.2 + 443\r\n")); got.Kind != HeaderInvalid {
		t.Fatalf("bare + port: %+v, want Invalid", got)
	}
}
