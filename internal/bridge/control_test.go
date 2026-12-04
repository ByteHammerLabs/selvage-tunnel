package bridge

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// The control wire format uses a type tag plus declaration order. This test locks the
// field set and order of all seven variants byte for byte.
func TestServerControlWireFormat(t *testing.T) {
	cases := []struct {
		name    string
		control ServerControl
		want    string
	}{
		{
			name: "attached",
			control: ServerControl{
				Kind:          ControlAttached,
				Session:       "session",
				Routes:        []string{"a.example", "@"},
				HeartbeatMS:   15000,
				IdleTimeoutMS: 60000,
			},
			want: `{"type":"attached","session":"session","routes":["a.example","@"],"heartbeat_ms":15000,"idle_timeout_ms":60000}`,
		},
		{
			name:    "attach_error",
			control: ServerControl{Kind: ControlAttachError, Code: "too_many_routes"},
			want:    `{"type":"attach_error","code":"too_many_routes"}`,
		},
		{
			name:    "open",
			control: ServerControl{Kind: ControlOpen, Conn: 7, Peer: "127.0.0.1:5000", SNI: "a.example", ALPN: "h2"},
			want:    `{"type":"open","conn":7,"peer":"127.0.0.1:5000","sni":"a.example","alpn":"h2"}`,
		},
		{
			name:    "ping",
			control: ServerControl{Kind: ControlPing, TimeSent: PingTime(1234)},
			want:    `{"type":"ping","time_sent":1234}`,
		},
		{
			name:    "pong",
			control: ServerControl{Kind: ControlPong, TimeSent: json.RawMessage(`1`)},
			want:    `{"type":"pong","time_sent":1}`,
		},
		{
			name:    "end",
			control: ServerControl{Kind: ControlEnd, Conn: 9},
			want:    `{"type":"end","conn":9}`,
		},
		{
			name:    "reset",
			control: ServerControl{Kind: ControlReset, Conn: 9, Code: "internal error"},
			want:    `{"type":"reset","conn":9,"code":"internal error"}`,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			message := testCase.control.ControlMessage()
			if message.Kind != service.OutboundText {
				t.Fatalf("outbound kind %d want text", message.Kind)
			}
			if message.Text != testCase.want {
				t.Fatalf("control message %s want %s", message.Text, testCase.want)
			}
		})
	}
}

func TestPongEchoesTimeSentVerbatim(t *testing.T) {
	cases := []string{"1", "1.0", "1e3", "18446744073709551615", "-1"}
	for _, timeSent := range cases {
		control := ServerControl{Kind: ControlPong, TimeSent: json.RawMessage(timeSent)}
		message := control.ControlMessage()
		want := `{"type":"pong","time_sent":` + timeSent + `}`
		if message.Text != want {
			t.Fatalf("pong %s want %s", message.Text, want)
		}
	}
}

// An undefined variant must not be silently written as an empty object.
func TestUnknownServerControlIsAnError(t *testing.T) {
	if _, err := json.Marshal(ServerControl{Kind: ServerControlKind(99)}); err == nil {
		t.Fatal("unknown control kind marshaled")
	}
}

func TestDecodeControl(t *testing.T) {
	valid := []string{
		`{"type":"attach","token":"t"}`,
		`{"type":"ping","time_sent":1.0}`,
		` {"type":"end","conn":1} `,
	}
	for _, text := range valid {
		if _, ok := decodeControl(text); !ok {
			t.Fatalf("%s rejected", text)
		}
	}
	invalid := []string{
		``,
		`null`,
		`[]`,
		`"attach"`,
		`{"token":"t"}`,
		`{"type":1}`,
		`{"type":"end","conn":1} {}`,
		`{"type":"end","conn":1} x`,
	}
	for _, text := range invalid {
		if _, ok := decodeControl(text); ok {
			t.Fatalf("%s accepted", text)
		}
	}
}

// as_u64 accepts only integer literals: 1.0, strings, and values outside u32 are not
// connection IDs.
func TestAsUint32(t *testing.T) {
	cases := []struct {
		value any
		want  uint32
		ok    bool
	}{
		{json.Number("1"), 1, true},
		{json.Number("4294967295"), 4294967295, true},
		{json.Number("4294967296"), 0, false},
		{json.Number("1.0"), 0, false},
		{json.Number("-1"), 0, false},
		{"1", 0, false},
		{nil, 0, false},
	}
	for _, testCase := range cases {
		got, ok := asUint32(testCase.value)
		if ok != testCase.ok || got != testCase.want {
			t.Fatalf("asUint32(%v) = %d,%t want %d,%t", testCase.value, got, ok, testCase.want, testCase.ok)
		}
	}
}

// A data frame is a 4-byte big-endian connection ID followed by the payload, the
// inverse of pkg/protocol's codec.
func TestDataFramePrependsConn(t *testing.T) {
	payload := []byte("hello")
	message := DataFrame(0x01020304, payload)
	if message.Kind != service.OutboundBinary {
		t.Fatalf("outbound kind %d want binary", message.Kind)
	}
	if len(message.Binary) != protocol.ConnIDSize+len(payload) {
		t.Fatalf("frame length %d want %d", len(message.Binary), protocol.ConnIDSize+len(payload))
	}
	if conn := binary.BigEndian.Uint32(message.Binary[:protocol.ConnIDSize]); conn != 0x01020304 {
		t.Fatalf("conn %d want 0x01020304", conn)
	}
	if !bytes.Equal(message.Binary[protocol.ConnIDSize:], payload) {
		t.Fatalf("payload %q want %q", message.Binary[protocol.ConnIDSize:], payload)
	}
	conn, got, ok := protocol.DecodeDataFrame(message.Binary)
	if !ok || conn != 0x01020304 || !bytes.Equal(got, payload) {
		t.Fatalf("DecodeDataFrame = %d,%q,%t", conn, got, ok)
	}
}
