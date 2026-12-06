package peer

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func privateTestKeys() (send, recv [32]byte) {
	signalKey := [32]byte{1, 2, 3, 4}
	send, _ = privateCellKeys(signalKey, true)
	_, recv = privateCellKeys(signalKey, false)
	return send, recv
}

func TestPrivateCellRoundTrip(t *testing.T) {
	send, recv := privateTestKeys()
	payload := []byte("hello private relay")
	frame, err := encodePrivateCell(payload, send)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if len(frame) != privateCellSize {
		t.Fatalf("cell size = %d, want %d", len(frame), privateCellSize)
	}
	if bytes.Contains(frame, payload) {
		t.Fatal("payload appears in the sealed cell")
	}
	got, err := decodePrivateCell(frame, recv)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload = %q, want %q", got, payload)
	}

	cover, err := encodePrivateCell(nil, send)
	if err != nil {
		t.Fatalf("encode cover: %v", err)
	}
	empty, err := decodePrivateCell(cover, recv)
	if err != nil || len(empty) != 0 {
		t.Fatalf("cover payload = %q, err = %v", empty, err)
	}

	second, err := encodePrivateCell(payload, send)
	if err != nil {
		t.Fatalf("second encode: %v", err)
	}
	if bytes.Equal(frame, second) {
		t.Fatal("two cells with the same payload have identical bytes")
	}
}

func TestPrivateCellRejectsInvalidSizes(t *testing.T) {
	send, recv := privateTestKeys()
	if _, err := encodePrivateCell(make([]byte, privateCellPayload+1), send); err == nil {
		t.Fatal("oversize payload was accepted")
	}
	if _, err := decodePrivateCell(make([]byte, privateCellSize-1), recv); err == nil {
		t.Fatal("short frame was accepted")
	}
	frame, err := encodePrivateCell([]byte("tamper"), send)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), frame...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := decodePrivateCell(tampered, recv); err == nil {
		t.Fatal("tampered frame was accepted")
	}
	if _, err := decodePrivateCell(frame, [32]byte{9}); err == nil {
		t.Fatal("wrong key was accepted")
	}
}

func TestPrivateCoverOnlyAfterIdle(t *testing.T) {
	relay := &relayConn{}
	now := time.Now()
	relay.lastWrite.Store(now.UnixNano())
	if relay.coverDue(now.Add(privateCoverPeriod - time.Millisecond)) {
		t.Fatal("cover was due while data was recent")
	}
	if !relay.coverDue(now.Add(privateCoverPeriod)) {
		t.Fatal("cover was not due after the idle period")
	}
}

func TestRelayConnPrivateFrames(t *testing.T) {
	send, recv := privateTestKeys()
	clientData := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		conn, err := websocket.Accept(writer, request, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		ctx, cancel := context.WithTimeout(request.Context(), 5*time.Second)
		defer cancel()
		cover, err := encodePrivateCell(nil, recv)
		if err != nil {
			return
		}
		data, err := encodePrivateCell([]byte("server-data"), recv)
		if err != nil {
			return
		}
		if err := conn.Write(ctx, websocket.MessageBinary, cover); err != nil {
			return
		}
		if err := conn.Write(ctx, websocket.MessageBinary, data); err != nil {
			return
		}
		messageType, frame, err := conn.Read(ctx)
		if err != nil || messageType != websocket.MessageBinary {
			return
		}
		clientData <- frame
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	target := "ws" + strings.TrimPrefix(server.URL, "http")
	conn, _, err := websocket.Dial(ctx, target, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	relay := newRelayConn(conn, true, send, recv)
	t.Cleanup(func() { _ = relay.Close() })

	got := make([]byte, len("server-data"))
	if _, err := io.ReadFull(relay, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "server-data" {
		t.Fatalf("read = %q, want server-data", got)
	}
	if _, err := relay.Write([]byte("client-data")); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case frame := <-clientData:
		payload, err := decodePrivateCell(frame, send)
		if err != nil {
			t.Fatalf("decode client frame: %v", err)
		}
		if string(payload) != "client-data" {
			t.Fatalf("client frame = %q, want client-data", payload)
		}
	case <-ctx.Done():
		t.Fatal("server did not receive a client frame")
	}
}
