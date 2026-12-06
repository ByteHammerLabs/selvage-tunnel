package peer

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestPrivateCellRoundTrip(t *testing.T) {
	payload := []byte("hello private relay")
	frame, err := encodePrivateCell(payload)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if len(frame) != privateCellSize {
		t.Fatalf("cell size = %d, want %d", len(frame), privateCellSize)
	}
	if bytes.HasPrefix(frame[privateCellHeader:], payload) == false {
		t.Fatal("payload missing from the cell")
	}
	got, err := decodePrivateCell(frame)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload = %q, want %q", got, payload)
	}

	cover, err := encodePrivateCell(nil)
	if err != nil {
		t.Fatalf("encode cover: %v", err)
	}
	if len(cover) != privateCellSize {
		t.Fatalf("cover size = %d, want %d", len(cover), privateCellSize)
	}
	empty, err := decodePrivateCell(cover)
	if err != nil || len(empty) != 0 {
		t.Fatalf("cover payload = %q, err = %v", empty, err)
	}
}

func TestPrivateCellRejectsInvalidSizes(t *testing.T) {
	if _, err := encodePrivateCell(make([]byte, privateCellPayload+1)); err == nil {
		t.Fatal("oversize payload was accepted")
	}
	if _, err := decodePrivateCell(make([]byte, privateCellSize-1)); err == nil {
		t.Fatal("short frame was accepted")
	}
	frame := make([]byte, privateCellSize)
	binary.BigEndian.PutUint32(frame, uint32(privateCellPayload+1))
	if _, err := decodePrivateCell(frame); err == nil {
		t.Fatal("oversize length was accepted")
	}
}

func TestRelayConnPrivateFrames(t *testing.T) {
	clientData := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		conn, err := websocket.Accept(writer, request, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		ctx, cancel := context.WithTimeout(request.Context(), 5*time.Second)
		defer cancel()
		cover, err := encodePrivateCell(nil)
		if err != nil {
			return
		}
		data, err := encodePrivateCell([]byte("server-data"))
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
	relay := newRelayConn(conn, true)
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
		payload, err := decodePrivateCell(frame)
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
