package bridge

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/websocket"
)

type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("reader exploded") }

// TestReadPanicClosesWith1011AndReportsUnclean checks that a reader panic closes with
// 1011 and reports an unclean close.
func TestReadPanicClosesWith1011AndReportsUnclean(t *testing.T) {
	bridge := &service.Bridge{}
	reader := websocket.NewReader(panicReader{}, 1024)
	code, clean := runRead(context.Background(), nil, "abcdefghijkl", bridge, reader, &followupTask{})
	if code != 1011 || clean {
		t.Fatalf("runRead = (%d, %v), want (1011, false)", code, clean)
	}
	snapshot := bridge.Snapshot()
	if snapshot.ServerClose == nil || *snapshot.ServerClose != 1011 {
		t.Fatalf("ServerClose = %v, want 1011", snapshot.ServerClose)
	}
}

type discardConn struct{}

func (discardConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (discardConn) Write(p []byte) (int, error)      { return len(p), nil }
func (discardConn) Close() error                     { return nil }
func (discardConn) LocalAddr() net.Addr              { return nil }
func (discardConn) RemoteAddr() net.Addr             { return nil }
func (discardConn) SetDeadline(time.Time) error      { return nil }
func (discardConn) SetReadDeadline(time.Time) error  { return nil }
func (discardConn) SetWriteDeadline(time.Time) error { return nil }

// TestWriteStopsWhenTheOutboundQueueCloses checks that the writer stops after all
// senders disappear.
func TestWriteStopsWhenTheOutboundQueueCloses(t *testing.T) {
	conn := discardConn{}
	writer := websocket.NewWriter(conn)
	tx := make(chan service.Outbound)
	done := make(chan struct{})
	go func() {
		defer close(done)
		write(conn, writer, tx, &service.Bridge{})
	}()
	close(tx)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("write did not stop after the outbound queue closed")
	}
}
