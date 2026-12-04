package peer

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/coder/websocket"

	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

// relayConn adapts the paired byte-relay WebSocket to net.Conn so that
// internal/p2p can run TLS over it. The server only forwards binary frames; a
// text frame is ignored, and a normal close is reported as io.EOF.
type relayConn struct {
	conn *websocket.Conn

	writeMu sync.Mutex
	mu      sync.Mutex
	buf     []byte
	readAt  time.Time
	writeAt time.Time
	closed  bool
}

func newRelayConn(conn *websocket.Conn) *relayConn {
	return &relayConn{conn: conn}
}

func (c *relayConn) Read(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	for len(c.buf) == 0 {
		ctx, cancel := c.deadlineContext(true)
		messageType, data, err := c.conn.Read(ctx)
		cancel()
		if err != nil {
			return 0, relayReadError(err)
		}
		if messageType != websocket.MessageBinary {
			continue
		}
		c.buf = data
	}
	n := copy(buffer, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *relayConn) Write(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	total := 0
	for len(buffer) > 0 {
		chunk := len(buffer)
		if chunk > peerproto.MaxRelayFrame {
			chunk = peerproto.MaxRelayFrame
		}
		ctx, cancel := c.deadlineContext(false)
		err := c.conn.Write(ctx, websocket.MessageBinary, buffer[:chunk])
		cancel()
		if err != nil {
			return total, err
		}
		total += chunk
		buffer = buffer[chunk:]
	}
	return total, nil
}

func (c *relayConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	err := c.conn.Close(websocket.StatusNormalClosure, "")
	if err != nil {
		_ = c.conn.CloseNow()
		return err
	}
	return nil
}

func (c *relayConn) LocalAddr() net.Addr  { return relayAddr{} }
func (c *relayConn) RemoteAddr() net.Addr { return relayAddr{} }

func (c *relayConn) SetDeadline(deadline time.Time) error {
	c.mu.Lock()
	c.readAt = deadline
	c.writeAt = deadline
	c.mu.Unlock()
	return nil
}

func (c *relayConn) SetReadDeadline(deadline time.Time) error {
	c.mu.Lock()
	c.readAt = deadline
	c.mu.Unlock()
	return nil
}

func (c *relayConn) SetWriteDeadline(deadline time.Time) error {
	c.mu.Lock()
	c.writeAt = deadline
	c.mu.Unlock()
	return nil
}

func (c *relayConn) deadlineContext(read bool) (context.Context, context.CancelFunc) {
	c.mu.Lock()
	deadline := c.writeAt
	if read {
		deadline = c.readAt
	}
	c.mu.Unlock()
	if deadline.IsZero() {
		return context.WithCancel(context.Background())
	}
	return context.WithDeadline(context.Background(), deadline)
}

func relayReadError(err error) error {
	switch websocket.CloseStatus(err) {
	case websocket.StatusNormalClosure, websocket.StatusGoingAway:
		return io.EOF
	}
	return err
}

type relayAddr struct{}

func (relayAddr) Network() string { return "websocket" }
func (relayAddr) String() string  { return "peer-relay" }
