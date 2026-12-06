package peer

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	mathrand "math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/coder/websocket"

	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

// relayConn adapts the paired byte-relay WebSocket to net.Conn so that
// internal/p2p can run TLS over it. The server only forwards binary frames; a
// text frame is ignored, and a normal close is reported as io.EOF.
const (
	privateCellSize    = peerproto.MaxRelayFrame
	privateCellHeader  = 4
	privateCellPayload = privateCellSize - privateCellHeader
	privateCoverPeriod = 5 * time.Second
	privateJitterMax   = 5 * time.Millisecond
)

type relayConn struct {
	conn      *websocket.Conn
	private   bool
	cover     chan struct{}
	coverOnce sync.Once

	writeMu sync.Mutex
	mu      sync.Mutex
	buf     []byte
	readAt  time.Time
	writeAt time.Time
	closed  bool
}

func newRelayConn(conn *websocket.Conn, private bool) *relayConn {
	relay := &relayConn{conn: conn, private: private}
	if private {
		relay.cover = make(chan struct{})
		go relay.coverLoop()
	}
	return relay
}

func (c *relayConn) coverLoop() {
	ticker := time.NewTicker(privateCoverPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if err := c.writeCell(nil); err != nil {
				return
			}
		case <-c.cover:
			return
		}
	}
}

func encodePrivateCell(payload []byte) ([]byte, error) {
	if len(payload) > privateCellPayload {
		return nil, errors.New("peer: private relay cell payload is too large")
	}
	frame := make([]byte, privateCellSize)
	binary.BigEndian.PutUint32(frame[:privateCellHeader], uint32(len(payload)))
	copy(frame[privateCellHeader:], payload)
	if _, err := cryptorand.Read(frame[privateCellHeader+len(payload):]); err != nil {
		return nil, err
	}
	return frame, nil
}

func decodePrivateCell(frame []byte) ([]byte, error) {
	if len(frame) != privateCellSize {
		return nil, errors.New("peer: invalid private relay cell size")
	}
	length := binary.BigEndian.Uint32(frame[:privateCellHeader])
	if length > privateCellPayload {
		return nil, errors.New("peer: invalid private relay cell length")
	}
	return frame[privateCellHeader : privateCellHeader+int(length)], nil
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
		if c.private {
			payload, err := decodePrivateCell(data)
			if err != nil {
				return 0, err
			}
			if len(payload) == 0 {
				continue
			}
			data = payload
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
	total := 0
	for len(buffer) > 0 {
		chunk := len(buffer)
		if c.private {
			if chunk > privateCellPayload {
				chunk = privateCellPayload
			}
			if err := c.writeCell(buffer[:chunk]); err != nil {
				return total, err
			}
		} else {
			if chunk > peerproto.MaxRelayFrame {
				chunk = peerproto.MaxRelayFrame
			}
			c.writeMu.Lock()
			ctx, cancel := c.deadlineContext(false)
			err := c.conn.Write(ctx, websocket.MessageBinary, buffer[:chunk])
			cancel()
			c.writeMu.Unlock()
			if err != nil {
				return total, err
			}
		}
		total += chunk
		buffer = buffer[chunk:]
		if c.private && privateJitterMax > 0 {
			time.Sleep(time.Duration(mathrand.Int64N(int64(privateJitterMax))))
		}
	}
	return total, nil
}

// writeCell sends one fixed-size private relay cell.
func (c *relayConn) writeCell(payload []byte) error {
	frame, err := encodePrivateCell(payload)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	ctx, cancel := c.deadlineContext(false)
	err = c.conn.Write(ctx, websocket.MessageBinary, frame)
	cancel()
	return err
}

func (c *relayConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	if c.cover != nil {
		c.coverOnce.Do(func() { close(c.cover) })
	}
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
