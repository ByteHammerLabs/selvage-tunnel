package peer

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	mathrand "math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

// relayConn adapts the paired byte-relay WebSocket to net.Conn so that
// internal/p2p can run TLS over it. The server only forwards binary frames; a
// text frame is ignored, and a normal close is reported as io.EOF.
const (
	privateCellSize      = peerproto.MaxRelayFrame
	privateCellNonce     = 12
	privateCellTag       = 16
	privateCellPlaintext = privateCellSize - privateCellNonce - privateCellTag
	privateCellHeader    = 4
	privateCellPayload   = privateCellPlaintext - privateCellHeader
	privateCoverPeriod   = 5 * time.Second
	privateJitterMax     = 5 * time.Millisecond
)

const privateCellAAD = "p2p.private.cell.v2"

func privateCellKey(signalKey [32]byte, label string) [32]byte {
	base := hmac.New(sha256.New, signalKey[:])
	base.Write([]byte(privateCellAAD))
	key := hmac.New(sha256.New, base.Sum(nil))
	key.Write([]byte(label))
	var out [32]byte
	copy(out[:], key.Sum(nil))
	return out
}

// privateCellKeys derives per-direction keys shared by both peers.
func privateCellKeys(signalKey [32]byte, creator bool) (send, recv [32]byte) {
	if creator {
		return privateCellKey(signalKey, "creator-send"), privateCellKey(signalKey, "joiner-send")
	}
	return privateCellKey(signalKey, "joiner-send"), privateCellKey(signalKey, "creator-send")
}

type relayConn struct {
	conn      *websocket.Conn
	private   bool
	sendKey   [32]byte
	recvKey   [32]byte
	lastWrite atomic.Int64
	cover     chan struct{}
	coverOnce sync.Once

	writeMu sync.Mutex
	mu      sync.Mutex
	buf     []byte
	readAt  time.Time
	writeAt time.Time
	closed  bool
}

func newRelayConn(conn *websocket.Conn, private bool, sendKey, recvKey [32]byte) *relayConn {
	relay := &relayConn{conn: conn, private: private, sendKey: sendKey, recvKey: recvKey}
	if private {
		relay.cover = make(chan struct{})
		go relay.coverLoop()
	}
	return relay
}

func (c *relayConn) coverDue(now time.Time) bool {
	return now.Sub(time.Unix(0, c.lastWrite.Load())) >= privateCoverPeriod
}

func (c *relayConn) coverLoop() {
	ticker := time.NewTicker(privateCoverPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if !c.coverDue(time.Now()) {
				continue
			}
			if err := c.writeCell(nil); err != nil {
				return
			}
		case <-c.cover:
			return
		}
	}
}

func encodePrivateCell(payload []byte, key [32]byte) ([]byte, error) {
	if len(payload) > privateCellPayload {
		return nil, errors.New("peer: private relay cell payload is too large")
	}
	plaintext := make([]byte, privateCellPlaintext)
	binary.BigEndian.PutUint32(plaintext[:privateCellHeader], uint32(len(payload)))
	copy(plaintext[privateCellHeader:], payload)
	if _, err := cryptorand.Read(plaintext[privateCellHeader+len(payload):]); err != nil {
		return nil, err
	}
	nonce := make([]byte, privateCellNonce)
	if _, err := cryptorand.Read(nonce); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, plaintext, []byte(privateCellAAD))
	frame := make([]byte, 0, privateCellSize)
	frame = append(frame, nonce...)
	frame = append(frame, sealed...)
	if len(frame) != privateCellSize {
		return nil, errors.New("peer: invalid private relay cell size")
	}
	return frame, nil
}

func decodePrivateCell(frame []byte, key [32]byte) ([]byte, error) {
	if len(frame) != privateCellSize {
		return nil, errors.New("peer: invalid private relay cell size")
	}
	nonce := frame[:privateCellNonce]
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, frame[privateCellNonce:], []byte(privateCellAAD))
	if err != nil {
		return nil, errors.New("peer: private relay cell authentication failed")
	}
	length := binary.BigEndian.Uint32(plaintext[:privateCellHeader])
	if length > privateCellPayload {
		return nil, errors.New("peer: invalid private relay cell length")
	}
	return plaintext[privateCellHeader : privateCellHeader+int(length)], nil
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
			payload, err := decodePrivateCell(data, c.recvKey)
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
	frame, err := encodePrivateCell(payload, c.sendKey)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	ctx, cancel := c.deadlineContext(false)
	err = c.conn.Write(ctx, websocket.MessageBinary, frame)
	cancel()
	if err == nil {
		c.lastWrite.Store(time.Now().UnixNano())
	}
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
