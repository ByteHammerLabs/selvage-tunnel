package peerroom

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/websocket"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

type relayPeer struct {
	conn    net.Conn
	reader  *websocket.Reader
	writer  *websocket.Writer
	room    *room
	send    chan outbound
	done    chan struct{}
	ready   chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	other   atomic.Pointer[relayPeer]
	gone    atomic.Bool
	closing atomic.Bool
	once    sync.Once
}

func newRelayPeer(conn net.Conn, maxFrame, queue int) (*relayPeer, error) {
	if queue <= 0 {
		queue = 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &relayPeer{
		conn:   conn,
		reader: websocket.NewReader(conn, maxFrame),
		writer: websocket.NewWriter(conn),
		send:   make(chan outbound, queue),
		done:   make(chan struct{}),
		ready:  make(chan struct{}),
		ctx:    ctx,
		cancel: cancel,
	}, nil
}

// enqueueBlocking applies backpressure to the relay reader when the paired
// peer is slower than the sender. A relay is a byte stream: a full queue is a
// transient condition, not a reason to abort a multi-megabyte transfer.
func (p *relayPeer) enqueueBlocking(message outbound, ctx context.Context) bool {
	select {
	case p.send <- message:
		return true
	case <-p.done:
		return false
	case <-ctx.Done():
		return false
	}
}

// enqueueWait bounds a close/drain wait so a stuck peer cannot hold the room
// forever. The close frame is queued after pending data and ACK frames.
func (p *relayPeer) enqueueWait(message outbound, timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case p.send <- message:
		return true
	case <-p.done:
		return false
	case <-timer.C:
		return false
	}
}

func (p *relayPeer) close(message outbound) {
	if p == nil {
		return
	}
	if p.closing.Swap(true) {
		return
	}
	if p.gone.Load() {
		p.forceClose()
		return
	}
	if !p.enqueueWait(message, 2*time.Second) {
		p.forceClose()
		return
	}
	p.cancel()
}

func (p *relayPeer) forceClose() {
	if p == nil {
		return
	}
	p.once.Do(func() {
		p.closing.Store(true)
		close(p.done)
		p.cancel()
		_ = p.conn.Close()
	})
}

func (p *relayPeer) writeLoop() {
	defer func() {
		_ = p.conn.Close()
		if !p.closing.Load() {
			p.forceClose()
			if p.room != nil {
				p.room.close(1001, "relay write failed")
			}
		}
	}()
	for {
		select {
		case message := <-p.send:
			if err := p.write(message); err != nil {
				return
			}
			if message.kind == outClose || message.kind == outError {
				return
			}
		case <-p.done:
			return
		}
	}
}

func (p *relayPeer) write(message outbound) error {
	_ = p.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	switch message.kind {
	case outBinary:
		return p.writer.Binary(message.data)
	case outPong:
		return p.writer.Pong(message.data)
	case outError:
		if message.text != "" {
			if err := p.writer.Text(message.text); err != nil {
				return err
			}
		}
		return p.writer.Close(&websocket.CloseFrame{Code: message.code, Reason: message.reason})
	case outClose:
		return p.writer.Close(&websocket.CloseFrame{Code: message.code, Reason: message.reason})
	default:
		return nil
	}
}

func (p *relayPeer) start() {
	close(p.ready)
}

func (p *relayPeer) readLoop() {
	defer func() {
		p.gone.Store(true)
		p.cancel()
		if !p.closing.Load() {
			p.forceClose()
		}
		p.room.relayGone()
	}()
	// Do not read before both relay slots are attached. The first TLS
	// ClientHello can arrive before the second client's relay WebSocket is
	// registered; reading it early would drop the frame (other == nil) and
	// stall the handshake until the direct budget expires.
	select {
	case <-p.ready:
	case <-p.ctx.Done():
		return
	}
	for {
		message, ok, err := p.reader.Next(p.ctx)
		if err != nil {
			var tooLarge *websocket.TooLargeError
			if errors.As(err, &tooLarge) {
				p.room.closeWithError(peerproto.CodeInvalidMessage, "relay frame too large", 1009, "frame too big")
			} else {
				p.room.close(1001, "relay disconnected")
			}
			return
		}
		if !ok {
			p.room.close(1001, "relay disconnected")
			return
		}
		switch message.Kind {
		case websocket.KindBinary:
			other := p.other.Load()
			if other == nil || other.gone.Load() || other.closing.Load() {
				continue
			}
			data := append([]byte(nil), message.Data...)
			if !other.enqueueBlocking(outbound{kind: outBinary, data: data}, p.ctx) {
				return
			}
		case websocket.KindPing:
			if !p.enqueueBlocking(outbound{kind: outPong, data: message.Data}, p.ctx) {
				return
			}
		case websocket.KindClose:
			p.room.close(message.Code, "relay closed")
			return
		case websocket.KindText:
			// Text frames are not part of the byte relay; ignore them.
		}
	}
}
