package peerroom

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/websocket"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

type outboundKind uint8

const (
	outText outboundKind = iota
	outBinary
	outPong
	outClose
	outError
)

type outbound struct {
	kind   outboundKind
	text   string
	data   []byte
	code   uint16
	reason string
}

type peer struct {
	id             string
	role           string
	transports     []string
	private        bool
	privateVersion int
	conn           net.Conn
	reader         *websocket.Reader
	writer         *websocket.Writer
	room           *room
	send           chan outbound
	done           chan struct{}
	ctx            context.Context
	cancel         context.CancelFunc
	gone           atomic.Bool
	closing        atomic.Bool
	closeOnce      sync.Once
}

func newPeer(conn net.Conn, reader *websocket.Reader, writer *websocket.Writer, role string, transports []string, private bool, privateVersion int, queue int) (*peer, error) {
	id, err := peerproto.NewPeerID()
	if err != nil {
		return nil, err
	}
	if queue <= 0 {
		queue = 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &peer{
		id:             id,
		role:           role,
		transports:     append([]string(nil), transports...),
		private:        private,
		privateVersion: privateVersion,
		conn:           conn,
		reader:         reader,
		writer:         writer,
		send:           make(chan outbound, queue),
		done:           make(chan struct{}),
		ctx:            ctx,
		cancel:         cancel,
	}, nil
}

func (p *peer) enqueue(message outbound) bool {
	select {
	case p.send <- message:
		return true
	default:
		return false
	}
}

func (p *peer) close(message outbound) {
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
	if !p.enqueue(message) {
		p.forceClose()
		return
	}
	p.cancel()
}

func (p *peer) forceClose() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		p.closing.Store(true)
		close(p.done)
		p.cancel()
		_ = p.conn.Close()
	})
}

func (p *peer) writeLoop() {
	defer func() { _ = p.conn.Close() }()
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

func (p *peer) write(message outbound) error {
	_ = p.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	switch message.kind {
	case outText:
		return p.writer.Text(message.text)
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

func (p *peer) readLoop() {
	defer func() {
		p.gone.Store(true)
		p.cancel()
		if !p.closing.Load() {
			p.forceClose()
		}
		p.room.signalingGone()
	}()
	for {
		message, ok, err := p.reader.Next(p.ctx)
		if err != nil {
			var tooLarge *websocket.TooLargeError
			if errors.As(err, &tooLarge) {
				p.room.closeWithError(peerproto.CodeInvalidMessage, "message too large", 1009, "message too big")
			}
			// A plain read error/EOF is a signaling disconnect: the defer
			// signalingGone decides whether the room (and any relay) survives.
			return
		}
		if !ok {
			return
		}
		switch message.Kind {
		case websocket.KindPing:
			if !p.enqueue(outbound{kind: outPong, data: message.Data}) {
				p.room.close(1011, "signaling queue is full")
				return
			}
		case websocket.KindClose:
			// WebSocket close is signaling detach, not the application close
			// message; signalingGone keeps an active relay room alive.
			return
		case websocket.KindText:
			var envelope peerproto.Envelope
			if err := json.Unmarshal([]byte(message.Text), &envelope); err != nil {
				p.room.closeWithError(peerproto.CodeInvalidMessage, "invalid message", 1008, "invalid message")
				return
			}
			switch envelope.Type {
			case peerproto.TypeOffer, peerproto.TypeAnswer, peerproto.TypeReady, peerproto.TypePath:
				p.room.forward(p, message.Text)
			case peerproto.TypeClose:
				var closeMessage peerproto.Close
				_ = json.Unmarshal([]byte(message.Text), &closeMessage)
				p.room.forward(p, message.Text)
				p.room.close(1000, closeMessage.Reason)
				return
			default:
				// Unknown types are additive and ignored (docs/P2P.md §2).
			}
		case websocket.KindBinary:
			p.room.closeWithError(peerproto.CodeInvalidMessage, "unexpected binary frame", 1008, "unexpected binary frame")
			return
		}
	}
}
