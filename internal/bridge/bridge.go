package bridge

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/websocket"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// Boundary constants for a bridge session.
const (
	// AttachTimeout is the grace period before attachment.
	AttachTimeout = 10 * time.Second
	// MaxMessage is the largest WebSocket message allowed before attachment.
	MaxMessage = 64 * 1024
	// MaxFrame is the frame limit after attachment: connection ID plus maximum payload.
	MaxFrame = protocol.ConnIDSize + protocol.MaxPayloadSize
	// MaxRoutes is the local limit on routes a bridge may declare.
	MaxRoutes = 128
	// WriteTimeout is the write deadline for one frame.
	WriteTimeout = 30 * time.Second
	// Stall is how long a public connection may stop draining before it counts as stuck.
	Stall = 5 * time.Second
	// KeepAliveCheck is the heartbeat check interval while waiting for budget.
	KeepAliveCheck = time.Second
	Progress       = 64 * 1024
)

// Budget and queue constants. Budgets are created in internal/service, where Bridge
// and ChannelHandle live, so service remains the single source of truth; this package
// exposes aliases.
const (
	// ChannelBudget is the limit on data waiting for a visitor on one public connection.
	ChannelBudget = service.ChannelBudget
	// BridgeBudget is the limit on data waiting for visitors on one bridge.
	BridgeBudget = service.BridgeBudget
	// OutboundBudget is the limit on data waiting for the client socket on one bridge.
	OutboundBudget = service.OutboundBudget
	// OutboundQueue is the length of the message queue feeding the bridge WebSocket writer.
	OutboundQueue = service.OutboundQueue
)

// Ticks returns monotonic milliseconds from the same source as service.Ticks.
func Ticks() uint64 {
	return service.Ticks()
}

type Runner struct{}

// followupTask is the bookkeeping task started by attach. read stores it and Run
// waits for it during cleanup.
type followupTask struct {
	done <-chan struct{}
}

// Run registers the bridge, runs the read loop, performs bookkeeping, and cleans up.
func (Runner) Run(ctx context.Context, svc *service.Service, id string, conn net.Conn, client service.ClientInfo) {
	tx := make(chan service.Outbound, OutboundQueue)
	bridge, err := svc.RegisterBridge(ctx, id, tx, client)
	if err != nil {
		slog.Default().Warn("registering a bridge failed", "tunnel", id, "error", err)
		return
	}
	if bridge == nil {
		return
	}
	reader := websocket.NewReader(conn, MaxMessage)
	writer := websocket.NewWriter(conn)
	written := make(chan struct{})
	go func() {
		defer close(written)
		write(conn, writer, tx, bridge)
	}()
	var followup followupTask
	code, clean := runRead(ctx, svc, id, bridge, reader, &followup)
	if err := svc.BridgeClosed(ctx, id, bridge, code, clean); err != nil {
		slog.Default().Warn("closing a bridge failed", "tunnel", id, "error", err)
	}
	bridge.CloseTx()
	select {
	case <-written:
	case <-time.After(time.Second):
		bridge.Cancel()
	}
	if followup.done != nil {
		<-followup.done
	}
}

func runRead(ctx context.Context, svc *service.Service, id string, bridge *service.Bridge, reader *websocket.Reader, wait *followupTask) (code uint16, clean bool) {
	defer func() {
		if recovered := recover(); recovered != nil {
			slog.Default().Error("bridge reader panicked", "tunnel", id, "panic", recovered)
			bridge.Close(1011, "internal error")
			code, clean = 1011, false
		}
	}()
	return read(ctx, svc, id, bridge, reader, wait)
}

// read returns the close code for bookkeeping and whether the close was clean.
func read(ctx context.Context, svc *service.Service, id string, bridge *service.Bridge, reader *websocket.Reader, wait *followupTask) (uint16, bool) {
	reader.SetMaxMessage(MaxMessage)
	attachDeadline := time.Now().Add(AttachTimeout)
	attached := false
	attachExpired := false

	readCtx, stopRead := context.WithCancel(ctx)
	defer stopRead()
	go func() {
		select {
		case <-bridge.Done:
			stopRead()
		case <-readCtx.Done():
		}
	}()

	for {
		next := readCtx
		var stopNext context.CancelFunc
		if !attached && !attachExpired {
			remaining := time.Until(attachDeadline)
			if remaining <= 0 {
				attachExpired = true
				bridge.Close(1008, "attach timeout")
				continue
			}
			next, stopNext = context.WithTimeout(readCtx, remaining)
		}
		message, ok, err := reader.Next(next)
		if stopNext != nil {
			stopNext()
		}
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) && !attached && !attachExpired {
				attachExpired = true
				bridge.Close(1008, "attach timeout")
				continue
			}
			var tooLarge *websocket.TooLargeError
			if errors.As(err, &tooLarge) {
				slog.Default().Debug("bridge message too large", "tunnel", id, "what", tooLarge.What)
				bridge.Close(1009, "message too big")
				reader.Discard(context.Background(), time.Second)
				return 1009, false
			}
			if errors.Is(err, context.Canceled) {
				return serverClose(bridge), false
			}
			slog.Default().Debug("bridge read failed", "tunnel", id, "error", err)
			return 1006, false
		}
		if !ok {
			return serverClose(bridge), false
		}
		if message.Kind == websocket.KindClose {
			return message.Code, true
		}
		if bridge.IsClosing() {
			continue
		}
		if message.Kind == websocket.KindPing {
			bridge.TrySend(service.Outbound{Kind: service.OutboundPong, Binary: message.Data})
			continue
		}
		bridge.Touch(svc.Now())
		switch message.Kind {
		case websocket.KindBinary:
			if !attached {
				bridge.Close(1008, "attach required")
				continue
			}
			data(ctx, bridge, message.Data)
		case websocket.KindText:
			control, valid := decodeControl(message.Text)
			if !valid {
				bridge.Close(1008, "invalid control")
				continue
			}
			if !attached {
				var done <-chan struct{}
				attached, done = attach(ctx, svc, id, bridge, control)
				wait.done = done
				if attached {
					reader.SetMaxMessage(MaxFrame)
				}
				continue
			}
			handleControl(svc, id, bridge, control)
		}
	}
}

// data forwards one binary frame to the visitor.
func data(ctx context.Context, bridge *service.Bridge, frame []byte) {
	if len(frame) < protocol.ConnIDSize {
		return
	}
	conn := binary.BigEndian.Uint32(frame[:protocol.ConnIDSize])
	channel := bridge.Channel(conn)
	if channel == nil {
		return
	}
	payload := frame[protocol.ConnIDSize:]
	channel.BytesOut.Add(uint64(len(payload)))
	held, ok := holdInbound(ctx, bridge, conn, channel, uint64(len(payload)))
	if !ok {
		return
	}
	channel.Inbound.Send(service.Inbound{Kind: service.InboundData, Data: payload, Held: held})
}

// write sends frames one at a time, ends the session on error, and cleans up when
// the queue closes.
func write(conn net.Conn, writer *websocket.Writer, tx <-chan service.Outbound, bridge *service.Bridge) {
	for {
		var message service.Outbound
		var ok bool
		select {
		case message, ok = <-tx:
		case <-bridge.Done:
			ok = false
		}
		if !ok {
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_ = writer.Close(nil)
			_ = writer.Shutdown()
			return
		}
		last := message.Kind == service.OutboundClose
		_ = conn.SetWriteDeadline(time.Now().Add(WriteTimeout))
		err := writeOne(writer, message)
		if message.Held != nil {
			message.Held.Release()
		}
		if err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				slog.Default().Warn("bridge write timed out")
			} else {
				slog.Default().Debug("bridge write failed", "error", err)
			}
			bridge.Cancel()
			return
		}
		if last {
			return
		}
		bridge.SentAt.Store(Ticks())
	}
}

// writeOne writes one outbound message as a frame.
func writeOne(writer *websocket.Writer, message service.Outbound) error {
	switch message.Kind {
	case service.OutboundText:
		return writer.Text(message.Text)
	case service.OutboundBinary, service.OutboundData:
		return writer.Binary(message.Binary)
	case service.OutboundPong:
		return writer.Pong(message.Binary)
	case service.OutboundClose:
		return writer.Close(&websocket.CloseFrame{Code: message.Code, Reason: message.Reason})
	}
	return nil
}

// send blocks while delivering a control message.
func send(bridge *service.Bridge, message service.Outbound) {
	bridge.Send(message)
}

// serverClose returns the close code the server sent, or 1006 when none was sent.
func serverClose(bridge *service.Bridge) uint16 {
	if close := bridge.Snapshot().ServerClose; close != nil {
		return *close
	}
	return 1006
}
