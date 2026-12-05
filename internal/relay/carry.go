package relay

import (
	"context"
	"errors"
	"io"
	stdnet "net"
	"sync/atomic"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/bridge"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
)

// readResult is one read. The main loop reuses the backing array, so the whole
// buffer is returned with it.
type readResult struct {
	buffer []byte
	read   int
	err    error
}

// upload moves visitor bytes to the tunnel client and adds the bytes read to total.
func upload(
	ctx context.Context,
	conn stdnet.Conn,
	link *service.Bridge,
	connID uint32,
	finish *service.Finish,
	abort <-chan struct{},
	activity *net.Activity,
	total *atomic.Uint64,
) {
	reads := make(chan readResult, 1)
	free := make(chan []byte, 1)
	free <- make([]byte, MaxPayload)
	waitCtx, stopWait := context.WithCancel(ctx)
	defer stopWait()
	go func() {
		select {
		case <-abort:
			stopWait()
		case <-waitCtx.Done():
		}
	}()
	go func() {
		buffer := <-free
		for {
			read, err := conn.Read(buffer)
			if read > 0 || errors.Is(err, io.EOF) {
				err = nil
			}
			select {
			case reads <- readResult{buffer: buffer, read: read, err: err}:
			case <-waitCtx.Done():
				return
			}
			if err != nil {
				return
			}
			select {
			case buffer = <-free:
			case <-waitCtx.Done():
				return
			}
		}
	}()
	for {
		var result readResult
		select {
		case <-abort:
			return
		case result = <-reads:
		}
		switch {
		case result.err != nil:
			link.TrySend(bridge.ServerControl{
				Kind: bridge.ControlReset,
				Conn: connID,
				Code: "client_io_error",
			}.ControlMessage())
			link.RemoveChannel(connID)
			finish.Finish(service.OutcomeClientError, true)
			return
		case result.read == 0:
			activity.HalfClose()
			link.Send(bridge.ServerControl{Kind: bridge.ControlEnd, Conn: connID}.ControlMessage())
			return
		default:
			payload := result.buffer[:result.read]
			total.Add(uint64(result.read))
			activity.Touch()
			// Waiting here when the bridge or machine budget is exhausted applies
			// backpressure to the visitor direction.
			held, ok := bridge.HoldOutbound(waitCtx, link, uint64(result.read))
			if !ok {
				select {
				case <-abort:
					// An abort interrupts the transfer and drops this copy without
					// recording a finish reason.
					return
				default:
				}
				finish.Finish(service.OutcomeBridgeDisconnected, true)
				return
			}
			if !link.Send(bridge.DataMessage(connID, payload, held)) {
				finish.Finish(service.OutcomeBridgeDisconnected, true)
				return
			}
			free <- result.buffer
		}
	}
}

// download writes tunnel client data to the visitor until the client ends its side.
func download(
	conn stdnet.Conn,
	inbound *service.InboundQueue,
	link *service.Bridge,
	connID uint32,
	finish *service.Finish,
	abort <-chan struct{},
	activity *net.Activity,
) {
	defer inbound.Discard()
	for {
		item, ok := inbound.Recv(abort)
		if !ok {
			// Both abort and a closed sender make Recv return false; only the
			// latter needs visitor cleanup.
			select {
			case <-abort:
				return
			default:
			}
			activity.HalfClose()
			shutdownWrite(conn)
			return
		}
		if item.Kind == service.InboundEnd {
			activity.HalfClose()
			shutdownWrite(conn)
			return
		}
		written := make(chan error, 1)
		go func() { written <- WriteWatched(conn, item.Data, item.Held.DrainedAt()) }()
		select {
		case err := <-written:
			// Release the budget only after the visitor socket accepts the data.
			item.Held.Release()
			if err != nil {
				link.RemoveChannel(connID)
				link.TrySend(bridge.ServerControl{
					Kind: bridge.ControlReset,
					Conn: connID,
					Code: "client_io_error",
				}.ControlMessage())
				finish.Finish(service.OutcomeClientError, true)
				return
			}
			activity.Touch()
		case <-abort:
			item.Held.Release()
			return
		}
	}
}
