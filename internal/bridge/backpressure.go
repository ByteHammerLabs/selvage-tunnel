package bridge

import (
	"context"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

func countBackpressure(outcome string) {
	metrics.BridgeBackpressure(outcome)
}

// HoldOutbound reserves n bytes from the bridge outbound budget and the machine buffer.
func HoldOutbound(ctx context.Context, bridge *service.Bridge, n uint64) (*service.Held, bool) {
	if !bridge.OutboundBudget.Acquire(ctx, n) {
		return nil, false
	}
	if !bridge.Buffer.Acquire(ctx, n) {
		bridge.OutboundBudget.Release(n)
		return nil, false
	}
	return service.HeldFrom(bridge.OutboundBudget, nil, bridge.Buffer, n, nil), true
}

// holdInbound reserves three layers of budget for client data: the public connection,
// the bridge, and the machine. When over budget it first waits for the visitor to take
// data, up to Stall, then resets connections on this bridge that have stopped draining;
// if this connection still does not fit it is reset too. A false result means the data
// was dropped and the connection was reset.
func holdInbound(ctx context.Context, bridge *service.Bridge, conn uint32, channel *service.ChannelHandle, n uint64) (*service.Held, bool) {
	empty := channel.Budget.Used() == 0
	if held, ok := tryHoldInbound(bridge, channel, n, empty); ok {
		return held, true
	}
	if empty {
		channel.DrainedAt.Store(Ticks())
	}
	waitCtx, stopWait := context.WithCancel(ctx)
	defer stopWait()
	acquired := make(chan *service.Held)
	go func() {
		held, ok := acquireInbound(waitCtx, bridge, channel, n)
		if !ok {
			return
		}
		select {
		case acquired <- held:
		case <-waitCtx.Done():
			// The wait was abandoned (stall or bridge closed), so release the reserved budget.
			held.Release()
		}
	}()
	stall := time.NewTimer(Stall)
	defer stall.Stop()
	keepalive := time.NewTicker(KeepAliveCheck)
	defer keepalive.Stop()
	for {
		select {
		case held := <-acquired:
			return held, true
		case <-stall.C:
			countBackpressure("stall")
			resetStalled(bridge)
			if bridge.Channel(conn) == nil {
				return nil, false
			}
			// Space returned by others may now be enough; otherwise this visitor is not worth waiting for.
			if held, ok := tryHoldInbound(bridge, channel, n, empty); ok {
				return held, true
			}
			reset(bridge, conn, channel)
			return nil, false
		case <-keepalive.C:
			keepAlive(bridge)
		case <-bridge.Done:
			return nil, false
		}
	}
}

// tryHoldInbound reserves all three layers at once and releases them immediately if
// any layer is unavailable.
func tryHoldInbound(bridge *service.Bridge, channel *service.ChannelHandle, n uint64, empty bool) (*service.Held, bool) {
	held, ok := service.NewHeld(channel.Budget, bridge.InboundBudget, bridge.Buffer, n, &channel.DrainedAt)
	if !ok {
		return nil, false
	}
	if empty {
		// This connection starts waiting for the visitor to take data now.
		channel.DrainedAt.Store(Ticks())
	}
	return held, true
}

// acquireInbound blocks while reserving all three layers and releases partial
// reservations when it gives up.
func acquireInbound(ctx context.Context, bridge *service.Bridge, channel *service.ChannelHandle, n uint64) (*service.Held, bool) {
	if !channel.Budget.Acquire(ctx, n) {
		return nil, false
	}
	if !bridge.InboundBudget.Acquire(ctx, n) {
		channel.Budget.Release(n)
		return nil, false
	}
	if !bridge.Buffer.Acquire(ctx, n) {
		bridge.InboundBudget.Release(n)
		channel.Budget.Release(n)
		return nil, false
	}
	return service.HeldFrom(channel.Budget, bridge.InboundBudget, bridge.Buffer, n, &channel.DrainedAt), true
}

// keepAlive sends heartbeats to the client while waiting for the visitor. Its pong is
// queued behind data, and without it the client may think the bridge is dead.
func keepAlive(bridge *service.Bridge) {
	now := Ticks()
	if now < bridge.SentAt.Load() || now-bridge.SentAt.Load() < protocol.HeartbeatMS {
		return
	}
	bridge.SentAt.Store(now)
	bridge.TrySend(ServerControl{Kind: ControlPing, TimeSent: PingTime(uint64(time.Now().UnixMilli()))}.ControlMessage())
}

// resetStalled resets every connection that has data waiting but took nothing during
// the stall window.
func resetStalled(bridge *service.Bridge) {
	now := Ticks()
	stall := uint64(Stall.Milliseconds())
	type stalled struct {
		conn    uint32
		channel *service.ChannelHandle
	}
	var list []stalled
	for conn, channel := range bridge.Channels() {
		if channel.Budget.Used() == 0 {
			continue
		}
		drained := channel.DrainedAt.Load()
		if now < drained || now-drained < stall {
			continue
		}
		list = append(list, stalled{conn: conn, channel: channel})
	}
	for _, entry := range list {
		reset(bridge, entry.conn, entry.channel)
	}
}

// reset removes a connection the visitor cannot keep up with, tells the client, and
// frees its memory and bridge slot.
func reset(bridge *service.Bridge, conn uint32, channel *service.ChannelHandle) {
	countBackpressure("reset")
	bridge.TakeChannel(conn)
	channel.Finish.Finish(service.OutcomeBackpressure, true)
	send(bridge, ServerControl{Kind: ControlReset, Conn: conn, Code: "client_io_error"}.ControlMessage())
}
