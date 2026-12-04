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

// HoldOutbound 从桥接出站预算和机器缓冲里占下 n 字节，对齐上游 hold_outbound。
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

// holdInbound 为客户端来的数据占下公共连接、桥接和机器三层预算，对齐上游 hold_inbound。
// 超预算时先等访客取走数据，最多等 Stall：然后重置这条桥接上一直取不走数据的连接，
// 这一条仍放不下也重置。返回 false 表示这条数据丢弃、连接已被重置。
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
			// 等待被放弃（卡住或桥接结束），把占到的预算还回去。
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
			// 别人还回来的空间可能放得下；否则这个访客不值得再等。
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

// tryHoldInbound 一次占下三层预算，占不全就立刻还回去。
func tryHoldInbound(bridge *service.Bridge, channel *service.ChannelHandle, n uint64, empty bool) (*service.Held, bool) {
	held, ok := service.NewHeld(channel.Budget, bridge.InboundBudget, bridge.Buffer, n, &channel.DrainedAt)
	if !ok {
		return nil, false
	}
	if empty {
		// 这条连接从这一刻开始等访客取数据。
		channel.DrainedAt.Store(Ticks())
	}
	return held, true
}

// acquireInbound 阻塞占下三层预算，中途放弃时把占到的还回去。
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

// keepAlive 在等待访客期间给客户端发心跳：它的 pong 排在数据后面，不发它会以为桥接死了。
func keepAlive(bridge *service.Bridge) {
	now := Ticks()
	if now < bridge.SentAt.Load() || now-bridge.SentAt.Load() < protocol.HeartbeatMS {
		return
	}
	bridge.SentAt.Store(now)
	bridge.TrySend(ServerControl{Kind: ControlPing, TimeSent: PingTime(uint64(time.Now().UnixMilli()))}.ControlMessage())
}

// resetStalled 重置每条有数据在等、访客却 Stall 期间一点没取的连接，对齐上游 reset_stalled。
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

// reset 重置一条访客跟不上的连接：摘掉它，告诉客户端，别让它占着内存和桥接。
func reset(bridge *service.Bridge, conn uint32, channel *service.ChannelHandle) {
	countBackpressure("reset")
	bridge.TakeChannel(conn)
	channel.Finish.Finish(service.OutcomeBackpressure, true)
	send(bridge, ServerControl{Kind: ControlReset, Conn: conn, Code: "client_io_error"}.ControlMessage())
}
