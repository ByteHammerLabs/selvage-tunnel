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

// 桥接会话的边界常量，对齐上游 bridge.rs 的同名常量。
const (
	// AttachTimeout 是附着前的宽限期。
	AttachTimeout = 10 * time.Second
	// MaxMessage 是附着前允许的最大 WebSocket 消息。
	MaxMessage = 64 * 1024
	// MaxFrame 是附着后的帧上限：连接编号加最大负载。
	MaxFrame = protocol.ConnIDSize + protocol.MaxPayloadSize
	// MaxRoutes 是一条桥接可以声明的路由上限（本机部分）。
	MaxRoutes = 128
	// WriteTimeout 是单帧写超时。
	WriteTimeout = 30 * time.Second
	// Stall 是一条公共连接多久取不走数据算卡住。
	Stall = 5 * time.Second
	// KeepAliveCheck 是等待预算期间检查心跳的间隔。
	KeepAliveCheck = time.Second
	Progress       = 64 * 1024
)

// 预算与队列常量，对齐上游 bridge.rs 的同名常量（D93）。
// 预算由 internal/service 创建（Bridge / ChannelHandle 都在那里），
// 因此唯一来源留在 service；本包以别名暴露，保证符号与值都与上游逐一对应。
const (
	// ChannelBudget 是一条公共连接上等待访客的数据上限。
	ChannelBudget = service.ChannelBudget
	// BridgeBudget 是一条桥接上等待访客的数据上限。
	BridgeBudget = service.BridgeBudget
	// OutboundBudget 是一条桥接上等待客户端 socket 的数据上限。
	OutboundBudget = service.OutboundBudget
	// OutboundQueue 是写给桥接 WebSocket 写者的消息队列长度。
	OutboundQueue = service.OutboundQueue
)

// Ticks 返回单调毫秒，对齐上游 bridge::ticks；与 service.Ticks 同源（§5.1）。
func Ticks() uint64 {
	return service.Ticks()
}

type Runner struct{}

// followupTask 是 attach 的记账任务，read 设置它，Run 收尾时等它。
type followupTask struct {
	done <-chan struct{}
}

// Run 对齐上游 bridge::run：注册、读循环、记账、收尾。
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

// read 对齐上游 bridge::read：返回记账用的关闭码，以及是否干净关闭。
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

// data 把一条二进制帧转给访客，对齐上游 bridge::data。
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

// write 对齐上游 bridge::write：逐条写帧，出错结束会话，队列关闭时收尾。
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

// writeOne 把一条出站消息写成帧。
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

// send 阻塞投递控制消息，对齐上游 tx.send(...).await。
func send(bridge *service.Bridge, message service.Outbound) {
	bridge.Send(message)
}

// serverClose 返回服务器已发出的关闭码，没发过时为 1006。
func serverClose(bridge *service.Bridge) uint16 {
	if close := bridge.Snapshot().ServerClose; close != nil {
		return *close
	}
	return 1006
}
