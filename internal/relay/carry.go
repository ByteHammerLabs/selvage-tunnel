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

// readResult 是一次读取的结果；buffer 的底层数组会被主循环复用，因此要连同整块一起带回来。
type readResult struct {
	buffer []byte
	read   int
	err    error
}

// upload 把访客的字节搬给隧道客户端，读到的字节累加到 total，对齐上游 upload。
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
			// 桥接或本机的预算花光时在这里等，就是访客方向的背压。
			held, ok := bridge.HoldOutbound(waitCtx, link, uint64(result.read))
			if !ok {
				select {
				case <-abort:
					// 上游被 abort 打断时直接丢弃这次搬运，不记结束原因。
					return
				default:
				}
				finish.Finish(service.OutcomeBridgeDisconnected, true)
				return
			}
			link.Send(bridge.DataMessage(connID, payload, held))
			free <- result.buffer
		}
	}
}

// download 把隧道客户端的数据写给访客，直到客户端结束自己那一侧，对齐上游 download。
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
			// abort 与「发送端关闭」都让 Recv 返回 false：只有后者要收尾访客。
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
			// 访客 socket 收下之后才归还预算。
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
