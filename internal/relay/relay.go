// 公共 TCP 端口上读完可选 PROXY 头与 ClientHello 后，把未解密的原始字节双向搬过隧道桥接。
//
// 边界：连接去向与生命周期在本包；注册表、预算与记账在 internal/service；控制消息与数据帧在
// internal/bridge；Hello 与 PROXY 头解析在 internal/sni 与 internal/proxy_protocol。
package relay

import (
	"context"
	"errors"
	"log/slog"
	stdnet "net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/bridge"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/proxy_protocol"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/sni"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// 与上游同名的常量；CLIENT_HELLO_TIMEOUT 与 MAX_PAYLOAD 的取值逐字对齐。
const (
	// ClientHelloTimeout 是读完 PROXY 头与 ClientHello 的上限（上游 CLIENT_HELLO_TIMEOUT）。
	ClientHelloTimeout = 10 * time.Second
	// MaxPayload 是一条数据帧的最大负载（上游 MAX_PAYLOAD）。
	MaxPayload = protocol.MaxPayloadSize
	// UnsentLimit 是访客 socket 允许留在内核里未发送的字节上限（上游 UNSENT_LIMIT）。
	UnsentLimit uint32 = 128 * 1024
	// ForwardAccepted 是转发方在被转发的连接上收到的第一个字节（上游 FORWARD_ACCEPTED）。
	ForwardAccepted byte = '1'
	// ForwardRefused 是转发方在被转发的连接上收到的第一个字节（上游 FORWARD_REFUSED）。
	ForwardRefused byte = '0'
)

// Accepted 是一条公共连接的开端，在决定去向之前读出，对齐上游 Accepted。
type Accepted struct {
	Conn stdnet.Conn
	// Peer 是访客地址；要求 PROXY 头时来自头里的源地址。
	Peer stdnet.Addr
	// Initial 是 PROXY 头之后的全部字节，从 ClientHello 开始。
	Initial []byte
	SNI     string
	ALPN    string
}

// Forward 返回（可能已被替换的）Accepted 与「是否已转发出本机」：后者为真时上游返回 None。
type Cluster interface {
	Forward(ctx context.Context, accepted Accepted, tunnelID string, route string, timeouts net.Timeouts) (Accepted, bool)
}

// Origin 是一条隧道连接的来源，对齐上游 Origin 的两个变体（D95）。
type Origin struct {
	// Forwarded 表示这条连接由别的机器转发而来：先写 FORWARD_ACCEPTED，且不再转发。
	Forwarded bool
	// Cluster 只在公共端口上有值；单机为 nil，即上游 `Origin::Public { cluster: None }`。
	Cluster Cluster
}

// Accept 读完可选 PROXY 头与 ClientHello，对齐上游 accept。
func Accept(conn stdnet.Conn, peer stdnet.Addr, useProxyProtocol bool) (Accepted, error) {
	return AcceptWith(conn, peer, useProxyProtocol, make([]byte, 0, 4096))
}

// AcceptWith 同 Accept，buffer 里已经读到的字节会先用上，对齐上游 accept_with。
func AcceptWith(conn stdnet.Conn, peer stdnet.Addr, useProxyProtocol bool, buffer []byte) (Accepted, error) {
	if err := conn.SetReadDeadline(time.Now().Add(ClientHelloTimeout)); err != nil {
		return Accepted{}, err
	}
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	start := 0
	if useProxyProtocol {
	proxy:
		for {
			switch header := proxy_protocol.Parse(buffer); header.Kind {
			case proxy_protocol.HeaderComplete:
				if header.Source != nil {
					peer = header.Source
				}
				start = header.Length
				break proxy
			case proxy_protocol.HeaderInvalid:
				return Accepted{}, errors.New("invalid PROXY protocol header")
			default:
				if len(buffer) > 536 {
					return Accepted{}, errors.New("connection closed before the PROXY header")
				}
				read, err := readMore(conn, &buffer)
				if err != nil {
					return Accepted{}, err
				}
				if read == 0 {
					return Accepted{}, errors.New("connection closed before the PROXY header")
				}
			}
		}
	}
	var parser sni.HelloParser
	for {
		switch hello := parser.Parse(buffer[start:]); hello.Kind {
		case sni.HelloComplete:
			return Accepted{
				Conn:    conn,
				Peer:    peer,
				Initial: buffer[start:],
				SNI:     hello.ServerName,
				ALPN:    hello.ALPN,
			}, nil
		case sni.HelloInvalid:
			return Accepted{}, errors.New(hello.Reason)
		default:
			if len(buffer)-start >= sni.ClientHelloLimit {
				return Accepted{}, errors.New("ClientHello exceeded inspection limit")
			}
			read, err := readMore(conn, &buffer)
			if err != nil {
				return Accepted{}, err
			}
			if read == 0 {
				//nolint:staticcheck // 与上游 bail! 文案逐字一致
				return Accepted{}, errors.New("Connection closed before ClientHello")
			}
		}
	}
}

var errClientHelloTimeout = errors.New("ClientHello timeout")

// readMore 追加读一段到 buffer，对齐上游 read_buf：读到字节就算成功，读错误另行返回。
func readMore(conn stdnet.Conn, buffer *[]byte) (int, error) {
	chunk := make([]byte, 4096)
	read, err := conn.Read(chunk)
	if read > 0 {
		*buffer = append(*buffer, chunk[:read]...)
		return read, nil
	}
	if err != nil {
		return 0, readError(err)
	}
	return 0, nil
}

// readError 把读截止到期映射成上游的 ClientHello timeout，其它错误原样返回。
func readError(err error) error {
	var netErr stdnet.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return errClientHelloTimeout
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return errClientHelloTimeout
	}
	return err
}

// TunnelID 返回 `<id>.<domain>` 或 `<route>.<id>.<domain>` 里的 id，对齐上游 tunnel_id。
func TunnelID(hostname string, domain string) (string, bool) {
	labels, ok := hostLabels(hostname, domain)
	if !ok {
		return "", false
	}
	parts := strings.Split(labels, ".")
	if len(parts) > 2 {
		return "", false
	}
	id := parts[len(parts)-1]
	if id == "" {
		return "", false
	}
	return id, true
}

// RouteName 返回 `<id>.<domain>` 的 `@` 或 `<route>.<id>.<domain>` 里的 route，对齐上游 route_name。
func RouteName(hostname string, id string, domain string) (string, bool) {
	labels, ok := hostLabels(hostname, domain)
	if !ok {
		return "", false
	}
	if labels == id {
		return "@", true
	}
	if !strings.HasSuffix(labels, id) {
		return "", false
	}
	route := labels[:len(labels)-len(id)]
	if !strings.HasSuffix(route, ".") {
		return "", false
	}
	route = route[:len(route)-1]
	if route == "" || strings.Contains(route, ".") {
		return "", false
	}
	return route, true
}

// hostLabels 复刻上游 `strip_suffix(domain)?.strip_suffix('.')?`：先去掉域名，再去掉分隔点。
func hostLabels(hostname string, domain string) (string, bool) {
	if !strings.HasSuffix(hostname, domain) {
		return "", false
	}
	labels := hostname[:len(hostname)-len(domain)]
	if !strings.HasSuffix(labels, ".") {
		return "", false
	}
	return labels[:len(labels)-1], true
}

// RouteTunnel 把一条公共连接搬到它的桥接上，直到两个方向都结束或一侧中止，对齐上游 route_tunnel。
func RouteTunnel(ctx context.Context, svc *service.Service, accepted Accepted, origin Origin) error {
	started := svc.Now()
	id, ok := TunnelID(accepted.SNI, svc.Domain)
	if !ok {
		visitor("rejected_unknown_tunnel")
		return errors.New("SNI is not a " + protocol.MustLoadBrand(os.LookupEnv).DisplayName + " hostname")
	}
	route, err := svc.Route(ctx, id, accepted.SNI)
	if err != nil {
		visitor("error")
		return err
	}
	if route.Kind == service.RouteRejected {
		if origin.Forwarded {
			_ = writeAll(accepted.Conn, []byte{ForwardRefused})
			slog.Default().Debug("forwarded connection refused", "tunnel", id, "outcome", route.Outcome)
			return nil
		}
		if route.Outcome == "no_bridge" && route.TunnelExists && origin.Cluster != nil {
			if name, ok := RouteName(accepted.SNI, id, svc.Domain); ok {
				forwarded, forwardedOut := origin.Cluster.Forward(ctx, accepted, id, name, svc.Timeouts())
				if forwardedOut {
					visitor("forwarded_out")
					return nil
				}
				accepted = forwarded
			}
		}
		return reject(svc, id, route.TunnelExists, route.Outcome, started, accepted)
	}
	if route.Slot != nil {
		defer route.Slot.Release()
	}
	stream := accepted.Conn
	if origin.Forwarded {
		if err := writeAll(stream, []byte{ForwardAccepted}); err != nil {
			route.Bridge.RemoveChannel(route.Conn)
			return nil
		}
		visitor("forwarded_in")
	} else {
		visitor("served_local")
	}
	carried := time.Now()
	peer := accepted.Peer.String()
	slog.Default().Debug("tunnel connection opened",
		"tunnel", route.TunnelID,
		"conn", route.Conn,
		"peer", peer,
		"sni", accepted.SNI,
		"alpn", accepted.ALPN,
	)
	route.Bridge.Send(bridge.ServerControl{
		Kind: bridge.ControlOpen,
		Conn: route.Conn,
		Peer: peer,
		SNI:  accepted.SNI,
		ALPN: accepted.ALPN,
	}.ControlMessage())
	for offset := 0; offset < len(accepted.Initial); offset += MaxPayload {
		end := offset + MaxPayload
		if end > len(accepted.Initial) {
			end = len(accepted.Initial)
		}
		route.Bridge.Send(bridge.DataFrame(route.Conn, accepted.Initial[offset:end]))
	}
	bytesIn := uint64(len(accepted.Initial))

	tcp, isTCP := stream.(*stdnet.TCPConn)
	if isTCP {
		_ = tcp.SetNoDelay(true)
		net.LimitUnsent(tcp, UnsentLimit)
	}
	activity := net.NewActivity()
	var uploaded atomic.Uint64
	uploadDone := make(chan struct{})
	downloadDone := make(chan struct{})
	go func() {
		defer close(uploadDone)
		upload(ctx, stream, route.Bridge, route.Conn, route.Finish, route.Abort, activity, &uploaded)
	}()
	go func() {
		defer close(downloadDone)
		download(stream, route.Inbound, route.Bridge, route.Conn, route.Finish, route.Abort, activity)
	}()

	idleCtx, stopIdle := context.WithCancel(ctx)
	defer stopIdle()
	idleDone := make(chan struct{})
	go func() {
		defer close(idleDone)
		activity.Expired(idleCtx, svc.Timeouts())
	}()
	uploadFinished, downloadFinished, idle := false, false, false
	for !uploadFinished || !downloadFinished {
		select {
		case <-uploadDone:
			uploadFinished, uploadDone = true, nil
		case <-downloadDone:
			downloadFinished, downloadDone = true, nil
		case <-idleDone:
			idle = true
		}
		if idle {
			break
		}
	}
	if idle {
		route.Bridge.RemoveChannel(route.Conn)
		route.Bridge.TrySend(bridge.ServerControl{
			Kind: bridge.ControlReset,
			Conn: route.Conn,
			Code: "client_io_error",
		}.ControlMessage())
		route.Finish.Finish(service.OutcomeClientError, true)
		slog.Default().Debug("idle tunnel connection closed", "tunnel", route.TunnelID, "conn", route.Conn)
		if isTCP {
			_ = tcp.SetReadDeadline(time.Now())
			_ = tcp.SetWriteDeadline(time.Now())
		}
		if !uploadFinished {
			<-uploadDone
		}
		if !downloadFinished {
			<-downloadDone
		}
	}
	aborted := false
	select {
	case <-route.Abort:
		aborted = true
	default:
	}
	if (idle || aborted) && isTCP {
		_ = tcp.SetLinger(0)
	}
	route.Bridge.RemoveChannel(route.Conn)
	route.Finish.Finish(service.OutcomeClosed, false)
	outcome := service.OutcomeClosed
	if recorded := route.Finish.Outcome(); recorded != nil {
		outcome = *recorded
	}
	written := bytesIn + uploaded.Load()
	slog.Default().Debug("tunnel connection closed",
		"tunnel", route.TunnelID,
		"conn", route.Conn,
		"outcome", string(outcome),
		"bytes_in", written,
		"bytes_out", route.BytesOut.Load(),
	)
	visitorFinished(time.Since(carried), written, route.BytesOut.Load())
	publish(svc, "connection.closed", map[string]any{
		"tunnel_id":   route.TunnelID,
		"outcome":     string(outcome),
		"duration_ms": elapsed(svc.Now(), started),
		"bytes_in":    written,
		"bytes_out":   route.BytesOut.Load(),
	})
	return nil
}

// reject 记录一条被拒的公共连接，对齐上游 reject。
func reject(svc *service.Service, id string, tunnelExists bool, outcome string, started uint64, accepted Accepted) error {
	visitor(RejectedOutcome(tunnelExists, outcome))
	if tunnelExists {
		publish(svc, "connection.closed", map[string]any{
			"tunnel_id":   id,
			"outcome":     outcome,
			"duration_ms": elapsed(svc.Now(), started),
			"bytes_in":    len(accepted.Initial),
			"bytes_out":   0,
		})
	}
	slog.Default().Debug("public connection rejected", "tunnel", id, "outcome", outcome)
	return nil
}

func publish(svc *service.Service, kind string, payload map[string]any) {
	if svc.Analytics == nil {
		return
	}
	svc.Analytics.Publish(kind, payload)
}

// elapsed 复刻上游 `now.saturating_sub(started)`。
func elapsed(now uint64, started uint64) uint64 {
	if now <= started {
		return 0
	}
	return now - started
}

// writeAll 写完全部字节，对齐上游 write_all。
func writeAll(conn stdnet.Conn, data []byte) error {
	for len(data) > 0 {
		written, err := conn.Write(data)
		if written > 0 {
			data = data[written:]
		}
		if err != nil {
			return err
		}
	}
	return nil
}
