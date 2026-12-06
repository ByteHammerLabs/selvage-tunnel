// Package relay copies the raw, still-encrypted bytes in both directions across a
// tunnel bridge after reading the optional PROXY header and ClientHello on the public
// TCP port.
//
// Boundaries: connection routing and lifetime live in this package; the registry,
// budgets, and accounting live in internal/service; control messages and data frames
// live in internal/bridge; Hello and PROXY header parsing live in internal/sni and
// internal/proxy_protocol.
package relay

import (
	"context"
	"errors"
	"log/slog"
	stdnet "net"
	"net/netip"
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

// Relay constants.
const (
	// ClientHelloTimeout bounds reading the PROXY header and ClientHello.
	ClientHelloTimeout = 10 * time.Second
	// MaxPayload is the maximum payload in one data frame.
	MaxPayload = protocol.MaxPayloadSize
	// UnsentLimit is the maximum bytes a visitor socket may leave unsent in the kernel.
	UnsentLimit uint32 = 128 * 1024
	// ForwardAccepted is the first byte the forwarding machine receives on a forwarded
	// connection.
	ForwardAccepted byte = '1'
	// ForwardRefused is the first byte the forwarding machine receives on a refused
	// forwarded connection.
	ForwardRefused byte = '0'
)

// Accepted is the beginning of a public connection, read before routing.
type Accepted struct {
	Conn stdnet.Conn
	// Peer is the visitor address; when a PROXY header is required it comes from the
	// header source.
	Peer stdnet.Addr
	// Initial is everything after the PROXY header, starting with the ClientHello.
	Initial []byte
	SNI     string
	ALPN    string
}

// Forward returns the possibly replaced Accepted and whether the connection was
// forwarded off this machine; when true the caller stops.
type Cluster interface {
	Forward(ctx context.Context, accepted Accepted, tunnelID string, route string, timeouts net.Timeouts) (Accepted, bool)
}

// Origin is the source of a tunnel connection.
type Origin struct {
	// Forwarded means another machine forwarded this connection: write FORWARD_ACCEPTED
	// first and do not forward it again.
	Forwarded bool
	// Cluster is set only on the public port; it is nil on a single machine.
	Cluster Cluster
}

// ProxyTrust decides whether the real TCP peer may supply a PROXY header.
type ProxyTrust interface {
	Contains(netip.Addr) bool
}

// Accept reads the optional PROXY header and ClientHello.
func Accept(conn stdnet.Conn, peer stdnet.Addr, useProxyProtocol bool, trusted ProxyTrust) (Accepted, error) {
	return AcceptWith(conn, peer, useProxyProtocol, trusted, make([]byte, 0, 4096))
}

// AcceptWith is Accept with a buffer of bytes that have already been read.
func AcceptWith(conn stdnet.Conn, peer stdnet.Addr, useProxyProtocol bool, trusted ProxyTrust, buffer []byte) (Accepted, error) {
	if err := conn.SetReadDeadline(time.Now().Add(ClientHelloTimeout)); err != nil {
		return Accepted{}, err
	}
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	start := 0
	if useProxyProtocol {
		if !trustedProxyPeer(peer, trusted) {
			return Accepted{}, errors.New("PROXY protocol connection from an untrusted peer")
		}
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
				//nolint:staticcheck // keep the established error text
				return Accepted{}, errors.New("Connection closed before ClientHello")
			}
		}
	}
}

func trustedProxyPeer(peer stdnet.Addr, trusted ProxyTrust) bool {
	if trusted == nil {
		return false
	}
	ip, ok := peerAddress(peer)
	return ok && trusted.Contains(ip)
}

func peerAddress(peer stdnet.Addr) (netip.Addr, bool) {
	switch value := peer.(type) {
	case *stdnet.TCPAddr:
		return value.AddrPort().Addr(), true
	case *stdnet.UDPAddr:
		return value.AddrPort().Addr(), true
	default:
		return netip.Addr{}, false
	}
}

var errClientHelloTimeout = errors.New("ClientHello timeout")

// readMore appends one read to buffer. Any bytes read count as success; read errors
// are returned separately.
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

// readError maps a read deadline to the ClientHello timeout and returns other errors
// unchanged.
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

// TunnelID extracts id from <id>.<domain> or <route>.<id>.<domain>.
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

// RouteName returns @ for <id>.<domain> or the route from <route>.<id>.<domain>.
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

// hostLabels strips the domain suffix and then the separating dot.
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

// RouteTunnel moves a public connection to its bridge until both directions finish
// or one side aborts.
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

// reject records a rejected public connection.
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

// elapsed returns now-started, saturating at zero.
func elapsed(now uint64, started uint64) uint64 {
	if now <= started {
		return 0
	}
	return now - started
}

// writeAll writes all bytes.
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
