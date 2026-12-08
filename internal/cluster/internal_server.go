package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	stdnet "net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
	inet "github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/relay"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/tls"
)

// ServeInternal accepts mesh links, forwarded visitors, and control requests from other machines.
// Every connection first takes an unauthenticated slot, released once it proves knowledge of the shared secret.
func (c *Cluster) ServeInternal(ctx context.Context, listener stdnet.Listener, svc *service.Service) {
	acceptErrors := inet.NewAcceptErrors("internal accept failed")
	unauthenticated := make(chan struct{}, Unauthenticated)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			acceptErrors.Failed(ctx, err)
			continue
		}
		stream, ok := conn.(*stdnet.TCPConn)
		if !ok {
			_ = conn.Close()
			continue
		}
		inet.Tune(stream)
		select {
		case unauthenticated <- struct{}{}:
		default:
			logDebug("internal connection refused: too many unauthenticated", map[string]any{
				"peer": conn.RemoteAddr().String(),
			})
			_ = conn.Close()
			continue
		}
		peer, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
		permit := releaseOnce(func() { <-unauthenticated })
		go func() {
			// The permit is a guard: every exit path must release the slot,
			// including a panic or an early Mesh.Accept rejection.
			defer permit()
			if err := c.internalConnection(stream, peer, svc, permit); err != nil {
				logDebug("internal connection ended", map[string]any{
					"error": err.Error(),
					"peer":  peer.String(),
				})
			}
		}()
	}
}

// internalConnection reads the first line to decide what kind of internal connection this is.
func (c *Cluster) internalConnection(
	stream *stdnet.TCPConn,
	peer netip.AddrPort,
	svc *service.Service,
	permit func(),
) error {
	defer permit()
	buffer := make([]byte, 0, 1024)
	lineEnd, err := readHeader(stream, &buffer)
	if err != nil {
		permit()
		return err
	}
	if strings.HasPrefix(string(buffer), c.Mesh.Magic()) {
		greeting := buffer[len(c.Mesh.Magic()):lineEnd]
		if !validUTF8(greeting) {
			permit()
			return errors.New("invalid utf-8 sequence")
		}
		rest := buffer[lineEnd+1:]
		_ = stream.SetNoDelay(true)
		replay := tls.NewReplay(rest, stream)
		return c.Mesh.Accept(replay, string(greeting), peer, permit)
	}
	if !strings.HasPrefix(string(buffer), c.protocol.ForwardMagic) {
		c.serveControl(stream, buffer, peer, svc)
		permit()
		return nil
	}
	// Forwarded streams are owned here: close them on every validation/error
	// return, not only after the header/HMAC has been accepted.
	defer func() { _ = stream.Close() }()
	line := buffer[len(c.protocol.ForwardMagic):lineEnd]
	if !validUTF8(line) {
		permit()
		return errors.New("invalid utf-8 sequence")
	}
	fields := strings.Split(string(line), " ")
	if len(fields) != 8 {
		permit()
		return errors.New("malformed forward header")
	}
	sender := fields[0]
	parts := [5]string{fields[0], fields[1], fields[2], fields[3], fields[7]}
	tunnel, route, visitor := fields[4], fields[5], fields[6]
	if err := c.verify(c.protocol.ForwardLabel, parts, []string{tunnel, route, visitor}); err != nil {
		permit()
		return fmt.Errorf("a forward from %s: %w", peer, err)
	}
	if err := c.checkSender(sender, peer); err != nil {
		permit()
		return err
	}
	permit()
	visitorAddress, err := netip.ParseAddrPort(visitor)
	if err != nil {
		return fmt.Errorf("forwarded visitor address: %w", err)
	}
	rest := buffer[lineEnd+1:]
	accepted, err := relay.AcceptWith(stream, stdnet.TCPAddrFromAddrPort(visitorAddress), false, nil, rest)
	if err != nil {
		return err
	}
	if id, ok := relay.TunnelID(accepted.SNI, svc.Domain); !ok || id != tunnel {
		return errors.New("forwarded ClientHello is for another tunnel")
	}
	api.Count(&c.Stats.ForwardedIn)
	done := metrics.VisitorOpen()
	defer done()
	return relay.RouteTunnel(context.Background(), svc, accepted, relay.Origin{Forwarded: true})
}

// readHeader reads up to the end of the first line, limited by MaxHeader bytes and headerTimeout.
// It returns the index of '\n'; reaching the limit or peer close both count as no header.
func readHeader(stream *stdnet.TCPConn, buffer *[]byte) (int, error) {
	deadline := time.Now().Add(headerTimeout)
	if err := stream.SetReadDeadline(deadline); err != nil {
		return 0, err
	}
	defer func() { _ = stream.SetReadDeadline(time.Time{}) }()
	for {
		if end := bytes.IndexByte(*buffer, '\n'); end >= 0 {
			return end, nil
		}
		if len(*buffer) >= MaxHeader {
			return 0, errors.New("no header")
		}
		chunk := make([]byte, 512)
		read, err := stream.Read(chunk)
		if read > 0 {
			*buffer = append(*buffer, chunk[:read]...)
		}
		if err != nil {
			if isTimeout(err) {
				return 0, errors.New("header timeout")
			}
			return 0, err
		}
		if read == 0 {
			return 0, errors.New("no header")
		}
	}
}

// serveControl runs HTTP/1 on an internal connection for control requests.
func (c *Cluster) serveControl(stream *stdnet.TCPConn, buffer []byte, peer netip.AddrPort, svc *service.Service) {
	replay := tls.NewReplay(buffer, stream)
	listener := newSingleListener(replay)
	server := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { c.control(w, r, peer, svc) }),
		ReadHeaderTimeout: headerTimeout,
		ConnState: func(conn stdnet.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				_ = listener.Close()
			}
		},
	}
	done := make(chan struct{})
	go func() {
		_ = server.Serve(listener)
		close(done)
	}()
	timer := time.NewTimer(controlConnTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		_ = server.Close()
		<-done
	}
}

// control handles one control request: verify the signature, then answer by path.
func (c *Cluster) control(w http.ResponseWriter, request *http.Request, peer netip.AddrPort, svc *service.Service) {
	path := request.URL.Path
	var parts [5]string
	signed := request.Header.Get(c.protocol.ControlAuthHeader)
	authorized := false
	if fields := strings.Split(signed, " "); len(fields) == 5 {
		copy(parts[:], fields)
		err := c.verify(c.protocol.ControlLabel, parts, []string{request.Method, path})
		if err == nil {
			err = c.checkSender(parts[0], peer)
		}
		if err != nil {
			logDebug("a control request failed authentication", map[string]any{
				"error": err.Error(),
			})
		} else {
			authorized = true
		}
	}
	if !authorized {
		writeResponse(w, api.NewResponse(http.StatusUnauthorized))
		return
	}
	rest, ok := strings.CutPrefix(path, "/internal/tunnel/")
	if !ok {
		writeResponse(w, api.NewResponse(http.StatusNotFound))
		return
	}
	tunnel, action, ok := strings.Cut(rest, "/")
	if !ok {
		writeResponse(w, api.NewResponse(http.StatusNotFound))
		return
	}
	if request.Method != http.MethodGet || action != "routes" {
		writeResponse(w, api.NewResponse(http.StatusNotFound))
		return
	}
	routes, err := svc.HeldRoutes(request.Context(), tunnel)
	if err != nil {
		writeResponse(w, api.JSONResponse(http.StatusServiceUnavailable, map[string]any{
			"error": err.Error(),
		}))
		return
	}
	writeResponse(w, api.JSONResponse(http.StatusOK, HeldRoutes{Routes: routes}))
}

// writeResponse writes an api.Response back to the connection.
func writeResponse(w http.ResponseWriter, response *api.Response) {
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.Status)
	if len(response.Body) == 0 {
		return
	}
	_, _ = w.Write(response.Body)
}

// splice copies bidirectionally between the visitor and the forwarding target until both end, either side errors, or the connection is idle too long.
func splice(accepted relay.Accepted, internal *stdnet.TCPConn, timeouts inet.Timeouts) {
	visitor := accepted.Conn
	// Upstream drops both streams when splice returns, which closes the sockets.
	// Go has no drop, so close them explicitly: a normal two-way half-close must
	// not leave the visitor/internal pair open (Linux integration leak test).
	defer func() {
		_ = visitor.Close()
		_ = internal.Close()
	}()
	if err := inet.Splice(visitor, internal, timeouts); err != nil {
		logDebug("forwarded connection ended", map[string]any{"error": err.Error()})
		// The peer machine reset the connection (bridge reset or gone), the visitor reset it, or it was idle too long: reset both sides.
		if conn, ok := visitor.(*stdnet.TCPConn); ok {
			_ = conn.SetLinger(0)
		}
		_ = internal.SetLinger(0)
	}
}

// releaseOnce wraps a release action so it takes effect once.
func releaseOnce(release func()) func() {
	var once sync.Once
	return func() { once.Do(release) }
}

// singleListener yields only the same connection, for serving a single connection.
type singleListener struct {
	conn   stdnet.Conn
	served atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func newSingleListener(conn stdnet.Conn) *singleListener {
	return &singleListener{conn: conn, closed: make(chan struct{})}
}

// Accept returns this connection the first time, then blocks until Close.
func (listener *singleListener) Accept() (stdnet.Conn, error) {
	if listener.served.CompareAndSwap(false, true) {
		return listener.conn, nil
	}
	<-listener.closed
	return nil, stdnet.ErrClosed
}

// Close ends the Accept wait.
func (listener *singleListener) Close() error {
	listener.once.Do(func() { close(listener.closed) })
	return nil
}

// Addr returns the connection's local address.
func (listener *singleListener) Addr() stdnet.Addr {
	return listener.conn.LocalAddr()
}
