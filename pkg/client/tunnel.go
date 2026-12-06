package client

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
	"github.com/coder/websocket"
)

const (
	maxConns        = 256
	outboundQueue   = 256
	inboundQueue    = 64
	stalledTimeout  = 5 * time.Second
	certCheckFresh  = 12 * time.Hour
	certCheckDue    = time.Minute
	renewalWindow   = 30 * 24 * time.Hour
	certificatePoll = 2 * time.Second
	eventQueue      = 1024

	channelHandshakeTimeout = protocol.ConnectTimeoutMS * time.Millisecond
	channelDialTimeout      = protocol.ConnectTimeoutMS * time.Millisecond
)

// Routes maps route names to routes.
type Routes map[string]protocol.Route

// EventKind is the tag for an event variant.
type EventKind string

// Event types, using the kebab-case wire values.
const (
	EventConnecting         EventKind = "connecting"
	EventConnected          EventKind = "connected"
	EventDisconnected       EventKind = "disconnected"
	EventReconnecting       EventKind = "reconnecting"
	EventConnectionOpened   EventKind = "connection-opened"
	EventConnectionClosed   EventKind = "connection-closed"
	EventCertificateRenewed EventKind = "certificate-renewed"
	EventStopped            EventKind = "stopped"
)

// Event is a tunnel event; Kind plus optional fields represent each variant.
type Event struct {
	Kind    EventKind
	Attempt uint32
	Session string
	Routes  []string
	Reason  string
	DelayMS uint64
	Conn    protocol.ConnID
	Route   string
	Peer    string
	Error   *string
	Expiry  string
}

// MarshalJSON emits the same field set for each variant as the wire format.
func (e Event) MarshalJSON() ([]byte, error) {
	out := map[string]any{"type": e.Kind}
	switch e.Kind {
	case EventConnecting:
		out["attempt"] = e.Attempt
	case EventConnected:
		out["session"] = e.Session
		out["routes"] = e.Routes
	case EventDisconnected:
		out["reason"] = e.Reason
	case EventReconnecting:
		out["attempt"] = e.Attempt
		out["delay_ms"] = e.DelayMS
	case EventConnectionOpened:
		out["conn"] = e.Conn
		out["route"] = e.Route
		out["peer"] = e.Peer
	case EventConnectionClosed:
		out["conn"] = e.Conn
		out["route"] = e.Route
		if e.Error != nil {
			out["error"] = *e.Error
		}
	case EventCertificateRenewed:
		out["expiry"] = e.Expiry
	case EventStopped:
		if e.Error != nil {
			out["error"] = *e.Error
		}
	default:
		return nil, fmt.Errorf("unknown event kind %q", e.Kind)
	}
	return json.Marshal(out)
}

// State is a tunnel state.
type State string

// State values, using the kebab-case wire values.
const (
	StateWaitingRoutes State = "waiting-routes"
	StateConnecting    State = "connecting"
	StateConnected     State = "connected"
	StateReconnecting  State = "reconnecting"
	StateStopped       State = "stopped"
)

// Status is a tunnel status snapshot.
type Status struct {
	State       State   `json:"state"`
	Hostname    string  `json:"hostname"`
	Routes      Routes  `json:"routes"`
	Session     *string `json:"session"`
	Connections int     `json:"connections"`
	LastError   *string `json:"last_error"`
	ConnectedAt *uint64 `json:"connected_at"`
}

// Tunnel is a running tunnel with one bridge session at a time; it reconnects with backoff after failures.
type Tunnel struct {
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	api      *API
	trust    *Trust
	proxies  *ProxyConfig
	identity *Identity
	storage  *Storage
	profile  string

	acceptorMu sync.RWMutex
	acceptor   *tls.Config

	routesMu      sync.RWMutex
	routes        Routes
	routesChanged chan struct{}

	statusMu sync.RWMutex
	status   Status

	events *eventBus

	errMu sync.Mutex
	err   error

	readyOnce sync.Once
	readyMu   sync.Mutex
	readyDone chan struct{}
	readyErr  error
}

// startTunnel validates routes, creates the local TLS acceptor, and starts the supervisor and certificate renewal.
func startTunnel(api *API, trust *Trust, proxies *ProxyConfig, identity *Identity, routes Routes, storage *Storage, profile string) (*Tunnel, error) {
	if err := validateRoutes(routes); err != nil {
		return nil, err
	}
	acceptor, err := acceptorConfig(identity)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	tunnel := &Tunnel{
		ctx:           ctx,
		cancel:        cancel,
		done:          make(chan struct{}),
		api:           api,
		trust:         trust,
		proxies:       proxies,
		identity:      identity,
		storage:       storage,
		profile:       profile,
		acceptor:      acceptor,
		routes:        cloneRoutes(routes),
		routesChanged: make(chan struct{}, 1),
		status: Status{
			State:    StateConnecting,
			Hostname: identity.Hostname,
			Routes:   cloneRoutes(routes),
		},
		events:    newEventBus(eventQueue),
		readyDone: make(chan struct{}),
	}
	go tunnel.refreshCertificate()
	go tunnel.supervise()
	return tunnel, nil
}

// SetRoutes changes targets immediately; adding or removing names re-attaches.
func (t *Tunnel) SetRoutes(routes Routes) error {
	if err := validateRoutes(routes); err != nil {
		return err
	}
	t.routesMu.Lock()
	t.routes = cloneRoutes(routes)
	t.routesMu.Unlock()
	select {
	case t.routesChanged <- struct{}{}:
	default:
	}
	return nil
}

// Subscribe returns an event channel; events are dropped if the receiver is too slow.
func (t *Tunnel) Subscribe() <-chan Event { return t.events.subscribe() }

// Status returns the current status snapshot.
func (t *Tunnel) Status() Status {
	t.statusMu.RLock()
	defer t.statusMu.RUnlock()
	status := t.status
	status.Routes = cloneRoutes(t.status.Routes)
	if t.status.Session != nil {
		session := *t.status.Session
		status.Session = &session
	}
	if t.status.LastError != nil {
		lastError := *t.status.LastError
		status.LastError = &lastError
	}
	if t.status.ConnectedAt != nil {
		connectedAt := *t.status.ConnectedAt
		status.ConnectedAt = &connectedAt
	}
	return status
}

// Wait waits for the tunnel to stop because of a fatal error; it returns nil after Close.
func (t *Tunnel) Wait(ctx context.Context) error {
	select {
	case <-t.done:
		t.errMu.Lock()
		defer t.errMu.Unlock()
		return t.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Ready returns nil after the first successful attach. If a fatal error occurs before
// the first attach, it returns that error; if ctx is canceled, it returns ctx.Err(). Later disconnects do not change the result.
func (t *Tunnel) Ready(ctx context.Context) error {
	select {
	case <-t.readyDone:
		t.readyMu.Lock()
		defer t.readyMu.Unlock()
		return t.readyErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// markReady records the first attach result; all Ready calls share it.
func (t *Tunnel) markReady(err error) {
	t.readyOnce.Do(func() {
		t.readyMu.Lock()
		t.readyErr = err
		t.readyMu.Unlock()
		close(t.readyDone)
	})
}

// Close stops the tunnel idempotently and waits for the supervisor to exit.
func (t *Tunnel) Close() error {
	t.cancel()
	<-t.done
	return nil
}

// supervise runs the tunnel supervisor loop.
func (t *Tunnel) supervise() {
	// A fatal session ends the supervisor without Close being called. Cancel
	// the tunnel context so refreshCertificate and any in-flight API polling
	// stop with it.
	defer t.cancel()
	var finalErr error
	attempt := uint32(0)
	for t.ctx.Err() == nil {
		routes := t.currentRoutes()
		if len(routes) == 0 {
			t.setStatus(func(status *Status) {
				status.State = StateWaitingRoutes
				status.Routes = Routes{}
			})
			select {
			case <-t.ctx.Done():
			case <-t.routesChanged:
			}
			continue
		}
		t.setStatus(func(status *Status) { status.State = StateConnecting })
		t.emit(Event{Kind: EventConnecting, Attempt: attempt})
		end := t.session(routes)
		t.setStatus(func(status *Status) {
			status.Session = nil
			status.Connections = 0
		})
		switch end.kind {
		case endShutdown:
			goto finished
		case endRoutesChanged:
			t.emit(Event{Kind: EventDisconnected, Reason: "routes changed"})
			attempt = 0
		case endFatal:
			finalErr = end.err
			goto finished
		case endRetry:
			if end.attached {
				attempt = 0
			}
			slog.Warn("bridge session ended", "error", end.err)
			reason := errorText(end.err)
			t.emit(Event{Kind: EventDisconnected, Reason: reason})
			delay := backoff(attempt)
			attempt++
			t.setStatus(func(status *Status) {
				status.State = StateReconnecting
				status.LastError = &reason
			})
			t.emit(Event{Kind: EventReconnecting, Attempt: attempt, DelayMS: uint64(delay / time.Millisecond)})
			timer := time.NewTimer(delay)
			select {
			case <-t.ctx.Done():
				timer.Stop()
				goto finished
			case <-timer.C:
			}
		}
	}
finished:
	if t.ctx.Err() != nil {
		finalErr = nil
	}
	t.errMu.Lock()
	t.err = finalErr
	t.errMu.Unlock()
	var eventError *string
	if finalErr != nil {
		text := finalErr.Error()
		eventError = &text
	}
	t.setStatus(func(status *Status) {
		status.State = StateStopped
		if eventError != nil {
			status.LastError = eventError
		}
	})
	t.emit(Event{Kind: EventStopped, Error: eventError})
	if finalErr != nil {
		t.markReady(finalErr)
	} else {
		t.markReady(&BridgeError{Message: "tunnel stopped before attaching"})
	}
	t.events.close()
	close(t.done)
}

type endKind uint8

const (
	endShutdown endKind = iota
	endRoutesChanged
	endFatal
	endRetry
)

type sessionEnd struct {
	kind     endKind
	err      error
	attached bool
}

// session runs one bridge session for the given routes.
func (t *Tunnel) session(routes Routes) sessionEnd {
	names := routeNames(routes)
	attachCtx, cancel := context.WithTimeout(t.ctx, protocol.ConnectTimeoutMS*time.Millisecond)
	defer cancel()
	socket, attached, err := t.attach(attachCtx, names)
	if err != nil {
		if t.ctx.Err() != nil {
			return sessionEnd{kind: endShutdown}
		}
		if fatalAttachError(err) {
			return sessionEnd{kind: endFatal, err: err}
		}
		if attachCtx.Err() == context.DeadlineExceeded {
			return sessionEnd{kind: endRetry, err: &BridgeError{Message: "bridge attach timed out"}}
		}
		return sessionEnd{kind: endRetry, err: err}
	}
	t.setStatus(func(status *Status) {
		status.State = StateConnected
		status.Session = &attached.session
		status.Routes = cloneRoutes(routes)
		status.LastError = nil
		now := uint64(time.Now().UnixMilli())
		status.ConnectedAt = &now
	})
	t.emit(Event{Kind: EventConnected, Session: attached.session, Routes: names})
	t.markReady(nil)
	return t.sessionLoop(socket, attached, routes)
}

// fatalAttachError reports whether an attach failure must stop the tunnel.
// Certificate verification failures are configuration/security errors; retrying
// them would loop forever and hide a wrong CA or hostname.
func fatalAttachError(err error) bool {
	var attach *AttachError
	if errors.As(err, &attach) && protocol.IsFatalAttachError(attach.Code) {
		return true
	}
	var invalidErr *InvalidError
	if errors.As(err, &invalidErr) {
		return true
	}
	return isTLSVerificationError(err)
}

// attachedSession is the state returned by attach.
type attachedSession struct {
	session     string
	heartbeat   time.Duration
	idleTimeout time.Duration
}

// attach opens a bridge WebSocket and performs the attach handshake.
func (t *Tunnel) attach(ctx context.Context, names []string) (*websocket.Conn, attachedSession, error) {
	target := t.api.ConnectURL(t.identity.ID)
	if target.Scheme == "" {
		return nil, attachedSession{}, &NoAPIError{Message: t.api.brand.Render(t.api.brand.NoAPIError, Version)}
	}
	secure := target.Scheme == "wss"
	client := bridgeHTTPClient(t.trust, t.proxies, secure)
	socket, response, err := websocket.Dial(ctx, target.String(), &websocket.DialOptions{
		HTTPClient:   client,
		Subprotocols: []string{t.api.BridgeSubprotocol()},
		HTTPHeader: http.Header{
			"User-Agent": []string{t.api.UserAgent()},
		},
	})
	if err != nil {
		if response != nil {
			body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
			_ = response.Body.Close()
			return nil, attachedSession{}, &BridgeError{Message: fmt.Sprintf("%s (HTTP %d)", protocol.StatusMessage(uint16(response.StatusCode), string(body)), response.StatusCode)}
		}
		var invalidErr *InvalidError
		if errors.As(err, &invalidErr) {
			return nil, attachedSession{}, invalidErr
		}
		return nil, attachedSession{}, &BridgeError{Message: err.Error(), cause: err}
	}
	// A data frame is a 4-byte connID followed by a payload of at most 32 KiB; coder/websocket defaults to 32 KiB.
	socket.SetReadLimit(int64(protocol.ConnIDSize + protocol.MaxPayloadSize))
	message, err := protocol.MarshalNoHTML(protocol.ClientMessage{
		Type:      "attach",
		Token:     t.identity.Token,
		Transport: protocol.TransportWS,
		Routes:    names,
		Client:    protocol.ClientInfo{Version: Version, MaxConns: maxConns},
	})
	if err != nil {
		_ = socket.CloseNow()
		return nil, attachedSession{}, &BridgeError{Message: err.Error()}
	}
	if err := socket.Write(ctx, websocket.MessageText, message); err != nil {
		_ = socket.CloseNow()
		return nil, attachedSession{}, &BridgeError{Message: err.Error()}
	}
	for {
		kind, data, err := socket.Read(ctx)
		if err != nil {
			_ = socket.CloseNow()
			return nil, attachedSession{}, &BridgeError{Message: err.Error()}
		}
		if kind != websocket.MessageText {
			continue
		}
		decoded, decodeErr := protocol.DecodeServerMessage(string(data))
		if decodeErr != nil || decoded == nil {
			continue
		}
		switch decoded.Type {
		case "attached":
			return socket, attachedSession{
				session:     decoded.Session,
				heartbeat:   max(time.Duration(decoded.HeartbeatMS)*time.Millisecond, time.Second),
				idleTimeout: max(time.Duration(decoded.IdleTimeoutMS)*time.Millisecond, 5*time.Second),
			}, nil
		case "attach_error":
			_ = socket.CloseNow()
			return nil, attachedSession{}, &AttachError{Code: decoded.Code}
		}
	}
}

type inboundItem struct {
	data []byte
	end  bool
}

type channel struct {
	conn    protocol.ConnID
	route   string
	inbound chan inboundItem
	cancel  context.CancelFunc
}

type channelResult struct {
	conn  protocol.ConnID
	route string
	err   error
}

// outboundFrame is one frame queued for the WebSocket writer. Data and End share
// this queue so End cannot overtake bytes already queued for the same connection.
type outboundFrame struct {
	kind    websocket.MessageType
	payload []byte
}

// sessionLoop processes messages for one bridge session.
func (t *Tunnel) sessionLoop(socket *websocket.Conn, attached attachedSession, routes Routes) sessionEnd {
	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	defer func() { _ = socket.CloseNow() }()

	control := make(chan []byte, 1024)
	data := make(chan outboundFrame, outboundQueue)
	writerCtx, cancelWriter := context.WithCancel(ctx)
	defer cancelWriter()
	go func() {
		for {
			select {
			case <-writerCtx.Done():
				return
			case message := <-control:
				if err := socket.Write(writerCtx, websocket.MessageText, message); err != nil {
					cancelWriter()
					return
				}
			default:
				select {
				case <-writerCtx.Done():
					return
				case message := <-control:
					if err := socket.Write(writerCtx, websocket.MessageText, message); err != nil {
						cancelWriter()
						return
					}
				case frame := <-data:
					if err := socket.Write(writerCtx, frame.kind, frame.payload); err != nil {
						cancelWriter()
						return
					}
				}
			}
		}
	}()

	type readResult struct {
		kind websocket.MessageType
		data []byte
		err  error
	}
	reads := make(chan readResult, 1)
	go func() {
		for {
			kind, payload, err := socket.Read(ctx)
			select {
			case reads <- readResult{kind: kind, data: payload, err: err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	channels := make(map[protocol.ConnID]*channel)
	results := make(chan channelResult, 256)
	heartbeat := time.NewTicker(attached.heartbeat)
	defer heartbeat.Stop()
	lastReceived := time.Now()
	names := routeNames(routes)

	cleanup := func(err *string) {
		for conn, item := range channels {
			item.cancel()
			t.emit(Event{Kind: EventConnectionClosed, Conn: conn, Route: item.route, Error: err})
		}
	}
	for {
		select {
		case <-ctx.Done():
			cleanup(nil)
			return sessionEnd{kind: endShutdown}
		case result := <-reads:
			lastReceived = time.Now()
			if result.err != nil {
				cleanup(nil)
				var closeError *websocket.CloseError
				if errors.As(result.err, &closeError) {
					return sessionEnd{kind: endRetry, err: &BridgeError{Message: fmt.Sprintf("%d %s", closeError.Code, closeError.Reason)}, attached: true}
				}
				return sessionEnd{kind: endRetry, err: &BridgeError{Message: result.err.Error()}, attached: true}
			}
			switch result.kind {
			case websocket.MessageBinary:
				conn, payload, ok := protocol.DecodeDataFrame(result.data)
				if !ok {
					continue
				}
				item, exists := channels[conn]
				if !exists {
					continue
				}
				if !deliver(ctx, item.inbound, inboundItem{data: payload}) {
					t.stalled(channels, conn, control)
				}
			case websocket.MessageText:
				message, err := protocol.DecodeServerMessage(string(result.data))
				if err != nil || message == nil {
					continue
				}
				switch message.Type {
				case "open":
					t.handleOpen(ctx, message, routes, channels, control, data, results)
				case "end":
					if item, exists := channels[message.Conn]; exists {
						if !deliver(ctx, item.inbound, inboundItem{end: true}) {
							t.stalled(channels, message.Conn, control)
						}
					}
				case "reset":
					if item, exists := channels[message.Conn]; exists {
						item.cancel()
						delete(channels, message.Conn)
						t.setStatus(func(status *Status) { status.Connections = len(channels) })
						text := message.Code
						t.emit(Event{Kind: EventConnectionClosed, Conn: message.Conn, Route: item.route, Error: &text})
					}
				case "ping":
					sendControl(control, protocol.ClientMessage{Type: "pong", TimeSent: message.TimeSent})
				case "drain":
					cleanup(nil)
					return sessionEnd{kind: endRetry, err: &BridgeError{Message: "server draining: " + message.Reason}, attached: true}
				}
			}
		case result := <-results:
			if item, exists := channels[result.conn]; exists {
				item.cancel()
				delete(channels, result.conn)
				t.setStatus(func(status *Status) { status.Connections = len(channels) })
				var text *string
				if result.err != nil {
					value := result.err.Error()
					text = &value
				}
				t.emit(Event{Kind: EventConnectionClosed, Conn: result.conn, Route: item.route, Error: text})
			}
		case <-heartbeat.C:
			if time.Since(lastReceived) > attached.idleTimeout {
				cleanup(nil)
				return sessionEnd{kind: endRetry, err: &BridgeError{Message: "bridge idle timeout"}, attached: true}
			}
			sendControl(control, protocol.ClientMessage{Type: "ping", TimeSent: uint64(time.Now().UnixMilli())})
		case <-t.routesChanged:
			next := t.currentRoutes()
			if sameNames(next, names) {
				t.setStatus(func(status *Status) { status.Routes = cloneRoutes(next) })
				routes = next
			} else {
				cleanup(nil)
				return sessionEnd{kind: endRoutesChanged}
			}
		}
	}
}

// handleOpen handles a server open message.
func (t *Tunnel) handleOpen(ctx context.Context, message *protocol.ServerMessage, routes Routes, channels map[protocol.ConnID]*channel, control chan []byte, data chan outboundFrame, results chan channelResult) {
	route, ok := protocol.RouteForSNI(message.SNI, t.identity.Hostname)
	if !ok {
		sendControl(control, protocol.ClientMessage{Type: "reset", Conn: message.Conn, Code: protocol.CodeUnknownRoute})
		return
	}
	target, ok := routes[route]
	if !ok {
		sendControl(control, protocol.ClientMessage{Type: "reset", Conn: message.Conn, Code: protocol.CodeUnknownRoute})
		return
	}
	if len(channels) >= maxConns {
		sendControl(control, protocol.ClientMessage{Type: "reset", Conn: message.Conn, Code: protocol.CodeTooManyConnections})
		return
	}
	preamble, ok := routePreamble(target, message.Peer, message.SNI)
	if !ok {
		sendControl(control, protocol.ClientMessage{Type: "reset", Conn: message.Conn, Code: protocol.CodeUpstreamIOError})
		return
	}
	channelCtx, cancel := context.WithCancel(ctx)
	inbound := make(chan inboundItem, inboundQueue)
	item := &channel{conn: message.Conn, route: route, inbound: inbound, cancel: cancel}
	channels[message.Conn] = item
	t.setStatus(func(status *Status) { status.Connections = len(channels) })
	t.emit(Event{Kind: EventConnectionOpened, Conn: message.Conn, Route: route, Peer: message.Peer})
	go runChannel(channelCtx, results, message.Conn, route, target.Target, preamble, message.ALPN, t.currentAcceptor(), inbound, data, control)
}

// stalled resets a channel whose peer stopped reading.
func (t *Tunnel) stalled(channels map[protocol.ConnID]*channel, conn protocol.ConnID, control chan []byte) {
	item, exists := channels[conn]
	if !exists {
		return
	}
	item.cancel()
	delete(channels, conn)
	sendControl(control, protocol.ClientMessage{Type: "reset", Conn: conn, Code: protocol.CodeUpstreamIOError})
	t.setStatus(func(status *Status) { status.Connections = len(channels) })
	text := "local connection stalled"
	t.emit(Event{Kind: EventConnectionClosed, Conn: conn, Route: item.route, Error: &text})
}

// runChannel runs one channel: local TLS termination, target TCP connection, and PROXY preamble.
// localTLSConfig clones the shared acceptor and applies the visitor's ALPN.
func localTLSConfig(base *tls.Config, alpn string) *tls.Config {
	if base == nil {
		base = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	config := base.Clone()
	if alpn == "" {
		config.NextProtos = nil
	} else {
		config.NextProtos = []string{alpn}
	}
	return config
}

func runChannel(ctx context.Context, results chan channelResult, conn protocol.ConnID, route, target string, preamble []byte, alpn string, tlsConfig *tls.Config, inbound chan inboundItem, data chan outboundFrame, control chan []byte) {
	result := func(err error) {
		select {
		case results <- channelResult{conn: conn, route: route, err: err}:
		case <-ctx.Done():
		}
	}
	bridge, server := newDuplex()
	defer func() { _ = bridge.Close() }()
	// The bridge raw write side is the encrypted input of public TLS; the TLS server decrypts from the other side.
	go func() {
		for {
			select {
			case <-ctx.Done():
				_ = bridge.Close()
				return
			case item := <-inbound:
				if item.end {
					if closer, ok := bridge.(interface{ CloseWrite() error }); ok {
						_ = closer.CloseWrite()
					}
					continue
				}
				if _, err := bridge.Write(item.data); err != nil {
					return
				}
			}
		}
	}()
	tlsConn := tls.Server(server, localTLSConfig(tlsConfig, alpn))
	// TLS server -> raw bridge: frame the encrypted bytes written by the TLS server back to the relay.
	// This must run before HandshakeContext: the server writes ServerHello
	// through this pipe, and an unread pipe would deadlock the handshake.
	sendDone := make(chan struct{})
	go func() {
		defer close(sendDone)
		buffer := make([]byte, protocol.MaxPayloadSize)
		for {
			read, err := bridge.Read(buffer)
			if read > 0 {
				frame := outboundFrame{
					kind:    websocket.MessageBinary,
					payload: protocol.EncodeDataFrame(conn, buffer[:read]),
				}
				select {
				case data <- frame:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				// End is a half-close: it must queue behind this connection's data
				// frames, so it uses the same ordered outbound queue as data.
				queueEnd(ctx, data, conn)
				return
			}
		}
	}()
	// Complete the local TLS handshake before dialing the target. A visitor
	// that sends only a ClientHello must not hold a target FD until the idle
	// timeout; the context deadline aborts the handshake and the channel.
	handshakeCtx, cancelHandshake := context.WithTimeout(ctx, channelHandshakeTimeout)
	err := tlsConn.HandshakeContext(handshakeCtx)
	cancelHandshake()
	if err != nil {
		sendControl(control, protocol.ClientMessage{Type: "reset", Conn: conn, Code: protocol.CodeUpstreamIOError})
		_ = tlsConn.Close()
		result(fmt.Errorf("TLS handshake failed: %w", err))
		return
	}
	dialer := &net.Dialer{Timeout: channelDialTimeout}
	upstream, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		sendControl(control, protocol.ClientMessage{Type: "reset", Conn: conn, Code: protocol.CodeUpstreamConnectFailed})
		_ = tlsConn.Close()
		result(fmt.Errorf("target connect failed: %w", err))
		return
	}
	if tcp, ok := upstream.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	if len(preamble) > 0 {
		if _, err := upstream.Write(preamble); err != nil {
			_ = upstream.Close()
			_ = tlsConn.Close()
			sendControl(control, protocol.ClientMessage{Type: "reset", Conn: conn, Code: protocol.CodeUpstreamIOError})
			result(err)
			return
		}
	}
	var readErr, writeErr error
	var wait sync.WaitGroup
	wait.Add(2)
	// Plaintext decrypted from public TLS -> target; half-close when target reaches EOF.
	go func() {
		defer wait.Done()
		_, readErr = io.Copy(upstream, tlsConn)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()
	// target -> public TLS (encrypted output is framed by the goroutine above).
	go func() {
		defer wait.Done()
		_, writeErr = io.Copy(tlsConn, upstream)
		if closer, ok := any(tlsConn).(interface{ CloseWrite() error }); ok {
			_ = closer.CloseWrite()
		}
	}()
	wait.Wait()
	_ = tlsConn.Close()
	_ = upstream.Close()
	if readErr != nil || writeErr != nil {
		err := readErr
		if err == nil {
			err = writeErr
		}
		sendControl(control, protocol.ClientMessage{Type: "reset", Conn: conn, Code: protocol.CodeUpstreamIOError})
		result(err)
		return
	}
	// The channel stays alive until the egress goroutine has queued every data
	// frame and the trailing end. Reporting the result earlier lets sessionLoop
	// cancel the context and drop the end before the writer sees it.
	<-sendDone
	result(nil)
}

// deliver queues an item, waiting at most 5 seconds when the queue is full.
func deliver(ctx context.Context, queue chan inboundItem, item inboundItem) bool {
	select {
	case queue <- item:
		return true
	default:
	}
	timer := time.NewTimer(stalledTimeout)
	defer timer.Stop()
	select {
	case queue <- item:
		return true
	case <-ctx.Done():
		return true
	case <-timer.C:
		return false
	}
}

// queueEnd puts the end control message on the same ordered queue as data.
// It must never use the bypass control queue: the server treats end as "no more
// data for this connection" and would drop data frames that arrive after it.
func queueEnd(ctx context.Context, data chan<- outboundFrame, conn protocol.ConnID) {
	end, err := protocol.MarshalNoHTML(protocol.ClientMessage{Type: "end", Conn: conn})
	if err != nil {
		return
	}
	select {
	case data <- outboundFrame{kind: websocket.MessageText, payload: end}:
	case <-ctx.Done():
	}
}

func sendControl(control chan []byte, message protocol.ClientMessage) {
	encoded, err := protocol.MarshalNoHTML(message)
	if err != nil {
		return
	}
	select {
	case control <- encoded:
	default:
	}
}

// refreshCertificate renews the tunnel certificate before expiry.
func (t *Tunnel) refreshCertificate() {
	identity := t.identity
	first := true
	for {
		if !first {
			wait := certCheckFresh
			if renewalDue(identity.CertificateExpiry) {
				wait = certCheckDue
			}
			timer := time.NewTimer(wait)
			select {
			case <-t.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		first = false
		info, err := t.api.Certificate(t.ctx, identity.Token, identity.ID)
		if err != nil {
			continue
		}
		if info.State.Type != protocol.CertificateReady || info.State.Certificate == identity.Certificate {
			continue
		}
		renewed := *identity
		renewed.Certificate = info.State.Certificate
		renewed.Chain = info.State.Chain
		renewed.CertificateExpiry = info.State.Expiry
		acceptor, err := acceptorConfig(&renewed)
		if err != nil {
			slog.Warn("ignoring invalid renewed certificate", "error", err)
			continue
		}
		t.acceptorMu.Lock()
		t.acceptor = acceptor
		t.acceptorMu.Unlock()
		if t.storage != nil {
			if err := t.storage.Save(t.profile, &renewed); err != nil {
				slog.Warn("failed to save renewed certificate", "error", err)
			}
		}
		identity = &renewed
		t.emit(Event{Kind: EventCertificateRenewed, Expiry: renewed.CertificateExpiry})
	}
}

func (t *Tunnel) currentAcceptor() *tls.Config {
	t.acceptorMu.RLock()
	defer t.acceptorMu.RUnlock()
	return t.acceptor
}

func (t *Tunnel) currentRoutes() Routes {
	t.routesMu.RLock()
	defer t.routesMu.RUnlock()
	return cloneRoutes(t.routes)
}

func (t *Tunnel) setStatus(update func(*Status)) {
	t.statusMu.Lock()
	defer t.statusMu.Unlock()
	update(&t.status)
}

func (t *Tunnel) emit(event Event) { t.events.send(event) }

func validateRoutes(routes Routes) error {
	for name, route := range routes {
		if err := route.Validate(name); err != nil {
			return &InvalidError{Message: err.Error()}
		}
	}
	return nil
}

func cloneRoutes(routes Routes) Routes {
	clone := make(Routes, len(routes))
	for name, route := range routes {
		if route.ProxyProtocol != nil {
			proxy := *route.ProxyProtocol
			route.ProxyProtocol = &proxy
		}
		clone[name] = route
	}
	return clone
}

// routePreamble builds the optional PROXY protocol header. The second result is
// false only when the configured protocol is invalid.
func routePreamble(target protocol.Route, peer, sni string) ([]byte, bool) {
	if target.ProxyProtocol == nil {
		return nil, true
	}
	header, err := protocol.ProxyHeader(*target.ProxyProtocol, peer, sni)
	if err != nil {
		return nil, false
	}
	return header, true
}

func routeNames(routes Routes) []string {
	names := make([]string, 0, len(routes))
	for name := range routes {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func sameNames(routes Routes, names []string) bool {
	if len(routes) != len(names) {
		return false
	}
	for _, name := range names {
		if _, ok := routes[name]; !ok {
			return false
		}
	}
	return true
}

func backoff(attempt uint32) time.Duration {
	base := int64(protocol.ReconnectBackoffMinMS)
	for i := uint32(0); i < attempt && i < 16; i++ {
		base *= 2
		if base >= protocol.ReconnectBackoffMaxMS {
			base = protocol.ReconnectBackoffMaxMS
			break
		}
	}
	minimum := base / 2
	if minimum < 1 {
		minimum = 1
	}
	return time.Duration(minimum+int64(randInt64(base-minimum+1))) * time.Millisecond
}

func randInt64(limit int64) int64 {
	if limit <= 1 {
		return 0
	}
	return int64(time.Now().UnixNano()) % limit
}

func renewalDue(expiry string) bool {
	milliseconds, ok := clock.ParseISO(expiry)
	if !ok {
		return true
	}
	now := uint64(time.Now().UnixMilli())
	if milliseconds <= now {
		return true
	}
	return time.Duration(milliseconds-now)*time.Millisecond < renewalWindow
}

func expired(expiry string) bool {
	milliseconds, ok := clock.ParseISO(expiry)
	if !ok {
		return true
	}
	return milliseconds <= uint64(time.Now().UnixMilli())
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// eventBus is a simplified broadcast implementation: slow subscribers drop events.
type eventBus struct {
	mu          sync.Mutex
	subscribers map[chan Event]struct{}
	capacity    int
	closed      bool
}

func newEventBus(capacity int) *eventBus {
	return &eventBus{subscribers: make(map[chan Event]struct{}), capacity: capacity}
}

func (bus *eventBus) subscribe() <-chan Event {
	bus.mu.Lock()
	defer bus.mu.Unlock()
	channel := make(chan Event, bus.capacity)
	if bus.closed {
		close(channel)
		return channel
	}
	bus.subscribers[channel] = struct{}{}
	return channel
}

func (bus *eventBus) send(event Event) {
	bus.mu.Lock()
	defer bus.mu.Unlock()
	for subscriber := range bus.subscribers {
		select {
		case subscriber <- event:
		default:
		}
	}
}

func (bus *eventBus) close() {
	bus.mu.Lock()
	defer bus.mu.Unlock()
	if bus.closed {
		return
	}
	bus.closed = true
	for subscriber := range bus.subscribers {
		close(subscriber)
		delete(bus.subscribers, subscriber)
	}
}

// duplexConn is an in-memory net.Conn with half-close support, used for local TLS termination.
type duplexConn struct {
	reader *io.PipeReader
	writer *io.PipeWriter
	once   sync.Once
}

func newDuplex() (net.Conn, net.Conn) {
	bridgeRead, tlsWrite := io.Pipe()
	tlsRead, bridgeWrite := io.Pipe()
	bridge := &duplexConn{reader: bridgeRead, writer: bridgeWrite}
	server := &duplexConn{reader: tlsRead, writer: tlsWrite}
	return bridge, server
}

func (c *duplexConn) Read(p []byte) (int, error)  { return c.reader.Read(p) }
func (c *duplexConn) Write(p []byte) (int, error) { return c.writer.Write(p) }
func (c *duplexConn) Close() error {
	c.once.Do(func() {
		_ = c.reader.Close()
		_ = c.writer.Close()
	})
	return nil
}
func (c *duplexConn) CloseWrite() error { return c.writer.Close() }

type duplexAddr struct{}

func (duplexAddr) Network() string { return protocol.DefaultBrand().Name + "-duplex" }
func (duplexAddr) String() string  { return protocol.DefaultBrand().Name + "-duplex" }

func (c *duplexConn) LocalAddr() net.Addr              { return duplexAddr{} }
func (c *duplexConn) RemoteAddr() net.Addr             { return duplexAddr{} }
func (c *duplexConn) SetDeadline(time.Time) error      { return nil }
func (c *duplexConn) SetReadDeadline(time.Time) error  { return nil }
func (c *duplexConn) SetWriteDeadline(time.Time) error { return nil }
