package api

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/limits"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/logging"
)

// headerReadTimeout bounds how long reading request headers may take.
const headerReadTimeout = 30 * time.Second

// Timeouts are per-connection HTTP limits. The upstream hyper server relies on
// the edge proxy for these; self-hosted deployments need explicit bounds.
type Timeouts struct {
	Read  time.Duration
	Idle  time.Duration
	Write time.Duration
}

// DefaultTimeouts bounds API bodies and idle HTTP/1.1/HTTP/2 connections while
// leaving enough room for a 64 MiB admin import/export.
func DefaultTimeouts() Timeouts {
	return Timeouts{Read: 5 * time.Minute, Idle: 2 * time.Minute, Write: 5 * time.Minute}
}

// DefaultRedirectTimeouts bounds the plaintext health/redirect listener.
func DefaultRedirectTimeouts() Timeouts {
	return Timeouts{Read: 10 * time.Second, Idle: time.Minute, Write: 10 * time.Second}
}

// keepAliveInterval and keepAliveTimeout control HTTP/2 pings; a peer that
// stops answering them is disconnected.
const (
	keepAliveInterval = 60 * time.Second
	keepAliveTimeout  = 20 * time.Second
)

// Source is the origin address of an API connection. It is stored in the request
// context for rate limiting and read by clientAddress.
type Source struct {
	// Addr is the PROXY header source or the TCP peer address.
	Addr net.Addr
}

// sourceKey is the request-context key for Source.
type sourceKey struct{}

// SourceFrom extracts the source address from a request.
func SourceFrom(request *http.Request) (Source, bool) {
	source, ok := request.Context().Value(sourceKey{}).(Source)
	return source, ok
}

// clientAddress resolves the real client address for rate limiting. CF-Connecting-IP
// is trusted only from trusted proxies. It returns false when the request has no
// source address, and the caller then skips per-address limiting.
func clientAddress(rateLimits *limits.Limits, request *http.Request) (netip.Addr, bool) {
	source, ok := SourceFrom(request)
	if !ok {
		return netip.Addr{}, false
	}
	ip, ok := addressIP(source.Addr)
	if !ok {
		return netip.Addr{}, false
	}
	return rateLimits.Proxies.Client(ip, request.Header), true
}

// addressIP extracts an IP from a net.Addr, covering both TCP and UDP peers.
func addressIP(addr net.Addr) (netip.Addr, bool) {
	switch value := addr.(type) {
	case *net.TCPAddr:
		return value.AddrPort().Addr(), true
	case *net.UDPAddr:
		return value.AddrPort().Addr(), true
	}
	return netip.Addr{}, false
}

// ServeConnection serves HTTP/1.1 and HTTP/2 on a completed TLS connection.
//
// The connection counts toward App.Shutdown. A connection accepted after draining
// starts is only asked to close at shutdown, so it is not closed immediately after
// connecting and losing its first request.
func ServeConnection(app *App, conn net.Conn, source net.Addr, timeouts Timeouts) {
	release := app.Shutdown.Connection()
	defer release()
	// Connections accepted after draining starts are only asked to close at the end.
	closeSignal := app.Shutdown.CloseSignal(app.Shutdown.Draining())
	listener := &oneConnListener{conn: conn, closed: make(chan struct{})}
	finished := make(chan struct{})
	var (
		once     sync.Once
		hijacked atomic.Bool
	)
	finish := func() { once.Do(func() { close(finished) }) }
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if source != nil {
				r = r.WithContext(context.WithValue(r.Context(), sourceKey{}, Source{Addr: source}))
			}
			response := app.Handle(w, r)
			if response == nil {
				// The upgrade path already wrote the 101 response directly to the connection.
				return
			}
			// An HTTP/1.1 connection that is draining serves one request and closes; upgrades keep their own headers.
			if r.ProtoMajor < 2 && app.Shutdown.Draining() && response.Status != http.StatusSwitchingProtocols {
				response.Header.Set("Connection", "close")
			}
			writeResponse(w, response)
		}),
		ReadHeaderTimeout: headerReadTimeout,
		ReadTimeout:       timeouts.Read,
		IdleTimeout:       timeouts.Idle,
		WriteTimeout:      timeouts.Write,
		// TLSConfig is nil: Serve assembles TLSNextProto for h2 automatically.
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: keepAliveInterval,
			PingTimeout:     keepAliveTimeout,
		},
		ConnState: func(_ net.Conn, state http.ConnState) {
			// Only count a connection as finished once it truly ends (including takeover by
			// an upgrade); the count must not be released early.
			switch state {
			case http.StateHijacked:
				hijacked.Store(true)
				finish()
			case http.StateClosed:
				finish()
			}
		},
	}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logging.Log("debug", "HTTP connection ended", map[string]any{"error": err.Error()})
			finish()
		}
	}()
	select {
	case <-finished:
	case <-closeSignal:
		// Stop accepting new requests and let in-flight requests finish.
		_ = server.Shutdown(context.Background())
		<-finished
	}
	_ = listener.Close()
	// The connection was handed to bridge after an upgrade, which owns its cleanup.
	if !hijacked.Load() {
		_ = conn.Close()
	}
}

// ServeRedirect serves port 80 on a plaintext connection: health checks and redirects to HTTPS.
func ServeRedirect(domain string, ready func(context.Context) error, timeouts Timeouts, conn net.Conn) {
	listener := &oneConnListener{conn: conn, closed: make(chan struct{})}
	finished := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(finished) }) }
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/health" {
				writeResponse(w, JSONResponse(http.StatusOK, map[string]bool{"ok": true}))
				return
			}
			if r.URL.Path == "/readyz" {
				if ready == nil {
					writeResponse(w, JSONResponse(http.StatusServiceUnavailable, map[string]string{"error": "readiness is not configured"}))
					return
				}
				ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
				defer cancel()
				if err := ready(ctx); err != nil {
					writeResponse(w, JSONResponse(http.StatusServiceUnavailable, map[string]string{"error": "not ready"}))
					return
				}
				writeResponse(w, JSONResponse(http.StatusOK, map[string]bool{"ok": true}))
				return
			}
			path := r.RequestURI
			if path == "" {
				path = "/"
			}
			response := NewResponse(http.StatusMovedPermanently)
			if location := "https://" + domain + path; validHeaderValue(location) {
				response.Header.Set("Location", location)
			}
			writeResponse(w, response)
		}),
		ReadHeaderTimeout: headerReadTimeout,
		ReadTimeout:       timeouts.Read,
		IdleTimeout:       timeouts.Idle,
		WriteTimeout:      timeouts.Write,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				finish()
			}
		},
	}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logging.Log("debug", "HTTP connection ended", map[string]any{"error": err.Error()})
			finish()
		}
	}()
	<-finished
	_ = listener.Close()
	_ = conn.Close()
}

// writeResponse writes a complete response.
func writeResponse(w http.ResponseWriter, response *Response) {
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.Status)
	writeResponseBody(w, response)
}

// writeResponseBody writes the response body. Streamed bodies are written chunk by
// chunk; io.EOF marks normal completion, and any other error means the stream failed
// early and the connection is closed without padding bytes, so bytes already written
// never form a complete file.
func writeResponseBody(w http.ResponseWriter, response *Response) {
	if response.Stream != nil {
		if closer, ok := response.Stream.(interface{ Close() error }); ok {
			defer func() { _ = closer.Close() }()
		}
		flusher, _ := w.(http.Flusher)
		for {
			chunk, err := response.Stream.Next()
			if err == io.EOF {
				return
			}
			if err != nil {
				return
			}
			if len(chunk) == 0 {
				continue
			}
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
	if len(response.Body) == 0 {
		return
	}
	_, _ = w.Write(response.Body)
}

// validHeaderValue reports whether a string is a valid header value: visible ASCII
// and horizontal tabs are allowed, and everything else is rejected.
func validHeaderValue(value string) bool {
	for _, char := range []byte(value) {
		if char < 0x20 || char > 0x7e {
			if char != '\t' {
				return false
			}
		}
	}
	return true
}

// oneConnListener hands one already-accepted connection to http.Server. The first
// Accept returns the connection and later calls block until Close, so Serve's accept
// loop does not end on its own.
type oneConnListener struct {
	conn   net.Conn
	mu     sync.Mutex
	used   bool
	once   sync.Once
	closed chan struct{}
}

// Accept implements net.Listener.
func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.used {
		l.used = true
		conn := l.conn
		l.mu.Unlock()
		return conn, nil
	}
	l.mu.Unlock()
	<-l.closed
	return nil, http.ErrServerClosed
}

// Close implements net.Listener. It does not close the connection; the caller owns cleanup.
func (l *oneConnListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

// Addr implements net.Listener.
func (l *oneConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}
