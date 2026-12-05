package api

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
)

// TestShutdownZeroValueWorks checks that Shutdown works when App is built with only
// a struct literal.
func TestShutdownZeroValueWorks(t *testing.T) {
	var shutdown Shutdown
	if shutdown.OpenConnections() != 0 {
		t.Fatalf("open connections = %d, want 0", shutdown.OpenConnections())
	}
	release := shutdown.Connection()
	if shutdown.OpenConnections() != 1 {
		t.Fatalf("open connections = %d, want 1", shutdown.OpenConnections())
	}
	release()
	if shutdown.OpenConnections() != 0 {
		t.Fatalf("open connections = %d, want 0", shutdown.OpenConnections())
	}
	if shutdown.Draining() {
		t.Fatal("draining before Drain")
	}
	shutdown.Drain()
	if !shutdown.Draining() {
		t.Fatal("not draining after Drain")
	}
	select {
	case <-shutdown.CloseSignal(false):
	default:
		t.Fatal("the drain signal is not closed after Drain")
	}
	select {
	case <-shutdown.CloseSignal(true):
		t.Fatal("the close signal is closed before Close")
	default:
	}
	if !shutdown.Close(50 * time.Millisecond) {
		t.Fatal("Close did not report every connection finished")
	}
	select {
	case <-shutdown.CloseSignal(true):
	default:
		t.Fatal("the close signal is not closed after Close")
	}
}

// TestCloseImpliesDrain checks that Close starts draining before it closes connections.
func TestCloseImpliesDrain(t *testing.T) {
	var shutdown Shutdown
	release := shutdown.Connection()
	defer release()
	drained := shutdown.CloseSignal(false)
	result := make(chan bool, 1)
	go func() { result <- shutdown.Close(30 * time.Millisecond) }()
	select {
	case <-drained:
	case <-time.After(time.Second):
		t.Fatal("Close did not drain the open connection")
	}
	if <-result {
		t.Fatal("Close reported every connection finished while one is still open")
	}
}

// TestServeConnectionServesHTTP11 runs one HTTP/1.1 request over a plain TCP connection.
func TestServeConnectionServesHTTP11(t *testing.T) {
	app := testApp(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		ServeConnection(app, conn, conn.RemoteAddr(), DefaultTimeouts())
	}()
	client := &http.Client{Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	response, err := client.Get("http://" + listener.Addr().String() + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}
	if string(body) != `{"ok":true}` {
		t.Fatalf("body = %q, want {\"ok\":true}", body)
	}
}

// TestServeConnectionReleasesTokenAfterShutdown checks that the connection count
// drops to zero only after the connection really ends.
func TestServeConnectionReleasesTokenAfterShutdown(t *testing.T) {
	app := testApp(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		ServeConnection(app, conn, conn.RemoteAddr(), DefaultTimeouts())
	}()
	client := &http.Client{Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	response, err := client.Get("http://" + listener.Addr().String() + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		t.Fatalf("read body: %v", err)
	}
	_ = response.Body.Close()
	if app.Shutdown.OpenConnections() != 1 {
		t.Fatalf("open connections = %d, want 1", app.Shutdown.OpenConnections())
	}
	app.Shutdown.Drain()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("ServeConnection did not return after the drain")
	}
	if app.Shutdown.OpenConnections() != 0 {
		t.Fatalf("open connections = %d after shutdown, want 0", app.Shutdown.OpenConnections())
	}
	if !app.Shutdown.Close(50 * time.Millisecond) {
		t.Fatal("Close did not report every connection finished")
	}
}

// TestServeRedirectHealthAndLocation checks the two port-80 branches: health checks
// and the 301 redirect to HTTPS.
func TestServeRedirectHealthAndLocation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		ServeRedirect("selvage-tunnel.test", nil, DefaultRedirectTimeouts(), conn)
	}()
	client := &http.Client{
		Transport:     &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	base := "http://" + listener.Addr().String()
	response, err := client.Get(base + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if response.StatusCode != http.StatusOK || string(body) != `{"ok":true}` {
		t.Fatalf("health = %d %q, want 200 {\"ok\":true}", response.StatusCode, body)
	}
	response, err = client.Get(base + "/tunnels?page=2")
	if err != nil {
		t.Fatalf("GET /tunnels: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", response.StatusCode)
	}
	if location := response.Header.Get("Location"); location != "https://selvage-tunnel.test/tunnels?page=2" {
		t.Fatalf("location = %q, want https://selvage-tunnel.test/tunnels?page=2", location)
	}
}

// testApp builds an App with only a service handle. /health does not touch the
// database and the other paths are not asserted here. The store is nil because these
// tests cover connection lifetime and response writing without reading storage.
func testApp(t *testing.T) *App {
	t.Helper()
	return &App{Service: service.New("selvage-tunnel.test", nil, clock.NewSystem(), nil)}
}

func TestReadyz(t *testing.T) {
	app := &App{}
	request := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	response := app.Handle(httptest.NewRecorder(), request)
	if response.Status != http.StatusServiceUnavailable {
		t.Fatalf("readyz without a probe = %d, want 503", response.Status)
	}

	app.Ready = func(context.Context) error { return errors.New("database down") }
	response = app.Handle(httptest.NewRecorder(), request)
	if response.Status != http.StatusServiceUnavailable {
		t.Fatalf("readyz with a failing probe = %d, want 503", response.Status)
	}

	app.Ready = func(context.Context) error { return nil }
	response = app.Handle(httptest.NewRecorder(), request)
	if response.Status != http.StatusOK || string(response.Body) != `{"ok":true}` {
		t.Fatalf("readyz = %d %q, want 200 {\"ok\":true}", response.Status, response.Body)
	}
}

func TestServeConnectionReadTimeout(t *testing.T) {
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		ServeConnection(&App{}, server, nil, Timeouts{Read: 100 * time.Millisecond, Idle: time.Second, Write: time.Second})
		close(done)
	}()
	if _, err := io.WriteString(client, "POST /api/tunnel HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{"); err != nil {
		t.Fatalf("writing the partial request: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeConnection did not enforce the body read timeout")
	}
	_ = client.Close()
}
