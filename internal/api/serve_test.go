package api

import (
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
)

// TestShutdownZeroValueWorks 锁定「零值可用」：`App` 只用结构字面量构造时 `Shutdown` 必须能工作。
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

// TestCloseImpliesDrain 对齐上游 `Shutdown::close`：先取消 draining，再取消 closing。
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

// TestServeConnectionServesHTTP11 在一条普通 TCP 连接上跑一条 HTTP/1.1 请求。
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
		ServeConnection(app, conn, conn.RemoteAddr())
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

// TestServeConnectionReleasesTokenAfterShutdown 锁定连接计数只在连接真正结束后归零。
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
		ServeConnection(app, conn, conn.RemoteAddr())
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

// TestServeRedirectHealthAndLocation 锁定 80 端口的两个分支：健康检查与到 HTTPS 的 301。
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
		ServeRedirect("selvage-tunnel.test", conn)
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

// testApp 建出只带服务句柄的 `App`：`/health` 不碰数据库，其余路径都不在本次断言里。
// Store 传 nil：这些用例只覆盖连接生命周期与响应写出，不读存储（对齐 `service.New` 的零依赖构造）。
func testApp(t *testing.T) *App {
	t.Helper()
	return &App{Service: service.New("selvage-tunnel.test", nil, clock.NewSystem(), nil)}
}
