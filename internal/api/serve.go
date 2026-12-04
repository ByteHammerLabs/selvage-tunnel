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

// headerReadTimeout 对齐上游 `header_read_timeout`（30s）。
const headerReadTimeout = 30 * time.Second

// keepAliveInterval / keepAliveTimeout 对齐上游 hyper 的 `keep_alive_interval` / `keep_alive_timeout`：
// 对端不再回 ping 的 HTTP/2 连接会被关掉。
const (
	keepAliveInterval = 60 * time.Second
	keepAliveTimeout  = 20 * time.Second
)

// Source 是一条 API 连接的来源地址，对齐上游 `pub struct Source(pub SocketAddr)`。
// 上游把它塞进请求扩展供限流层判定；Go 侧由 `clientAddress` 读取。
type Source struct {
	// Addr 是 PROXY 头的来源或 TCP 对端地址。
	Addr net.Addr
}

// sourceKey 是 `Source` 在请求上下文里的键。
type sourceKey struct{}

// SourceFrom 取出请求的来源地址，对齐上游 `request.extensions().get::<Source>()`。
func SourceFrom(request *http.Request) (Source, bool) {
	source, ok := request.Context().Value(sourceKey{}).(Source)
	return source, ok
}

// clientAddress 解出请求的真实客户端地址，对齐上游 `limits.proxies.client(source.ip(), headers)`：
// 可信代理的 `CF-Connecting-IP` 会被采信。没有来源地址时返回 false，调用方跳过按地址的限流。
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

// addressIP 从 `net.Addr` 取 IP，覆盖 TCP 与 UDP 两种对端地址。
func addressIP(addr net.Addr) (netip.Addr, bool) {
	switch value := addr.(type) {
	case *net.TCPAddr:
		return value.AddrPort().Addr(), true
	case *net.UDPAddr:
		return value.AddrPort().Addr(), true
	}
	return netip.Addr{}, false
}

// ServeConnection 在一条已完成的 TLS 连接上服务 HTTP/1.1 与 HTTP/2，对齐上游 `http::serve_connection`。
//
// 连接计入 `App.Shutdown` 的计数；排空开始后才接受的连接只在 `close` 时被要求收尾，
// 免得它刚连上就被关掉、丢掉第一个请求。
func ServeConnection(app *App, conn net.Conn, source net.Addr) {
	release := app.Shutdown.Connection()
	defer release()
	// 排空开始后才接受的连接只在最后被要求关闭（上游 `late`）。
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
				// 101 已经由升级路径直接写在连接上。
				return
			}
			// 排空中的 HTTP/1.1 连接服务一个请求就关；升级保留自己的头。
			if r.ProtoMajor < 2 && app.Shutdown.Draining() && response.Status != http.StatusSwitchingProtocols {
				response.Header.Set("Connection", "close")
			}
			writeResponse(w, response)
		}),
		ReadHeaderTimeout: headerReadTimeout,
		// `TLSConfig` 为 nil：`Serve` 自动为 `h2` 装配 TLSNextProto，等价上游 `auto::Builder`。
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: keepAliveInterval,
			PingTimeout:     keepAliveTimeout,
		},
		ConnState: func(_ net.Conn, state http.ConnState) {
			// 连接真正结束（含被升级接管）才算收尾，计数不能提前释放。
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
		// 对齐上游 `graceful_shutdown()`：停止接受新请求，等在途请求自己结束。
		_ = server.Shutdown(context.Background())
		<-finished
	}
	_ = listener.Close()
	// 升级的连接已交给 bridge，收尾由它负责，对齐上游把 `io` 移交给升级任务。
	if !hijacked.Load() {
		_ = conn.Close()
	}
}

// ServeRedirect 在一条明文连接上服务 80 端口：健康检查与到 HTTPS 的跳转，对齐上游 `serve_redirect`。
func ServeRedirect(domain string, conn net.Conn) {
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

// writeResponse 把一整块响应写出去，对齐上游把 `Response` 交给 hyper 的写出路径。
func writeResponse(w http.ResponseWriter, response *Response) {
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.Status)
	writeResponseBody(w, response)
}

// writeResponseBody 写出响应体，对齐上游 `serve_connection` 的响应体写回部分（D98）。
// 流式体逐块写出，`io.EOF` 表示正常结束；其它错误说明上游任务提前失败，连接直接关闭
// （不补任何字节），对齐上游「已发出的字节不构成完整文件」。
func writeResponseBody(w http.ResponseWriter, response *Response) {
	if response.Stream != nil {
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

// validHeaderValue 对齐 `HeaderValue::from_str`：可见 ASCII 与水平制表符可入头，其余拒绝。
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

// oneConnListener 把一条已经接受的连接交给 `http.Server`，对齐上游对 `serve_connection` 的用法。
// 第一条 `Accept` 交出连接，之后阻塞到 `Close`：`Serve` 的 accept 循环不应当自己结束。
type oneConnListener struct {
	conn   net.Conn
	mu     sync.Mutex
	used   bool
	once   sync.Once
	closed chan struct{}
}

// Accept 实现 net.Listener。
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

// Close 实现 net.Listener；不关连接，连接的收尾由调用方负责。
func (l *oneConnListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

// Addr 实现 net.Listener。
func (l *oneConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}
