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

// ServeInternal 接收别的机器来的 mesh 链路、转发访客与控制请求，对齐上游 serve_internal。
// 每条连接先占一个「未认证」名额，证明知道共享密钥后释放。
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
			if err := c.internalConnection(stream, peer, svc, permit); err != nil {
				logDebug("internal connection ended", map[string]any{
					"error": err.Error(),
					"peer":  peer.String(),
				})
			}
		}()
	}
}

// internalConnection 读首行决定这条内部连接是什么，对齐上游 internal_connection。
func (c *Cluster) internalConnection(
	stream *stdnet.TCPConn,
	peer netip.AddrPort,
	svc *service.Service,
	permit func(),
) error {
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
	accepted, err := relay.AcceptWith(stream, stdnet.TCPAddrFromAddrPort(visitorAddress), false, rest)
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

// readHeader 读到首行末尾，最多 MaxHeader 字节、最多 headerTimeout 时间，对齐上游首行读取。
// 读到 '\n' 返回其下标；读满上限或对端关闭都算「没有头」。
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

// serveControl 在一条内部连接上跑 HTTP/1，处理控制请求，对齐上游 hyper serve_connection。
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

// control 处理一条控制请求，对齐上游 control：先验签，再按路径作答。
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

// writeResponse 把 api.Response 写回连接，对齐上游响应写回。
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

// splice 在访客与转发目标之间双向拷贝，直到两边都结束、任一侧出错或连接静默过久，对齐上游 splice。
func splice(accepted relay.Accepted, internal *stdnet.TCPConn, timeouts inet.Timeouts) {
	visitor := accepted.Conn
	if err := inet.Splice(visitor, internal, timeouts); err != nil {
		logDebug("forwarded connection ended", map[string]any{"error": err.Error()})
		// 对端机器重置了连接（桥接重置或消失）、访客重置、或静默过久：两边都重置。
		if conn, ok := visitor.(*stdnet.TCPConn); ok {
			_ = conn.SetLinger(0)
		}
		_ = internal.SetLinger(0)
	}
}

// releaseOnce 把释放动作包成只生效一次，对应上游 permit 被 move 且只 drop 一次。
func releaseOnce(release func()) func() {
	var once sync.Once
	return func() { once.Do(release) }
}

// singleListener 只交出同一条连接，对齐上游只服务一条连接的 serve_connection。
type singleListener struct {
	conn   stdnet.Conn
	served atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func newSingleListener(conn stdnet.Conn) *singleListener {
	return &singleListener{conn: conn, closed: make(chan struct{})}
}

// Accept 第一次返回这条连接，之后阻塞到 Close。
func (listener *singleListener) Accept() (stdnet.Conn, error) {
	if listener.served.CompareAndSwap(false, true) {
		return listener.conn, nil
	}
	<-listener.closed
	return nil, stdnet.ErrClosed
}

// Close 结束 Accept 的等待。
func (listener *singleListener) Close() error {
	listener.once.Do(func() { close(listener.closed) })
	return nil
}

// Addr 返回这条连接的本地地址。
func (listener *singleListener) Addr() stdnet.Addr {
	return listener.conn.LocalAddr()
}
