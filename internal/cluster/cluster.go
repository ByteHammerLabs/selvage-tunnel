// Package cluster 对齐上游 cluster.rs：多台机器共用一个数据库时，访客落到最近的一台；
// 那台若没有该路由的 bridge，就通过私有网把连接转发给持有它的机器（一行头 + ClientHello +
// 双向原样拷贝）；跨机路由冲突靠问持有者（同一内部监听上的小 HTTP API）解决，
// 删除 / 创建 / 证书变化以 mesh 事件广播。
//
// 内部监听只绑私有网，每条连接都要证明知道共享密钥而不发送它（peer_auth）：
// mesh 链路用挑战应答，转发与控制请求用对字段、时间戳、nonce 的 HMAC，
// 每个 nonce 只接受一次且只在新鲜期内。
package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/limits"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/mesh"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
	inet "github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/peer_auth"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/relay"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

const (
	// Unauthenticated 是同时允许的「尚未证明密钥」的内部连接上限，对齐上游 UNAUTHENTICATED：
	// 每条这样的连接最多占一行头，因此这限住了私有网上任何人能让一台机器持有的东西。
	Unauthenticated = 256
	// MaxHeader 是内部连接首行的长度上限，对齐上游 MAX_HEADER。
	MaxHeader = 1024
)

// 时长常量（上游是 std::time::Duration），逐值锁定。
const (
	// ConnectTimeout 是连到持有者机器的上限，对齐上游 CONNECT_TIMEOUT。
	ConnectTimeout = 3 * time.Second
	// AckTimeout 是收到转发应答的上限，对齐上游 ACK_TIMEOUT：
	// 接收方可能要先从数据库载入 tunnel 才作答。
	AckTimeout = 10 * time.Second
	// ControlTimeout 是控制请求的连接与总时限，对齐上游 CONTROL_TIMEOUT。
	ControlTimeout = 3 * time.Second
	// headerTimeout 是内部连接首行的读取上限，对齐上游字面量 10s。
	headerTimeout = 10 * time.Second
	// controlConnTimeout 是控制连接的总时限，对齐上游字面量 60s。
	controlConnTimeout = 60 * time.Second
	// reconcileDelay 是链路刚建起来后等待多久再做一次删除核对，对齐上游字面量 500ms。
	reconcileDelay = 500 * time.Millisecond
)

var (
	// Log 记录一条日志，level 为 `debug` / `info` / `warn`，对齐上游 tracing 宏。
	Log func(level string, message string, fields map[string]any)
)

// notices 是 mesh 的通知流，对齐上游 `mpsc::UnboundedReceiver<Notice>`。
type notices interface {
	Recv() (mesh.Notice, bool)
}

// Cluster 对齐上游 Cluster：一台机器对集群的视图。
type Cluster struct {
	// MachineID 是本机在 mesh 里的名字。
	MachineID string
	// Region 是本机所属区域。
	Region string
	// Mesh 是共享的位置表与事件流。
	Mesh *mesh.Mesh
	// Stats 是转发计数。
	Stats *api.Stats

	protocol        protocol.Protocol
	secret          *peer_auth.Secret
	nonces          *peer_auth.Nonces
	clock           clock.Clock
	http            *http.Client
	noticesMu       sync.Mutex
	noticeStream    notices
	reconcileQueued atomic.Bool
}

// HeldRoutes 是控制面的响应体，对齐上游 HeldRoutes。
type HeldRoutes struct {
	Routes []string `json:"routes"`
}

// New 对齐上游 Cluster::new：校验 token、建 HTTP 客户端、建 mesh 并留出通知流。
func New(
	machineID string,
	region string,
	token string,
	clk clock.Clock,
	stats *api.Stats,
	config mesh.Config,
	protocolConfig protocol.Protocol,
) (*Cluster, error) {
	if token == "" || strings.IndexFunc(token, unicode.IsSpace) >= 0 {
		return nil, errors.New("INTERNAL_TOKEN must be set (without whitespace) with INTERNAL_LISTEN")
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&stdnet.Dialer{Timeout: ControlTimeout}).DialContext,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       20 * time.Second,
		TLSHandshakeTimeout:   ControlTimeout,
		ResponseHeaderTimeout: ControlTimeout,
	}
	client := &http.Client{Transport: transport, Timeout: ControlTimeout}
	shared, stream := mesh.New(machineID, region, token, clk, config)
	return &Cluster{
		MachineID:    machineID,
		Region:       region,
		Mesh:         shared,
		Stats:        stats,
		protocol:     protocolConfig,
		secret:       peer_auth.NewSecret(token),
		nonces:       &peer_auth.Nonces{},
		clock:        clk,
		http:         client,
		noticeStream: stream,
	}, nil
}

// SetAddress 对齐上游 set_address。
func (c *Cluster) SetAddress(value string) {
	c.Mesh.SetAddress(value)
}

// Address 对齐上游 address。
func (c *Cluster) Address() string {
	return c.Mesh.Address()
}

// checkSender 报告来自 sender 的签名请求是否来自那台机器建链的地方，对齐上游 check_sender：
// 由一台本机没有建链的机器签的请求、或来自另一个地址的请求，都拒绝。
func (c *Cluster) checkSender(sender string, connection netip.AddrPort) error {
	address, ok := c.Mesh.PeerAddress(sender)
	if !ok {
		return fmt.Errorf("%s is not linked", sender)
	}
	if peer, err := netip.ParseAddrPort(address); err == nil &&
		limits.Canonical(peer.Addr()) == limits.Canonical(connection.Addr()) {
		return nil
	}
	return fmt.Errorf("%s is linked at %s, not %s", sender, address, connection)
}

// sign 造出 `<sender> <receiver> <timestamp> <nonce> <proof>`，proof 覆盖 label、这些字段与 fields，
// 对齐上游 sign。
func (c *Cluster) sign(label string, receiver string, fields []string) string {
	timestamp := strconv.FormatUint(c.clock.NowMS(), 10)
	nonce := peer_auth.Nonce()
	parts := []string{label, c.MachineID, receiver, timestamp, nonce}
	parts = append(parts, fields...)
	proof := c.secret.Sign(parts...)
	return c.MachineID + " " + receiver + " " + timestamp + " " + nonce + " " + proof
}

// verify 校验 sign 造出的东西，对齐上游 verify：发给本机、新鲜、未见过、证明正确。
// parts 依次是 sender / receiver / timestamp / nonce / proof。
func (c *Cluster) verify(label string, parts [5]string, fields []string) error {
	sender, receiver, timestamp, nonce, proof := parts[0], parts[1], parts[2], parts[3], parts[4]
	if receiver != c.MachineID {
		return errors.New("signed for another machine")
	}
	now := c.clock.NowMS()
	at, err := strconv.ParseUint(timestamp, 10, 64)
	if err != nil {
		return fmt.Errorf("a signed timestamp: %w", err)
	}
	if !peer_auth.Fresh(at, now) {
		return fmt.Errorf("a stale signature (clock %d, signed %d)", now, at)
	}
	all := []string{label, sender, receiver, timestamp, nonce}
	all = append(all, fields...)
	if !c.secret.Verify(all, proof) {
		return errors.New("a bad signature")
	}
	// 只在 proof 正确后才记账，免得别人把表填满。
	if !c.nonces.FirstUse(nonce, at, now) {
		return errors.New("a replayed signature")
	}
	return nil
}

// OnlineElsewhere 报告别的机器是否有这条 tunnel 的活桥接，供 API 的 state 用，对齐上游 online_elsewhere。
func (c *Cluster) OnlineElsewhere(tunnel string) bool {
	return len(c.Mesh.Holders(tunnel, nil)) > 0
}

// Complete 报告 mesh 是否已与所有对端建好链，对齐上游 `cluster.mesh.complete()`。
func (c *Cluster) Complete() bool {
	return c.Mesh.Complete()
}

// Publish 广播一条隧道事件，对齐上游 `cluster.mesh.publish(event)`。
func (c *Cluster) Publish(event mesh.Event) {
	c.Mesh.Publish(event)
}

// Attached 登记一条本机接上的桥接，对齐上游 `cluster.mesh.attached(...)`。
func (c *Cluster) Attached(tunnel string, bridge uint64, routes []string, attachedAt uint64) {
	c.Mesh.Attached(tunnel, bridge, routes, attachedAt)
}

// Detached 注销一条本机断开的桥接，对齐上游 `cluster.mesh.detached(...)`。
func (c *Cluster) Detached(tunnel string, bridge uint64) {
	c.Mesh.Detached(tunnel, bridge)
}

// Forward 把访客带到持有该路由的机器上，对齐上游 forward；没有机器持有时把连接还给调用方。
// 返回的 bool 为真表示已转发出本机（上游返回 None），为假表示连接原样归还（上游返回 Some）。
func (c *Cluster) Forward(
	ctx context.Context,
	accepted relay.Accepted,
	tunnelID string,
	route string,
	timeouts inet.Timeouts,
) (relay.Accepted, bool) {
	var tried *string
	for attempt := 0; attempt < 2; attempt++ {
		location := c.Mesh.Locate(tunnelID, route, tried)
		if location == nil {
			if attempt == 0 {
				metrics.MeshLookup("miss")
			}
			return accepted, false
		}
		if attempt == 0 {
			metrics.MeshLookup("hit")
		}
		internal, opened, err := c.open(ctx, location, &accepted, tunnelID, route)
		switch {
		case err == nil && opened:
			api.Count(&c.Stats.ForwardedOut)
			splice(accepted, internal, timeouts)
			return relay.Accepted{}, true
		case err == nil:
			metrics.ForwardFailure("refused")
			logDebug("the machine no longer holds the route", map[string]any{
				"tunnel":  tunnelID,
				"route":   route,
				"machine": location.MachineID,
			})
		default:
			reason := metrics.ForwardErrorReason(err)
			metrics.ForwardFailure(reason)
			logWarn("forwarding failed", map[string]any{
				"tunnel":      tunnelID,
				"machine":     location.MachineID,
				"address":     location.Address,
				"error":       err.Error(),
				"error_class": reason,
			})
		}
		api.Count(&c.Stats.ForwardFailures)
		machine := location.MachineID
		tried = &machine
	}
	return accepted, false
}

// open 连上、发头与 ClientHello、等一个应答字节，对齐上游 open；第二个返回值 false 表示被拒绝。
func (c *Cluster) open(
	ctx context.Context,
	location *mesh.Location,
	accepted *relay.Accepted,
	tunnelID string,
	route string,
) (*stdnet.TCPConn, bool, error) {
	dialer := &stdnet.Dialer{Timeout: ConnectTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", location.Address)
	if err != nil {
		if isTimeout(err) {
			return nil, false, errors.New("connecting timed out")
		}
		return nil, false, err
	}
	stream := conn.(*stdnet.TCPConn)
	_ = stream.SetNoDelay(true)
	inet.Keepalive(stream)
	visitor := accepted.Peer.String()
	signed := c.sign(c.protocol.ForwardLabel, location.MachineID, []string{tunnelID, route, visitor})
	split := strings.LastIndex(signed, " ")
	identity := signed[:split]
	proof := signed[split+1:]
	header := make([]byte, 0, 256+len(accepted.Initial))
	header = append(header, c.protocol.ForwardMagic...)
	header = append(header, []byte(identity+" "+tunnelID+" "+route+" "+visitor+" "+proof+"\n")...)
	header = append(header, accepted.Initial...)
	if err := stream.SetWriteDeadline(time.Now().Add(AckTimeout)); err != nil {
		_ = stream.Close()
		return nil, false, err
	}
	if err := writeAll(stream, header); err != nil {
		_ = stream.Close()
		if isTimeout(err) {
			return nil, false, errors.New("sending the header timed out")
		}
		return nil, false, err
	}
	_ = stream.SetWriteDeadline(time.Time{})
	if err := stream.SetReadDeadline(time.Now().Add(AckTimeout)); err != nil {
		_ = stream.Close()
		return nil, false, err
	}
	var answer [1]byte
	read, err := stream.Read(answer[:])
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		_ = stream.Close()
		if isTimeout(err) {
			return nil, false, errors.New("no answer")
		}
		return nil, false, err
	}
	if read == 1 && answer[0] == relay.ForwardAccepted {
		return stream, true, nil
	}
	_ = stream.Close()
	return nil, false, nil
}

// HeldElsewhere 报告别的机器的活桥接是否持有 routes 里的任一条，对齐上游 held_elsewhere。
// 只问 mesh 表里声称持有其中一条的机器，也只认它们的回答：那边的桥接可能已经静默（被问时会被退役）、
func (c *Cluster) HeldElsewhere(ctx context.Context, tunnel string, routes []string) (bool, error) {
	for _, location := range c.Mesh.Holders(tunnel, routes) {
		path := "/internal/tunnel/" + tunnel + "/routes"
		url := "http://" + location.Address + path
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			logWarn("could not ask a machine about its routes", map[string]any{
				"tunnel":  tunnel,
				"machine": location.MachineID,
				"error":   err.Error(),
			})
			continue
		}
		request.Header.Set(c.protocol.ControlAuthHeader, c.sign(c.protocol.ControlLabel, location.MachineID, []string{"GET", path}))
		response, err := c.http.Do(request)
		if err != nil {
			logWarn("could not ask a machine about its routes", map[string]any{
				"tunnel":  tunnel,
				"machine": location.MachineID,
				"error":   err.Error(),
			})
			continue
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			_ = response.Body.Close()
			logWarn("could not ask a machine about its routes", map[string]any{
				"tunnel":  tunnel,
				"machine": location.MachineID,
				"error":   "status " + strconv.Itoa(response.StatusCode),
			})
			continue
		}
		var held HeldRoutes
		decodeErr := json.NewDecoder(response.Body).Decode(&held)
		_ = response.Body.Close()
		if decodeErr != nil {
			logWarn("could not ask a machine about its routes", map[string]any{
				"tunnel":  tunnel,
				"machine": location.MachineID,
				"error":   decodeErr.Error(),
			})
			continue
		}
		for _, route := range held.Routes {
			for _, wanted := range routes {
				if route == wanted {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// View 返回 mesh 对每台机器的视图，供 `/api/admin/stats`，对齐上游 view。
func (c *Cluster) View() map[string]any {
	return c.Mesh.View()
}

// Start 开始发现与连接对端、处理它们广播的东西，对齐上游 start。
// 返回的任务各自阻塞到结束，调用方负责用 goroutine 启动并等待。
func (c *Cluster) Start(svc *service.Service) []func() {
	logInfo("joining the mesh", map[string]any{
		"machine": c.MachineID,
		"region":  c.Region,
		"address": c.Address(),
		"epoch":   c.Mesh.Epoch,
	})
	tasks := []func(){c.Mesh.Run}
	c.noticesMu.Lock()
	stream := c.noticeStream
	c.noticeStream = nil
	c.noticesMu.Unlock()
	if stream != nil {
		tasks = append(tasks, func() { runNotices(svc, c, stream) })
	}
	return tasks
}

// Shutdown 在关机时告诉每个对端，让它们在本机的桥接搬走前停止把访客转发过来，对齐上游 shutdown。
func (c *Cluster) Shutdown() {
	c.Mesh.Leave()
}

// isTimeout 报告错误是否是超时，对应上游 tokio::time::error::Elapsed。
func isTimeout(err error) bool {
	var netErr stdnet.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// writeAll 写完整块字节，对齐 `AsyncWriteExt::write_all`。
func writeAll(conn io.Writer, data []byte) error {
	for len(data) > 0 {
		count, err := conn.Write(data)
		if count > 0 {
			data = data[count:]
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// validUTF8 校验头行是不是合法 UTF-8，对齐上游 `str::from_utf8`。
func validUTF8(data []byte) bool {
	return utf8.Valid(data)
}

func logDebug(message string, fields map[string]any) {
	if Log != nil {
		Log("debug", message, fields)
	}
}

func logInfo(message string, fields map[string]any) {
	if Log != nil {
		Log("info", message, fields)
	}
}

func logWarn(message string, fields map[string]any) {
	if Log != nil {
		Log("warn", message, fields)
	}
}
