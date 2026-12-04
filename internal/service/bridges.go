package service

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/analytics"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// AttachKind 是 attach 的结果种类，对齐上游 Attach 的变体（D95）。
type AttachKind uint8

const (
	// AttachAttached 表示附着成功。
	AttachAttached AttachKind = iota
	// AttachError 表示附着被拒。
	AttachError
)

// AttachFollowup 是 attach 读到、记账时要用的东西，对齐上游 AttachFollowup。
// AlarmKnown 为 false 表示这次 attach 没读到 alarm（单机路径），记账时按需再读。
type AttachFollowup struct {
	AlarmKnown bool
	Alarm      *uint64
}

// Attach 是 attach 的结果，对齐上游 Attach。
type Attach struct {
	Kind     AttachKind
	Session  string
	Routes   []string
	Followup AttachFollowup
	// Code 与 Reason 只在 Kind == AttachError 时有值。
	Code   string
	Reason string
}

// RouteKind 是公共连接去向的种类，对齐上游 Route 的变体（D95）。
type RouteKind uint8

const (
	// RouteBridge 表示这条连接交给某条桥接。
	RouteBridge RouteKind = iota
	// RouteRejected 表示本机没有可服务的桥接。
	RouteRejected
)

// Route 是一条公共连接的去向，对齐上游 Route。
type Route struct {
	Kind     RouteKind
	Bridge   *Bridge
	Conn     uint32
	TunnelID string
	Finish   *Finish
	Abort    <-chan struct{}
	Inbound  *InboundQueue
	BytesOut *atomic.Uint64
	Slot     *VisitorSlot
	// TunnelExists 与 Outcome 只在 Kind == RouteRejected 时有意义。
	TunnelExists bool
	Outcome      string
}

// VisitorSlot 是这条公共连接在桥接 visitors 计数里的位置，释放时归还，对齐上游 VisitorSlot。
// 差异（D94）：Go 没有 Drop，消费方必须显式 Release。
type VisitorSlot struct {
	visitors *atomic.Int64
	once     sync.Once
}

// Release 归还这条连接占用的计数。
func (slot *VisitorSlot) Release() {
	slot.once.Do(func() { slot.visitors.Add(-1) })
}

// lockForAttach 为 attach 锁住一条 tunnel，并把记录与 alarm 一次读回，对齐上游 lock_for_attach。
// 单机是唯一写者，等价于 Lock，且不额外读 alarm（记账时按需再读）。
func (s *Service) lockForAttach(ctx context.Context, entry *Entry) (*EntryState, AttachFollowup, error) {
	if s.Cluster() == nil {
		state, err := s.Lock(ctx, entry)
		if err != nil {
			return nil, AttachFollowup{}, err
		}
		return state, AttachFollowup{}, nil
	}
	return s.lockForAttachCluster(ctx, entry)
}

// Exists 报告 tunnel 是否存在，供 WebSocket upgrade 用，对齐上游 exists。
func (s *Service) Exists(ctx context.Context, id string) (bool, error) {
	entry := s.Entry(id)
	state, err := s.LockRoutable(ctx, entry)
	if err != nil {
		return false, err
	}
	defer entry.Unlock()
	return state.Record() != nil, nil
}

// RegisterBridge 登记一条尚未附着的桥接，对齐上游 register_bridge。
func (s *Service) RegisterBridge(
	ctx context.Context,
	id string,
	tx chan Outbound,
	client ClientInfo,
) (*Bridge, error) {
	entry := s.Entry(id)
	state, err := s.LockRoutable(ctx, entry)
	if err != nil {
		return nil, err
	}
	defer entry.Unlock()
	if state.Record() == nil {
		return nil, nil
	}
	// Done 直接取取消信号的通道：上游用 CancellationToken，Go 的 context 无需额外 goroutine 转发，
	// 否则每条桥接都会留下一个等到会话取消才退出的协程（会话正常结束时上游没有这样的常驻任务）。
	cancelCtx, cancel := context.WithCancel(context.Background())
	now := s.Now()
	bridge := &Bridge{
		ID:             s.nextBridge.Add(1),
		Tx:             tx,
		Cancel:         cancel,
		Done:           cancelCtx.Done(),
		Client:         client,
		InboundBudget:  NewBudget(BridgeBudget),
		OutboundBudget: NewBudget(OutboundBudget),
		Buffer:         s.buffer(),
		channels:       make(map[uint32]*ChannelHandle),
		txOpen:         true,
	}
	bridge.SeenAt.Store(now)
	bridge.SentAt.Store(Ticks())
	state.bridges = append(state.bridges, bridge)
	// 与 drain 在同一把条目锁下检查，保证不漏掉任何桥接。
	if s.draining.Load() {
		sendDrain(bridge, drainReason)
	}
	return bridge, nil
}

// Attach 处理一条已登记桥接的 attach，对齐上游 attach。
func (s *Service) Attach(
	ctx context.Context,
	id string,
	bridge *Bridge,
	token string,
	routes []string,
	maxConns *uint64,
) (Attach, error) {
	entry := s.Entry(id)
	state, followup, err := s.lockForAttach(ctx, entry)
	if err != nil {
		return Attach{}, err
	}
	defer entry.Unlock()
	rec := state.Record()
	if rec == nil {
		return Attach{Kind: AttachError, Code: "bad_token", Reason: "bad token"}, nil
	}
	current := *rec
	if !crypto.TokenMatches(token, current.TokenHash) {
		return Attach{Kind: AttachError, Code: "bad_token", Reason: "bad token"}, nil
	}
	if !current.CertificateReady() {
		return Attach{Kind: AttachError, Code: "cert_not_ready", Reason: "certificate not ready"}, nil
	}
	if len(routes) == 0 {
		return Attach{Kind: AttachError, Code: "invalid_route", Reason: "invalid route"}, nil
	}
	for _, route := range routes {
		if !isValidRoute(route) {
			return Attach{Kind: AttachError, Code: "invalid_route", Reason: "invalid route"}, nil
		}
	}
	s.retireStale(state)
	held := 0
	for _, candidate := range state.attached() {
		if candidate.ID == bridge.ID {
			continue
		}
		held += len(candidate.Snapshot().Routes)
	}
	if held+len(routes) > MaxTunnelRoutes {
		return Attach{Kind: AttachError, Code: "too_many_routes", Reason: "too many routes"}, nil
	}
	conflict := false
	for _, candidate := range state.bridges {
		if candidate.ID == bridge.ID {
			continue
		}
		for _, route := range routes {
			if candidate.Claims(route) {
				conflict = true
				break
			}
		}
		if conflict {
			break
		}
	}
	if conflict {
		return Attach{Kind: AttachError, Code: "route_conflict", Reason: "route conflict"}, nil
	}
	// 路由在多机之间也独占：mesh 表点名要问的机器里，只要有一台仍持有其中一条就是冲突。
	// 两台机器在同一瞬间 attach 同一条路由可能都成功；此后访客会落到更新的那台，旧的只留本区域的访客。
	if cluster := s.Cluster(); cluster != nil {
		held, err := cluster.HeldElsewhere(ctx, id, routes)
		if err != nil {
			s.logWarn(ctx, "could not ask the other machines about routes", "tunnel", id, "error", err.Error())
		} else if held {
			return Attach{Kind: AttachError, Code: "route_conflict", Reason: "route conflict"}, nil
		}
	}
	now := s.Now()
	session := "sess_" + crypto.UUID()
	bridge.stateMu.Lock()
	bridge.state.Attached = true
	bridge.state.Session = session
	bridge.state.Routes = append([]string{}, routes...)
	if maxConns != nil {
		value := *maxConns
		bridge.state.MaxConns = &value
	} else {
		bridge.state.MaxConns = nil
	}
	bridge.state.AttachedAt = now
	bridge.state.ActiveAt = now
	bridge.stateMu.Unlock()
	bridge.Touch(now)
	// 客户端听到 `attached` 的那一刻起，别的机器就可能把访客送到这里。
	if cluster := s.Cluster(); cluster != nil {
		cluster.Attached(id, bridge.ID, routes, now)
	}
	connected := map[string]any{
		"tunnel_id":   current.ID,
		"session_id":  session,
		"route_count": len(routes),
	}
	for key, value := range bridge.Client.Fields() {
		connected[key] = value
	}
	s.publish("bridge.connected", connected)
	s.publish("tunnel.active", map[string]any{
		"tunnel_id":        current.ID,
		"session_id":       session,
		"route_count":      len(routes),
		"connected_ms":     0,
		"open_connections": 0,
	})
	return Attach{
		Kind:     AttachAttached,
		Session:  session,
		Routes:   append([]string{}, routes...),
		Followup: followup,
	}, nil
}

// AfterAttach 是 attach 的记账：把连接记到记录上（lastConnectedAt，最多每
// LastConnectedIntervalMS 一次），并检查续期。它不拖慢也不弄挂 attach，
// 失败会在下次 attach 或 alarm 时重来，对齐上游 after_attach。
func (s *Service) AfterAttach(ctx context.Context, id string, bridge *Bridge, followup AttachFollowup) {
	recent := func(rec *record.StoredTunnel, now uint64) bool {
		if rec.State != protocol.TunnelOnline || rec.LastConnectedAt == nil {
			return false
		}
		at, ok := clock.ParseISO(*rec.LastConnectedAt)
		return ok && saturatingSub(now, at) < LastConnectedIntervalMS
	}
	entry := s.Entry(id)
	writes := !followup.AlarmKnown
	if !writes {
		entry.mu.Lock()
		rec := entry.state.Record()
		writes = rec == nil || !recent(rec, s.Now())
		entry.mu.Unlock()
	}
	// 先取槽位再拿条目锁，路由不会因为等槽位而阻塞。
	slot := false
	if writes {
		select {
		case s.bookkeeping <- struct{}{}:
			slot = true
		case <-ctx.Done():
			return
		}
	}
	started := time.Now()
	wrote := false
	entry.mu.Lock()
	rec := entry.state.Record()
	if rec == nil || !bridge.IsAttached() {
		entry.mu.Unlock()
		if slot {
			<-s.bookkeeping
		}
		return
	}
	now := s.Now()
	var stored record.StoredTunnel
	if recent(rec, now) {
		stored = *rec
	} else {
		connectedAt := clock.ISO(now)
		stored = *rec
		stored.State = protocol.TunnelOnline
		stored.LastConnectedAt = &connectedAt
		if err := s.save(ctx, &entry.state, stored); err != nil {
			s.logWarn(ctx, "could not record the connection", "tunnel", id, "error", err.Error())
		}
	}
	// 上游 record 闭包只要走到这里就返回 true：即使 lastConnectedAt 仍新鲜、
	// 没有真正写库，也占用槽位到 BOOKKEEPING_PACE，避免无写库的记账绕过限速。
	wrote = true
	if err := s.onAttached(ctx, &entry.state, stored, followup.Alarm, followup.AlarmKnown); err != nil {
		s.logWarn(ctx, "renewal check on attach failed", "tunnel", id, "error", err.Error())
	}
	entry.mu.Unlock()
	if slot {
		if wrote {
			go func() {
				time.Sleep(time.Until(started.Add(bookkeepingPace)))
				<-s.bookkeeping
			}()
		} else {
			<-s.bookkeeping
		}
	}
}

// ReportActive 每条桥接每个间隔最多上报一次 tunnel.active，搭在客户端的 ping 上，
// 对齐上游 report_active。
func (s *Service) ReportActive(id string, bridge *Bridge) {
	now := s.Now()
	bridge.stateMu.Lock()
	if saturatingSub(now, bridge.state.ActiveAt) < analytics.ActiveIntervalMS {
		bridge.stateMu.Unlock()
		return
	}
	bridge.state.ActiveAt = now
	snapshot := bridge.state.snapshot()
	bridge.stateMu.Unlock()
	s.publish("tunnel.active", map[string]any{
		"tunnel_id":        id,
		"session_id":       snapshot.Session,
		"route_count":      len(snapshot.Routes),
		"connected_ms":     saturatingSub(now, snapshot.AttachedAt),
		"open_connections": bridge.OpenChannels(),
	})
}

// publishDisconnected 上报 bridge.disconnected，对齐上游 publish_disconnected。
func (s *Service) publishDisconnected(id string, snapshot *BridgeState, code uint16, clean bool) {
	if snapshot.Session == "" {
		return
	}
	s.publish("bridge.disconnected", map[string]any{
		"tunnel_id":   id,
		"session_id":  snapshot.Session,
		"route_count": len(snapshot.Routes),
		"duration_ms": saturatingSub(s.Now(), snapshot.AttachedAt),
		"code":        code,
		"clean":       clean,
	})
}

// BridgeClosed 清理一条桥接 socket 关闭后的状态，对齐上游 bridge_closed。
func (s *Service) BridgeClosed(ctx context.Context, id string, bridge *Bridge, code uint16, clean bool) error {
	entry := s.Entry(id)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	state := &entry.state
	kept := state.bridges[:0]
	for _, candidate := range state.bridges {
		if candidate.ID != bridge.ID {
			kept = append(kept, candidate)
		}
	}
	state.bridges = kept
	snapshot := bridge.Snapshot()
	// 从没附着过的桥接没有可清理的；被退役的已在退役时清理过。
	if !snapshot.Attached || snapshot.Detached {
		return nil
	}
	bridge.stateMu.Lock()
	bridge.state.Detached = true
	bridge.stateMu.Unlock()
	bridge.FinishChannels(OutcomeBridgeDisconnected)
	s.publishDisconnected(id, &snapshot, code, clean)
	if cluster := s.Cluster(); cluster != nil {
		cluster.Detached(id, bridge.ID)
	}
	return nil
}

// retireStale 退役客户端已经消失的附着桥接，对齐上游 retire_stale。
//
// 客户端无声消失（休眠、换网络）时 socket 会一直开着，直到 TCP 发现，可能要很久。
// 在那之前这条桥接会占着路由，让客户端重连时拿到 route_conflict，并吞掉路由给它的每条公共连接。
//
// 这里（以及正在关闭的桥接）都不写记录：库里的 state 只是参考（API 从活桥接算），
// 因此它只在附着时被置为 online 并写入 lastConnectedAt，桥接走了也不再改。
func (s *Service) retireStale(state *EntryState) {
	now := s.Now()
	var id string
	if state.record != nil {
		id = state.record.ID
	}
	for _, bridge := range state.bridges {
		if !bridge.IsAttached() {
			continue
		}
		seen := bridge.SeenAt.Load()
		if saturatingSub(now, seen) <= StaleBridgeMS {
			continue
		}
		bridge.stateMu.Lock()
		bridge.state.Detached = true
		snapshot := bridge.state.snapshot()
		bridge.stateMu.Unlock()
		bridge.FinishChannels(OutcomeBridgeDisconnected)
		bridge.Close(1001, "idle timeout")
		if id != "" {
			s.publishDisconnected(id, &snapshot, 1001, false)
			if cluster := s.Cluster(); cluster != nil {
				cluster.Detached(id, bridge.ID)
			}
		}
	}
}

// Sweep 退役所有 tunnel 上静默的桥接，对齐上游 sweep（Durable Object 只懒执行）。
func (s *Service) Sweep(ctx context.Context) error {
	for _, entry := range s.Entries() {
		entry.mu.Lock()
		state := &entry.state
		if len(state.bridges) != 0 {
			s.retireStale(state)
		}
		entry.mu.Unlock()
	}
	s.CollectIdle()
	return nil
}

// Route 为一条公共连接挑选桥接并登记这条连接，对齐上游 route。
func (s *Service) Route(ctx context.Context, id string, sni string) (Route, error) {
	entry := s.Entry(id)
	state, err := s.LockRoutable(ctx, entry)
	if err != nil {
		return Route{}, err
	}
	defer entry.Unlock()
	rec := state.Record()
	if rec == nil {
		return Route{Kind: RouteRejected, TunnelExists: false, Outcome: "no_bridge"}, nil
	}
	current := *rec
	var route *string
	if sni == current.Hostname {
		value := "@"
		route = &value
	} else if suffix := "." + current.Hostname; len(sni) > len(suffix) &&
		sni[len(sni)-len(suffix):] == suffix {
		value := sni[:len(sni)-len(suffix)]
		route = &value
	}
	s.retireStale(state)
	outcome := "no_bridge"
	if !current.CertificateReady() {
		outcome = "certificate_not_ready"
	} else if route == nil {
		outcome = "unknown_route"
	} else if containsDot(*route) {
		outcome = "unknown_route"
	}
	var bridge *Bridge
	if route != nil {
		for _, candidate := range state.bridges {
			if candidate.Claims(*route) {
				bridge = candidate
				break
			}
		}
	}
	if bridge == nil || outcome != "no_bridge" {
		return Route{Kind: RouteRejected, TunnelExists: true, Outcome: outcome}, nil
	}
	limits := s.BridgeLimits()
	tunnelConns := int64(0)
	for _, candidate := range state.bridges {
		tunnelConns += candidate.Visitors.Load()
	}
	if bridge.Visitors.Load() >= int64(bridge.ConnLimit(limits.ConnsPerBridge)) ||
		tunnelConns >= int64(limits.ConnsPerTunnel) {
		return Route{Kind: RouteRejected, TunnelExists: true, Outcome: "too_many_connections"}, nil
	}
	var conn uint32
	for {
		candidate := state.sequence
		state.sequence++
		if candidate != 0 && !state.bridgesHaveChannel(candidate) {
			conn = candidate
			break
		}
	}
	bridge.Visitors.Add(1)
	slot := &VisitorSlot{visitors: &bridge.Visitors}
	finish, abort := NewFinish()
	inbound := NewInboundQueue()
	bytesOut := new(atomic.Uint64)
	bridge.AddChannel(conn, &ChannelHandle{
		Inbound:  inbound,
		Finish:   finish,
		BytesOut: bytesOut,
		Budget:   NewBudget(ChannelBudget),
	})
	channel := bridge.Channel(conn)
	channel.DrainedAt.Store(Ticks())
	return Route{
		Kind:     RouteBridge,
		Bridge:   bridge,
		Conn:     conn,
		TunnelID: current.ID,
		Finish:   finish,
		Abort:    abort,
		Inbound:  inbound,
		BytesOut: bytesOut,
		Slot:     slot,
	}, nil
}

// bridgesHaveChannel 报告本条目上是否有桥接已占用某连接编号，对齐上游 channels.contains_key 的遍历。
func (state *EntryState) bridgesHaveChannel(conn uint32) bool {
	for _, bridge := range state.bridges {
		if bridge.HasChannel(conn) {
			return true
		}
	}
	return false
}

// CloseDeleted 关掉本机属于一条（在别处被删的）tunnel 的桥接，并忘掉它的缓存记录；
// 返回本机是否本来有桥接，对齐上游 close_deleted。
func (s *Service) CloseDeleted(ctx context.Context, id string) (bool, error) {
	s.tunnelsMu.Lock()
	entry := s.tunnels[id]
	s.tunnelsMu.Unlock()
	if entry == nil {
		return false, nil
	}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	state := &entry.state
	for _, bridge := range state.bridges {
		bridge.FinishChannels(OutcomeDeleted)
		bridge.Close(1000, "deleted")
	}
	state.loaded = false
	state.record = nil
	state.revision = 0
	return len(state.bridges) > 0, nil
}

// HeldRoutes 返回本机活桥接为一条 tunnel 占着的路由，供别的机器 attach 时查重，
func (s *Service) HeldRoutes(ctx context.Context, id string) ([]string, error) {
	entry := s.Entry(id)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	state := &entry.state
	if len(state.bridges) == 0 {
		return []string{}, nil
	}
	s.retireStale(state)
	routes := make([]string, 0)
	for _, bridge := range state.attached() {
		if bridge.IsClosing() {
			continue
		}
		routes = append(routes, bridge.Snapshot().Routes...)
	}
	return routes, nil
}

// CloseDeletedTunnels 关掉那些「删除可能被漏掉」时（mesh 断链）本机仍在服务的已删 tunnel 的桥接，
// 对齐上游 close_deleted_tunnels。
func (s *Service) CloseDeletedTunnels(ctx context.Context) error {
	live := make([]string, 0)
	for _, entry := range s.Entries() {
		entry.mu.Lock()
		if entry.state.Attached() {
			live = append(live, entry.ID)
		}
		entry.mu.Unlock()
	}
	if len(live) == 0 {
		return nil
	}
	deleted, err := s.Store.DeletedTunnels(ctx, live)
	if err != nil {
		return err
	}
	for _, tunnel := range deleted {
		s.logInfo(ctx, "closing the bridges of a tunnel deleted on another machine", "tunnel", tunnel)
		if _, err := s.CloseDeleted(ctx, tunnel); err != nil {
			return err
		}
	}
	return nil
}

// Drain 让每条桥接到别处重连（drain 消息，随后 close 1012），此后到达的桥接一注册就被通知，
// 对齐上游 drain。
//
// 一次全发的话，所有桥接会在四分之一秒内一起打到它们迁往的机器上（客户端的首次重试），
// 远超一台机器一次能附着的量，因此按 DRAIN_RATE 每秒分批铺开。
func (s *Service) Drain(ctx context.Context) {
	s.draining.Store(true)
	bridges := make([]*Bridge, 0)
	for _, entry := range s.Entries() {
		entry.mu.Lock()
		bridges = append(bridges, entry.state.bridges...)
		entry.mu.Unlock()
	}
	steps := int(drainSpread / drainStep)
	if steps < 1 {
		steps = 1
	}
	perStep := drainRate * int(drainStep/time.Millisecond) / 1000
	if minimum := (len(bridges) + steps - 1) / steps; perStep < minimum {
		perStep = minimum
	}
	if perStep < 1 {
		perStep = 1
	}
	for index := 0; index < len(bridges); index += perStep {
		if index > 0 {
			select {
			case <-time.After(drainStep):
			case <-ctx.Done():
				return
			}
		}
		end := index + perStep
		if end > len(bridges) {
			end = len(bridges)
		}
		for _, bridge := range bridges[index:end] {
			sendDrain(bridge, drainReason)
		}
	}
}

// IsDraining 报告服务器是否已在关机流程中。
func (s *Service) IsDraining() bool {
	return s.draining.Load()
}

// ExpiringCertificates 返回本机有附着桥接、且到期时间早于 before（或已过期）的证书数，
// 供指标用：一直失败的续期会在访客察觉前几周先在这里体现，对齐上游 expiring_certificates。
func (s *Service) ExpiringCertificates(before uint64) int {
	count := 0
	for _, entry := range s.Entries() {
		if !entry.mu.TryLock() {
			continue
		}
		state := &entry.state
		if state.Attached() {
			if rec := state.Record(); rec != nil {
				if expiryText, ready := rec.ReadyExpiry(); ready {
					if expiry, ok := clock.ParseISO(expiryText); ok && expiry < before {
						count++
					}
				}
			}
		}
		entry.mu.Unlock()
	}
	return count
}

// BridgeCount 返回本机附着的桥接数，对齐上游 bridge_count。
func (s *Service) BridgeCount() int {
	count := 0
	for _, entry := range s.Entries() {
		if !entry.mu.TryLock() {
			continue
		}
		count += len(entry.state.attached())
		entry.mu.Unlock()
	}
	return count
}

// RegisteredBridges 返回本机登记的全部桥接数（附着的与没附着的），对齐上游 registered_bridges。
func (s *Service) RegisteredBridges() int {
	count := 0
	for _, entry := range s.Entries() {
		entry.mu.Lock()
		count += len(entry.state.bridges)
		entry.mu.Unlock()
	}
	return count
}

// sendDrain 告诉一条桥接到别处重连：先发 drain 文本帧，再 close 1012，对齐上游 send_drain。
func sendDrain(bridge *Bridge, reason string) {
	message, err := json.Marshal(map[string]string{"type": "drain", "reason": reason})
	if err != nil {
		message = []byte(`{"type":"drain","reason":"server restarting"}`)
	}
	bridge.TrySend(Outbound{Kind: OutboundText, Text: string(message)})
	bridge.Close(1012, reason)
}

// containsDot 报告字符串里是否含点，对齐上游 route.contains('.')。
func containsDot(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] == '.' {
			return true
		}
	}
	return false
}
