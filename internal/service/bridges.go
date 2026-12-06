package service

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/analytics"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// AttachKind is the result kind for attach.
type AttachKind uint8

const (
	// AttachAttached means attach succeeded.
	AttachAttached AttachKind = iota
	// AttachError means attach was rejected.
	AttachError
)

// MaxPendingBridges bounds unauthenticated bridge upgrades per tunnel.
const MaxPendingBridges = 32

// ErrTooManyPendingBridges means the per-tunnel pending bridge limit was reached.
var ErrTooManyPendingBridges = errors.New("too many pending bridge connections")

// AttachFollowup is what attach read and bookkeeping needs.
// AlarmKnown false means this attach did not read the alarm (single-machine path), so bookkeeping reads it on demand.
type AttachFollowup struct {
	AlarmKnown bool
	Alarm      *uint64
}

// Attach is the result of an attach.
type Attach struct {
	Kind     AttachKind
	Session  string
	Routes   []string
	Followup AttachFollowup
	// Code and Reason are set only when Kind == AttachError.
	Code   string
	Reason string
}

// RouteKind is the destination kind for a public connection.
type RouteKind uint8

const (
	// RouteBridge means the connection goes to a bridge.
	RouteBridge RouteKind = iota
	// RouteRejected means this machine has no bridge that can serve it.
	RouteRejected
)

// Route is the destination of a public connection.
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
	// TunnelExists and Outcome are meaningful only when Kind == RouteRejected.
	TunnelExists bool
	Outcome      string
}

// VisitorSlot is this public connection's position in a bridge's visitors count; it is returned on release.
// Go has no destructor, so the consumer must call Release explicitly.
type VisitorSlot struct {
	visitors *atomic.Int64
	once     sync.Once
}

// Release returns the count held by this connection.
func (slot *VisitorSlot) Release() {
	slot.once.Do(func() { slot.visitors.Add(-1) })
}

// lockForAttach locks a tunnel for attach and reads the record and alarm together.
// In single-machine mode this machine is the only writer, so it is equivalent to Lock and does not read the alarm separately.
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

// Exists reports whether a tunnel exists, for WebSocket upgrades.
func (s *Service) Exists(ctx context.Context, id string) (bool, error) {
	entry := s.Entry(id)
	state, err := s.LockRoutable(ctx, entry)
	if err != nil {
		return false, err
	}
	defer entry.Unlock()
	return state.Record() != nil, nil
}

// PendingBridges returns how many registered bridges for id have not attached or detached.
func (s *Service) PendingBridges(ctx context.Context, id string) (int, error) {
	entry := s.Entry(id)
	state, err := s.LockRoutable(ctx, entry)
	if err != nil {
		return 0, err
	}
	defer entry.Unlock()
	pending := 0
	for _, bridge := range state.bridges {
		snapshot := bridge.Snapshot()
		if !snapshot.Attached && !snapshot.Detached {
			pending++
		}
	}
	return pending, nil
}

// AuthorizeBridge verifies an optional HTTP bearer token before the upgrade.
func (s *Service) AuthorizeBridge(ctx context.Context, id string, token string) (bool, error) {
	entry := s.Entry(id)
	state, err := s.LockRoutable(ctx, entry)
	if err != nil {
		return false, err
	}
	defer entry.Unlock()
	rec := state.Record()
	if rec == nil {
		return false, nil
	}
	return crypto.TokenMatches(token, rec.TokenHash), nil
}

// RegisterBridge registers a bridge that is not attached yet.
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
	pending := 0
	for _, existing := range state.bridges {
		snapshot := existing.Snapshot()
		if !snapshot.Attached && !snapshot.Detached {
			pending++
		}
	}
	if pending >= MaxPendingBridges {
		return nil, ErrTooManyPendingBridges
	}
	// Done uses the cancellation signal channel directly: Go's context needs no extra goroutine forwarding,
	// which would leave one resident goroutine per bridge until the session is canceled.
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
		sendDone:       make(chan struct{}),
	}
	bridge.SeenAt.Store(now)
	bridge.SentAt.Store(Ticks())
	state.bridges = append(state.bridges, bridge)
	// Check under the same entry lock as drain so no bridge is missed.
	if s.draining.Load() {
		sendDrain(bridge, drainReason)
	}
	return bridge, nil
}

// Attach handles an attach for a registered bridge.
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
	if !current.CertificateReadyAt(s.Clock.NowMS()) {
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
	// Routes are exclusive across machines too: if any machine named by the mesh table still holds one of them, it is a conflict.
	// Two machines attaching the same route at the same instant may both succeed; afterwards visitors go to the newer one, and the old one keeps only local visitors.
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
	// From the moment the client hears `attached`, another machine may send visitors here.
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

// AfterAttach books an attach: records the connection on the record (lastConnectedAt, at most once per
// LastConnectedIntervalMS) and checks renewal. It never slows down or breaks attach; failures are retried
// on the next attach or alarm.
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
	// Take the slot before the entry lock so routing does not block waiting for a slot.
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
	// Once the record closure reaches this point it returns true: even when lastConnectedAt is still fresh and no
	// database write happened, the slot is held until BOOKKEEPING_PACE so bookkeeping without a write cannot bypass the limit.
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

// ReportActive reports tunnel.active at most once per interval per bridge, piggybacking on the client's ping.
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

// publishDisconnected reports bridge.disconnected.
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

// BridgeClosed cleans up after a bridge socket closes.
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
	// A bridge that never attached has nothing to clean up; a retired bridge was already cleaned up when retired.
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

// retireStale retires attached bridges whose client has disappeared.
//
// When a client vanishes silently (sleep, network change), the socket stays open until TCP notices, often for a long time.
// Until then the bridge holds its routes, gives a reconnecting client route_conflict, and swallows every public connection routed to it.
//
// This path (and bridges that are closing) does not write records: the stored state is only a reference (the API computes from live bridges),
// so it is set online and lastConnectedAt written only on attach, and not changed when a bridge goes away.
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

// Sweep retires silent bridges on all tunnels.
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

// Route selects a bridge for a public connection and registers the connection.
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
	if !current.CertificateReadyAt(s.Clock.NowMS()) {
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

// bridgesHaveChannel reports whether any bridge on this entry has a connection number in use.
func (state *EntryState) bridgesHaveChannel(conn uint32) bool {
	for _, bridge := range state.bridges {
		if bridge.HasChannel(conn) {
			return true
		}
	}
	return false
}

// CloseDeleted closes this machine's bridges for a tunnel deleted elsewhere and forgets its cached record;
// it reports whether this machine had any bridges.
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

// HeldRoutes returns the routes held by this machine's live bridges for a tunnel, for conflict checks by other machines.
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

// CloseDeletedTunnels closes bridges for deleted tunnels that this machine still serves when the deletion
// may have been missed (mesh link down).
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

// Drain tells every bridge to reconnect elsewhere (a drain message followed by close 1012); bridges arriving
// afterwards are notified as soon as they register.
//
// Sending all at once would make every bridge hit its destination machine within a quarter second (the client's
// first retry), far above what one machine can attach at once, so they are spread at DRAIN_RATE per second.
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

// IsDraining reports whether the server is shutting down.
func (s *Service) IsDraining() bool {
	return s.draining.Load()
}

// ExpiringCertificates returns the number of certificates on this machine with attached bridges whose expiry is
// before `before` (or already past), for metrics: renewals that keep failing show up here weeks before visitors notice.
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

// BridgeCount returns the number of attached bridges on this machine.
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

// RegisteredBridges returns all registered bridges on this machine (attached and not attached).
func (s *Service) RegisteredBridges() int {
	count := 0
	for _, entry := range s.Entries() {
		entry.mu.Lock()
		count += len(entry.state.bridges)
		entry.mu.Unlock()
	}
	return count
}

// sendDrain tells a bridge to reconnect elsewhere: a drain text frame followed by close 1012.
func sendDrain(bridge *Bridge, reason string) {
	message, err := json.Marshal(map[string]string{"type": "drain", "reason": reason})
	if err != nil {
		message = []byte(`{"type":"drain","reason":"server restarting"}`)
	}
	bridge.TrySend(Outbound{Kind: OutboundText, Text: string(message)})
	bridge.Close(1012, reason)
}

// containsDot reports whether the string contains a dot.
func containsDot(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] == '.' {
			return true
		}
	}
	return false
}
