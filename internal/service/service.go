// The Go equivalent of one state machine per tunnel: each tunnel has one Entry whose lock
// serializes changes to its record (like a single-threaded object), and which holds the
// bridges active on this machine.
//
// This package implements only the single-machine, no-cluster tunnel state machine and
// exposes extension points through injected hooks.
//
// Boundary: no HTTP (internal/api), no issuance orchestration (internal/jobs), and no
// WebSocket sessions (internal/bridge).
package service

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/analytics"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/limits"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// Certificate renewal and expiry windows.
const (
	// RenewBeforeMS is how long before expiry renewal starts.
	RenewBeforeMS uint64 = 30 * clock.DayMS
	// ActiveWindowMS: a tunnel with no connection within this window is not renewed and is allowed to expire.
	ActiveWindowMS uint64 = 90 * clock.DayMS
	// RenewalRetryMS is how long to wait before retrying a failed renewal.
	RenewalRetryMS uint64 = clock.HourMS
	// RenewalStaleMS: a renewal running longer than this is considered lost and restarted.
	RenewalStaleMS uint64 = clock.DayMS
	// OrphanMaxAgeMS is the maximum age at which issuance without a job is recovered.
	OrphanMaxAgeMS uint64 = 2 * clock.DayMS
	// RetryFailedMaxAgeMS is how long after a transient failure issuance may be requeued.
	RetryFailedMaxAgeMS uint64 = 7 * clock.DayMS
	// AuthzPendingFixMS is 2026-10-14T06:00:00Z: after this time attempts invalidate leftover pending authorizations.
	AuthzPendingFixMS uint64 = 1_791_957_600_000
	// StaleBridgeMS is how long a bridge may be silent before it is gone: the client pings every HeartbeatMS,
	// and gives up only after IdleTimeoutMS.
	StaleBridgeMS uint64 = protocol.IdleTimeoutMS + protocol.HeartbeatMS
	// MissingTTLMS is how long a 'tunnel not found' cached answer is kept, so scanners and deleted-tunnel clients
	// do not hit the database on every connection.
	MissingTTLMS uint64 = 30_000
	// SafetyTTLMS is the fallback lifetime of cached answers while the mesh is complete, only to bound bugs.
	SafetyTTLMS uint64 = 10 * clock.MinuteMS
	// LastConnectedIntervalMS is the maximum frequency of lastConnectedAt writes during attach.
	LastConnectedIntervalMS uint64 = clock.HourMS
)

// Internal constants used only on the single-machine path.
const (
	// drainRate is how many bridges are told to reconnect per second during shutdown.
	drainRate = 5_000
	// bookkeepingWrites is the maximum number of concurrent attach bookkeeping writes in the database.
	bookkeepingWrites = 10
	// bookkeepingPace is how long one machine holds a bookkeeping slot, limiting writes per minute.
	bookkeepingPace = 2 * time.Second
	// drainReason is the only reason a bridge is drained.
	drainReason = "server restarting"
)

// Duration constants.
const (
	// drainSpread is the longest spread of reconnect notifications during shutdown.
	drainSpread = 5 * time.Second
	// drainStep is the drain step.
	drainStep = 100 * time.Millisecond
	// bridgeCloseGrace is the grace period after close before a non-responsive session is ended.
	bridgeCloseGrace = 5 * time.Second
)

// MaxTunnelRoutes is the maximum number of routes all bridges of one tunnel may declare on this machine.
const MaxTunnelRoutes = 256

// BridgeLimits controls how much one bridge, one tunnel, or this machine may hold.
type BridgeLimits struct {
	// ConnsPerBridge is the concurrent public connection limit for one bridge.
	ConnsPerBridge int
	// ConnsPerTunnel is the concurrent public connection limit for one tunnel.
	ConnsPerTunnel int
	// BufferedBytes is the maximum queued connection data in this machine's memory.
	BufferedBytes int
}

// DefaultBridgeLimits returns the default limits.
func DefaultBridgeLimits() BridgeLimits {
	return BridgeLimits{
		ConnsPerBridge: 256,
		ConnsPerTunnel: 1024,
		BufferedBytes:  256 * 1024 * 1024,
	}
}

// Publisher is the event publishing interface.
// Events are not a wire contract, and payload key order is determined by the Go map; `*analytics.Analytics` satisfies it directly.
type Publisher interface {
	Publish(kind string, payload map[string]any)
}

type ClientInfo = analytics.ClientInfo

// Option configures New, following the internal/store Option convention.
type Option func(*Service)

// WithLogger injects a logging function; slog.Default is the default.
func WithLogger(logf func(ctx context.Context, level slog.Level, msg string, args ...any)) Option {
	return func(service *Service) {
		if logf != nil {
			service.logf = logf
		}
	}
}

// Service is a service handle with shared state.
type Service struct {
	// Domain is the tunnel hostname suffix, lowercased at construction.
	Domain string
	// Store is the persistence layer.
	Store store.Store
	// Clock is the millisecond clock.
	Clock clock.Clock
	// Analytics is the event publishing hook.
	Analytics Publisher
	// Jobs receives a wakeup when a job is added (a capacity-1 notification).
	Jobs chan struct{}
	// Alarms receives a wakeup when an alarm is set (a capacity-1 notification).
	Alarms chan struct{}

	tunnelsMu sync.Mutex
	tunnels   map[string]*Entry

	nextBridge  atomic.Uint64
	generation  atomic.Uint64
	draining    atomic.Bool
	bookkeeping chan struct{}
	clusterPtr  atomic.Pointer[clusterHolder]
	// refreshFailedAt is when the last refresh failed, used for backoff.
	refreshFailedAt atomic.Uint64

	limitsOnce    sync.Once
	limitsValue   BridgeLimits
	timeoutsOnce  sync.Once
	timeoutsValue net.Timeouts
	bufferOnce    sync.Once
	bufferValue   *Budget
	rateLimits    atomic.Pointer[limits.Limits]

	logf func(ctx context.Context, level slog.Level, msg string, args ...any)
}

// New creates a service.
func New(domain string, st store.Store, clk clock.Clock, publisher Publisher, options ...Option) *Service {
	service := &Service{
		Domain:      lowerASCII(domain),
		Store:       st,
		Clock:       clk,
		Analytics:   publisher,
		Jobs:        make(chan struct{}, 1),
		Alarms:      make(chan struct{}, 1),
		tunnels:     make(map[string]*Entry),
		bookkeeping: make(chan struct{}, bookkeepingWrites),
		logf: func(ctx context.Context, level slog.Level, msg string, args ...any) {
			slog.Default().Log(ctx, level, msg, args...)
		},
	}
	for _, option := range options {
		option(service)
	}
	return service
}

// SetTimeouts sets the network timeouts; only the first call takes effect.
func (s *Service) SetTimeouts(timeouts net.Timeouts) {
	s.timeoutsOnce.Do(func() { s.timeoutsValue = timeouts })
}

// Timeouts returns the network timeouts, using defaults when unset.
func (s *Service) Timeouts() net.Timeouts {
	value := net.DefaultTimeouts()
	s.timeoutsOnce.Do(func() { s.timeoutsValue = value })
	return s.timeoutsValue
}

// SetBridgeLimits sets the bridge limits; it must be called before the first bridge registers and only takes effect once.
func (s *Service) SetBridgeLimits(value BridgeLimits) {
	s.limitsOnce.Do(func() { s.limitsValue = value })
}

// BridgeLimits returns the bridge limits, using defaults when unset.
func (s *Service) BridgeLimits() BridgeLimits {
	value := DefaultBridgeLimits()
	s.limitsOnce.Do(func() { s.limitsValue = value })
	return s.limitsValue
}

// SetLimits sets the rate limits; only the first call takes effect.
func (s *Service) SetLimits(rateLimits *limits.Limits) {
	if rateLimits == nil {
		return
	}
	s.rateLimits.CompareAndSwap(nil, rateLimits)
}

// Limits returns the rate limits, or nil when unset, in which case callers skip all rate-limit branches.
func (s *Service) Limits() *limits.Limits {
	return s.rateLimits.Load()
}

// buffer returns this machine's byte budget, created from BridgeLimits on first use.
func (s *Service) buffer() *Budget {
	s.bufferOnce.Do(func() {
		s.bufferValue = NewBudget(uint64(s.BridgeLimits().BufferedBytes))
	})
	return s.bufferValue
}

// BufferedBytes returns the number of connection data bytes currently buffered in memory in both directions.
func (s *Service) BufferedBytes() int {
	return int(s.buffer().Used())
}

// Now returns the current Unix milliseconds.
func (s *Service) Now() uint64 {
	return s.Clock.NowMS()
}

// Entry gets (or creates) the cached entry for a tunnel.
func (s *Service) Entry(id string) *Entry {
	s.tunnelsMu.Lock()
	defer s.tunnelsMu.Unlock()
	if entry, ok := s.tunnels[id]; ok {
		return entry
	}
	entry := &Entry{ID: id}
	s.tunnels[id] = entry
	return entry
}

// Lock locks a tunnel and loads its record on first use.
// The returned EntryState is held by the caller until Entry.Unlock.
func (s *Service) Lock(ctx context.Context, entry *Entry) (*EntryState, error) {
	for {
		entry.mu.Lock()
		// The entry may have just been reclaimed by CollectIdle: swap in the current entry and retry.
		if entry.removed {
			entry.mu.Unlock()
			entry = s.Entry(entry.ID)
			continue
		}
		state := &entry.state
		if !state.loaded {
			loaded, err := s.Store.TunnelWithAlarm(ctx, entry.ID)
			if err != nil {
				entry.mu.Unlock()
				return nil, err
			}
			now := s.Now()
			if loaded != nil {
				state.record = &loaded.Loaded.Record
				state.revision = loaded.Loaded.Revision
				state.alarmAt = loaded.Alarm
				state.alarmReadAt = now
				state.alarmRead = true
			} else {
				state.record = nil
				state.revision = 0
				state.alarmRead = false
				state.alarmAt = nil
			}
			state.loaded = true
			state.checkedAt = now
			state.stale = false
			state.generation = s.generation.Load()
		}
		return state, nil
	}
}

// LockFresh locks a tunnel and ensures the record is current.
// In single-machine mode this machine is the only writer, so the cache cannot be stale and this is equivalent to Lock; injecting a Cluster switches to the reread path.
func (s *Service) LockFresh(ctx context.Context, entry *Entry) (*EntryState, error) {
	if s.Cluster() == nil {
		return s.Lock(ctx, entry)
	}
	return s.lockFreshCluster(ctx, entry)
}

// LockRoutable locks a tunnel for routing.
// In single-machine mode this machine is the only writer, so deletes and updates happen locally and the cache cannot be stale, making this equivalent to Lock;
// injecting a Cluster decides whether to reread based on stale / generation / TTL.
func (s *Service) LockRoutable(ctx context.Context, entry *Entry) (*EntryState, error) {
	if s.Cluster() == nil {
		return s.Lock(ctx, entry)
	}
	return s.lockRoutableCluster(ctx, entry)
}

// CollectIdle reclaims cached entries with no users, no bridges, and no recent read.
// This keeps 'tunnel not found' answers for MissingTTLMS without accumulating entries for scanners.
//
// Go has no reference counting, so this uses Entry.removed plus TryLock and read-time approximation;
// entries that cannot be locked or still have bridges are kept, and Lock heals a caller holding a reclaimed entry.
func (s *Service) CollectIdle() {
	now := s.Now()
	s.tunnelsMu.Lock()
	defer s.tunnelsMu.Unlock()
	for id, entry := range s.tunnels {
		if !entry.mu.TryLock() {
			continue
		}
		state := &entry.state
		idle := len(state.bridges) == 0 &&
			(!state.loaded || saturatingSub(now, state.checkedAt) >= MissingTTLMS)
		if idle {
			entry.removed = true
			delete(s.tunnels, id)
		}
		entry.mu.Unlock()
	}
}

// Expire marks a cached entry as changed by another machine;
// the cached copy remains for when the database is unreachable. Does nothing when there is no local cache.
func (s *Service) Expire(ctx context.Context, id string) error {
	s.tunnelsMu.Lock()
	entry := s.tunnels[id]
	s.tunnelsMu.Unlock()
	if entry == nil {
		return nil
	}
	entry.mu.Lock()
	entry.state.stale = true
	entry.mu.Unlock()
	return nil
}

// ForgetCachedAnswers increments generation so 'not found' and 'not ready' cached answers are reread.
func (s *Service) ForgetCachedAnswers() {
	s.generation.Add(1)
}

// jobAdded wakes this machine's job runner and tells other machines to wake theirs.
func (s *Service) jobAdded() {
	notify(s.Jobs)
	s.announce("job_enqueued", "")
}

// NotifyJobs wakes only this machine's job runner: JobEnqueued messages broadcast by other machines
// go through here and must not broadcast again, or they would wake each other.
func (s *Service) NotifyJobs() {
	notify(s.Jobs)
}

// alarmSet wakes the alarm loop.
func (s *Service) alarmSet() {
	notify(s.Alarms)
}

// notify implements a capacity-1 notification channel: drop when full.
func notify(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// Invalidate forgets a tunnel's cached copy (after an import changed it).
func (s *Service) Invalidate(ctx context.Context, id string) error {
	entry := s.Entry(id)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	entry.state.loaded = false
	entry.state.record = nil
	entry.state.revision = 0
	return nil
}

// Entries returns all currently cached entries.
func (s *Service) Entries() []*Entry {
	s.tunnelsMu.Lock()
	defer s.tunnelsMu.Unlock()
	entries := make([]*Entry, 0, len(s.tunnels))
	for _, entry := range s.tunnels {
		entries = append(entries, entry)
	}
	return entries
}

// save writes the record while the stored row is still the one this entry read.
// If another writer changed it (an import or another server), the entry is reread next time and this call returns ErrConflict.
func (s *Service) save(ctx context.Context, state *EntryState, rec record.StoredTunnel) error {
	revision, err := s.Store.SaveTunnel(ctx, &rec, state.revision, s.Now())
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			state.loaded = false
			state.record = nil
			state.revision = 0
		}
		return err
	}
	state.revision = revision
	state.record = &rec
	return nil
}

// view computes the API summary from the cached entry and record.
func (s *Service) view(state *EntryState, rec *record.StoredTunnel) record.TunnelView {
	stateValue := protocol.TunnelOffline
	// Live bridges are the truth; the stored state may be stale after a restart or import.
	if state.Attached() {
		stateValue = protocol.TunnelOnline
	}
	return record.TunnelView{
		ID:            rec.ID,
		Hostname:      rec.Hostname,
		State:         stateValue,
		CertificateID: rec.CertificateID,
	}
}

// publish sends an event; it is dropped when no Publisher is injected.
func (s *Service) publish(kind string, payload map[string]any) {
	if s.Analytics == nil {
		return
	}
	s.Analytics.Publish(kind, payload)
}

// log writes a structured log entry.
func (s *Service) log(ctx context.Context, level slog.Level, msg string, args ...any) {
	s.logf(ctx, level, msg, args...)
}

// lowerASCII lowercases ASCII letters only.
func lowerASCII(value string) string {
	bytes := []byte(value)
	for index, character := range bytes {
		if character >= 'A' && character <= 'Z' {
			bytes[index] = character + ('a' - 'A')
		}
	}
	return string(bytes)
}
