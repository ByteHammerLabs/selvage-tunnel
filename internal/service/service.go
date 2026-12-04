// 是上游 Worker 里「每个 tunnel 一个 Durable Object」的 Go 侧等价物：每个 tunnel 一条 Entry，
// 用一把锁把它对记录的改动串行化（就像 Durable Object 的单线程），并持有它在本机的活跃桥接。
//
// 本包只实现**单机无集群**场景下的隧道状态机，并以注入钩子留出扩展点。
//
// 边界：不碰 HTTP（internal/api）、不做签发编排（internal/jobs）、不建 WebSocket 会话（internal/bridge）。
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

// 证书续期与失效窗口，对齐上游同名常量，逐值锁定。
const (
	// RenewBeforeMS 是证书到期前多久开始续期。
	RenewBeforeMS uint64 = 30 * clock.DayMS
	// ActiveWindowMS 是这个窗口内没有连接的 tunnel 不续期、任其到期。
	ActiveWindowMS uint64 = 90 * clock.DayMS
	// RenewalRetryMS 是续期失败后多久再试。
	RenewalRetryMS uint64 = clock.HourMS
	// RenewalStaleMS 是续期跑过这么久还没结果就当作丢了，重新发起。
	RenewalStaleMS uint64 = clock.DayMS
	// OrphanMaxAgeMS 是「没有 job 的签发」只在开始后这么久内恢复。
	OrphanMaxAgeMS uint64 = 2 * clock.DayMS
	// RetryFailedMaxAgeMS 是瞬时失败的签发只在失败后这么久内重新排队。
	RetryFailedMaxAgeMS uint64 = 7 * clock.DayMS
	// AuthzPendingFixMS 是 2026-10-14T06:00:00Z：此后 attempt 会作废遗留的 pending authorization。
	AuthzPendingFixMS uint64 = 1_791_957_600_000
	// StaleBridgeMS 是桥接静默多久就算没了：客户端每 HeartbeatMS 发一次 ping，
	// 超过 IdleTimeoutMS 才放弃。
	StaleBridgeMS uint64 = protocol.IdleTimeoutMS + protocol.HeartbeatMS
	// MissingTTLMS 是「查无此 tunnel」的缓存答案保留多久，免得扫描器和已删 tunnel 的客户端
	// 每次连接都再查一遍库。
	MissingTTLMS uint64 = 30_000
	// SafetyTTLMS 是 mesh 完整时缓存答案的兜底有效期，只用来兜住 bug。
	SafetyTTLMS uint64 = 10 * clock.MinuteMS
	// LastConnectedIntervalMS 是 attach 时最多这么久写一次 lastConnectedAt。
	LastConnectedIntervalMS uint64 = clock.HourMS
)

// 只在单机路径用到的内部常量，取值同样对齐上游。
const (
	// drainRate 是关机时每秒通知多少桥接重连。
	drainRate = 5_000
	// bookkeepingWrites 是同时在库里做 attach 记账的上限。
	bookkeepingWrites = 10
	// bookkeepingPace 是一台机器至少占用一个记账槽位的时长，限制每分钟的写次数。
	bookkeepingPace = 2 * time.Second
	// drainReason 是排空桥接的唯一理由。
	drainReason = "server restarting"
)

// 时长型常量（上游是 std::time::Duration）。
const (
	// drainSpread 是关机通知桥接重连的最长铺开时间。
	drainSpread = 5 * time.Second
	// drainStep 是排空的步长。
	drainStep = 100 * time.Millisecond
	// bridgeCloseGrace 是 close 后客户端不回应就结束会话的宽限期。
	bridgeCloseGrace = 5 * time.Second
)

// MaxTunnelRoutes 是一个 tunnel 在本机所有桥接可以一起声明的路由上限。
const MaxTunnelRoutes = 256

// BridgeLimits 是一条桥接、一个 tunnel 或这台机器可以持有多少，对齐上游 BridgeLimits。
type BridgeLimits struct {
	// ConnsPerBridge 是单条桥接的并发公共连接上限。
	ConnsPerBridge int
	// ConnsPerTunnel 是单个 tunnel 的并发公共连接上限。
	ConnsPerTunnel int
	// BufferedBytes 是本机内存中排队的连接数据上限。
	BufferedBytes int
}

// DefaultBridgeLimits 对齐上游 BridgeLimits::default。
func DefaultBridgeLimits() BridgeLimits {
	return BridgeLimits{
		ConnsPerBridge: 256,
		ConnsPerTunnel: 1024,
		BufferedBytes:  256 * 1024 * 1024,
	}
}

// Publisher 是事件发布接口，对齐上游 analytics::Analytics::publish。
// 事件本身不是 wire 契约，载荷键序由 Go map 决定（D90）；`*analytics.Analytics` 直接满足它。
type Publisher interface {
	Publish(kind string, payload map[string]any)
}

type ClientInfo = analytics.ClientInfo

// Option 是 New 的可选参数，沿用 internal/store 的 Option 约定。
type Option func(*Service)

// WithLogger 注入日志函数，默认 slog.Default。
func WithLogger(logf func(ctx context.Context, level slog.Level, msg string, args ...any)) Option {
	return func(service *Service) {
		if logf != nil {
			service.logf = logf
		}
	}
}

// Service 对齐上游 Service：一个共享状态的服务句柄。
type Service struct {
	// Domain 是 tunnel hostname 的后缀，构造时转小写。
	Domain string
	// Store 是持久化层。
	Store store.Store
	// Clock 是毫秒时钟。
	Clock clock.Clock
	// Analytics 是事件发布钩子。
	Analytics Publisher
	// Jobs 在新增 job 时被唤醒（容量 1 的通知，对齐 Notify）。
	Jobs chan struct{}
	// Alarms 在设置 alarm 时被唤醒（容量 1 的通知，对齐 Notify）。
	Alarms chan struct{}

	tunnelsMu sync.Mutex
	tunnels   map[string]*Entry

	nextBridge  atomic.Uint64
	generation  atomic.Uint64
	draining    atomic.Bool
	bookkeeping chan struct{}
	clusterPtr  atomic.Pointer[clusterHolder]
	// refreshFailedAt 是最近一次刷新失败的时刻，用于退避。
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

// New 对齐上游 Service::new。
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

// SetTimeouts 对齐上游 set_timeouts；只在首次调用生效（OnceLock 语义）。
func (s *Service) SetTimeouts(timeouts net.Timeouts) {
	s.timeoutsOnce.Do(func() { s.timeoutsValue = timeouts })
}

// Timeouts 对齐上游 timeouts()，未设置时取默认值。
func (s *Service) Timeouts() net.Timeouts {
	value := net.DefaultTimeouts()
	s.timeoutsOnce.Do(func() { s.timeoutsValue = value })
	return s.timeoutsValue
}

// SetBridgeLimits 对齐上游 set_bridge_limits；必须在第一条桥接注册前调用，只生效一次。
func (s *Service) SetBridgeLimits(value BridgeLimits) {
	s.limitsOnce.Do(func() { s.limitsValue = value })
}

// BridgeLimits 对齐上游 bridge_limits()，未设置时取默认值。
func (s *Service) BridgeLimits() BridgeLimits {
	value := DefaultBridgeLimits()
	s.limitsOnce.Do(func() { s.limitsValue = value })
	return s.limitsValue
}

// SetLimits 对齐上游 `set_limits`；只生效一次，后到者被忽略。
func (s *Service) SetLimits(rateLimits *limits.Limits) {
	if rateLimits == nil {
		return
	}
	s.rateLimits.CompareAndSwap(nil, rateLimits)
}

// Limits 对齐上游 `limits()`，未设置时为 nil，调用方据此跳过全部限流分支。
func (s *Service) Limits() *limits.Limits {
	return s.rateLimits.Load()
}

// buffer 返回本机的字节预算，首次使用时按 BridgeLimits 建立（对齐 Arc<Semaphore> 的 OnceLock）。
func (s *Service) buffer() *Budget {
	s.bufferOnce.Do(func() {
		s.bufferValue = NewBudget(uint64(s.BridgeLimits().BufferedBytes))
	})
	return s.bufferValue
}

// BufferedBytes 返回此刻两个方向上驻留在内存里的连接数据字节数。
func (s *Service) BufferedBytes() int {
	return int(s.buffer().Used())
}

// Now 返回当前 Unix 毫秒。
func (s *Service) Now() uint64 {
	return s.Clock.NowMS()
}

// Entry 取（或建立）一条 tunnel 的缓存条目，对齐上游 entry。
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

// Lock 锁住一条 tunnel，首次使用时载入它的记录，对齐上游 lock。
// 返回的 EntryState 由调用方持有，直到 Entry.Unlock。
func (s *Service) Lock(ctx context.Context, entry *Entry) (*EntryState, error) {
	for {
		entry.mu.Lock()
		// 条目可能刚被 CollectIdle 回收（上游用 Arc::strong_count 保证不会）：换回当前条目重来。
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

// LockFresh 锁住一条 tunnel 并保证记录是当前的，对齐上游 lock_fresh。
// 单机是唯一的写者，缓存不会过时，因此与 Lock 等价；注入 Cluster 后改走重读路径。
func (s *Service) LockFresh(ctx context.Context, entry *Entry) (*EntryState, error) {
	if s.Cluster() == nil {
		return s.Lock(ctx, entry)
	}
	return s.lockFreshCluster(ctx, entry)
}

// LockRoutable 锁住一条 tunnel 用于路由，对齐上游 lock_routable。
// 单机是唯一的写者，删改都发生在自己身上，缓存不会过时，因此与 Lock 等价；
// 注入 Cluster 后按 stale / generation / TTL 决定是否重读。
func (s *Service) LockRoutable(ctx context.Context, entry *Entry) (*EntryState, error) {
	if s.Cluster() == nil {
		return s.Lock(ctx, entry)
	}
	return s.lockRoutableCluster(ctx, entry)
}

// CollectIdle 回收没人使用、没有桥接、也不是刚读过的缓存条目，对齐上游 collect_idle。
// 这样「查无此 tunnel」的答案能保留 MissingTTLMS，又不会为扫描器无限积累条目。
//
// 差异（D88）：Go 没有 Arc 引用计数，改用 Entry.removed 标记 + TryLock + 读时间近似；
// 抢不到锁或还有桥接的条目不回收，调用方拿到被回收的条目时 Lock 会自愈。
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

// Expire 把缓存条目标记为「别的机器改过」，对齐上游 expire；
// 缓存副本留着，供数据库不可达时使用。本机没有缓存时无事可做。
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

// ForgetCachedAnswers 递增 generation，让「查无」与「未就绪」的缓存答案重新读，对齐上游 forget_cached_answers。
func (s *Service) ForgetCachedAnswers() {
	s.generation.Add(1)
}

// jobAdded 唤醒本机的 job runner，并告诉别的机器也唤醒，对齐上游 job_added。
func (s *Service) jobAdded() {
	notify(s.Jobs)
	s.announce("job_enqueued", "")
}

// NotifyJobs 只唤醒本机的 job runner，对齐上游 `service.jobs.notify_one()`：
// 别的机器广播来的 JobEnqueued 走这里，不能再广播一次，否则会互相唤醒。
func (s *Service) NotifyJobs() {
	notify(s.Jobs)
}

// alarmSet 唤醒 alarm 循环，对齐上游 set_alarm 里的 alarms.notify_one。
func (s *Service) alarmSet() {
	notify(s.Alarms)
}

// notify 对应 tokio::sync::Notify::notify_one：容量 1 的通道，满了就丢。
func notify(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// Invalidate 忘掉一条 tunnel 的缓存副本（导入改动了它之后），对齐上游 invalidate。
func (s *Service) Invalidate(ctx context.Context, id string) error {
	entry := s.Entry(id)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	entry.state.loaded = false
	entry.state.record = nil
	entry.state.revision = 0
	return nil
}

// Entries 返回当前缓存的全部条目，对齐上游 entries。
func (s *Service) Entries() []*Entry {
	s.tunnelsMu.Lock()
	defer s.tunnelsMu.Unlock()
	entries := make([]*Entry, 0, len(s.tunnels))
	for _, entry := range s.tunnels {
		entries = append(entries, entry)
	}
	return entries
}

// save 在存储行仍是本条目读到的那一行时写入记录，对齐上游 save。
// 若被别的写者改过（导入、另一台服务器），条目下次使用时重读，本次返回 ErrConflict。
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

// view 由缓存条目与记录算出 API 摘要，对齐上游 view。
func (s *Service) view(state *EntryState, rec *record.StoredTunnel) record.TunnelView {
	stateValue := protocol.TunnelOffline
	// 活着的桥接才是真相；库里的 state 在重启或导入后可能过时。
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

// publish 发一条事件；未注入 Publisher 时丢弃，对齐上游 Analytics::disabled。
func (s *Service) publish(kind string, payload map[string]any) {
	if s.Analytics == nil {
		return
	}
	s.Analytics.Publish(kind, payload)
}

// log 写一条结构化日志，级别与消息对齐上游 tracing 调用。
func (s *Service) log(ctx context.Context, level slog.Level, msg string, args ...any) {
	s.logf(ctx, level, msg, args...)
}

// lowerASCII 对齐上游 domain.to_ascii_lowercase()（只折叠 ASCII 字母）。
func lowerASCII(value string) string {
	bytes := []byte(value)
	for index, character := range bytes {
		if character >= 'A' && character <= 'Z' {
			bytes[index] = character + ('a' - 'A')
		}
	}
	return string(bytes)
}
