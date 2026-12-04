package service

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

const (
	// ChannelBudget 是一条公共连接上等待访客的数据上限。
	ChannelBudget uint64 = 512 * 1024
	// BridgeBudget 是一条桥接上等待访客的数据上限。
	BridgeBudget uint64 = 4 * 1024 * 1024
	// OutboundBudget 是一条桥接上等待客户端 socket 的数据上限。
	OutboundBudget uint64 = 1024 * 1024
	// OutboundQueue 是写给桥接 WebSocket 写者的消息队列长度。
	OutboundQueue = 256
)

// ticksBase 是 ticks 的单调时钟起点。
var ticksBase = time.Now()

// Ticks 返回单调时钟的毫秒数，用于跨 goroutine 比较时间，对齐上游 bridge::ticks。
func Ticks() uint64 {
	return uint64(time.Since(ticksBase).Milliseconds())
}

// Budget 是字节预算，对齐上游 Semaphore 的 permit 计数（D91）。
// 上游用 OwnedSemaphorePermit 的 Drop 自动归还，Go 需要显式 Release。
type Budget struct {
	mu    sync.Mutex
	limit uint64
	used  uint64
	freed chan struct{}
}

// NewBudget 建立上限为 limit 的预算。
func NewBudget(limit uint64) *Budget {
	return &Budget{limit: limit, freed: make(chan struct{})}
}

// TryTake 尝试占用 n 字节；不够时返回 false（对齐 try_acquire）。
func (budget *Budget) TryTake(n uint64) bool {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	if budget.used+n > budget.limit {
		return false
	}
	budget.used += n
	return true
}

func (budget *Budget) Acquire(ctx context.Context, n uint64) bool {
	for {
		budget.mu.Lock()
		if budget.used+n <= budget.limit {
			budget.used += n
			budget.mu.Unlock()
			return true
		}
		freed := budget.freed
		budget.mu.Unlock()
		select {
		case <-freed:
		case <-ctx.Done():
			return false
		}
	}
}

// Release 归还 n 字节。
func (budget *Budget) Release(n uint64) {
	budget.mu.Lock()
	if n >= budget.used {
		budget.used = 0
	} else {
		budget.used -= n
	}
	freed := budget.freed
	budget.freed = make(chan struct{})
	budget.mu.Unlock()
	close(freed)
}

// Used 返回已占用的字节数。
func (budget *Budget) Used() uint64 {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	return budget.used
}

func (budget *Budget) Available() uint64 {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	return budget.limit - budget.used
}

// Held 是排队中的连接数据占用的预算，写完时显式归还（对齐上游 bridge::Held 的 Drop）。
type Held struct {
	channel   *Budget
	bridge    *Budget
	global    *Budget
	bytes     uint64
	drainedAt *atomic.Uint64
	once      sync.Once
}

// NewHeld 依次占用连接、桥接与本机预算；任何一层不足都整体回滚并返回 false。
func NewHeld(channel, bridge, global *Budget, bytes uint64, drainedAt *atomic.Uint64) (*Held, bool) {
	if !global.TryTake(bytes) {
		return nil, false
	}
	if bridge != nil && !bridge.TryTake(bytes) {
		global.Release(bytes)
		return nil, false
	}
	if channel != nil && !channel.TryTake(bytes) {
		if bridge != nil {
			bridge.Release(bytes)
		}
		global.Release(bytes)
		return nil, false
	}
	return HeldFrom(channel, bridge, global, bytes, drainedAt), true
}

// HeldFrom 用已占用的三层预算构造 Held，对齐上游 held(...)。
func HeldFrom(channel, bridge, global *Budget, bytes uint64, drainedAt *atomic.Uint64) *Held {
	return &Held{
		channel:   channel,
		bridge:    bridge,
		global:    global,
		bytes:     bytes,
		drainedAt: drainedAt,
	}
}

// DrainedAt 返回连接上的 drained_at，对齐上游 Held::drained_at。
func (held *Held) DrainedAt() *atomic.Uint64 {
	return held.drainedAt
}

// Release 归还全部预算并写入 drained_at；重复调用只生效一次（D94）。
func (held *Held) Release() {
	held.once.Do(func() {
		if held.channel != nil {
			held.channel.Release(held.bytes)
		}
		if held.bridge != nil {
			held.bridge.Release(held.bytes)
		}
		held.global.Release(held.bytes)
		if held.drainedAt != nil {
			held.drainedAt.Store(Ticks())
		}
	})
}

// OutboundKind 是写给桥接 WebSocket 写者的消息种类，对齐上游 Outbound 的变体（D95）。
type OutboundKind uint8

const (
	// OutboundText 是文本帧。
	OutboundText OutboundKind = iota
	// OutboundBinary 是二进制帧。
	OutboundBinary
	// OutboundData 是访客的数据，写完后归还它的预算。
	OutboundData
	// OutboundPong 是对客户端 ping 的应答。
	OutboundPong
	// OutboundClose 是关闭帧。
	OutboundClose
)

// Outbound 是一条出站消息，对齐上游 Outbound。
type Outbound struct {
	Kind   OutboundKind
	Text   string
	Binary []byte
	// Held 是 Data 消息占用的预算，写完必须 Release。
	Held   *Held
	Code   uint16
	Reason string
}

// InboundKind 是从客户端来的一条入站消息种类，对齐上游 Inbound 的变体（D95）。
type InboundKind uint8

const (
	// InboundData 是数据，写完后归还它的预算。
	InboundData InboundKind = iota
	// InboundEnd 表示客户端结束了这条连接。
	InboundEnd
)

// Inbound 是一条入站消息，对齐上游 Inbound。
type Inbound struct {
	Kind InboundKind
	Data []byte
	// Held 是 Data 消息占用的预算，写完必须 Release。
	Held *Held
}

// InboundQueue 是一条公共连接上客户端数据的无界队列，对齐上游
// `mpsc::unbounded_channel::<Inbound>()`：发送方永不阻塞（总内存由三层预算给出上界），
type InboundQueue struct {
	mu     sync.Mutex
	items  []Inbound
	closed bool
	notify chan struct{}
}

// NewInboundQueue 建出一条空的入站数据流。
func NewInboundQueue() *InboundQueue {
	return &InboundQueue{notify: make(chan struct{}, 1)}
}

// Send 追加一条入站消息，对齐上游 `UnboundedSender::send`：永不阻塞、永不失败；
// 队列已被丢弃时按上游 `Err` 分支把这条消息占用的预算直接归还。
func (queue *InboundQueue) Send(item Inbound) {
	queue.mu.Lock()
	if queue.closed {
		queue.mu.Unlock()
		if item.Held != nil {
			item.Held.Release()
		}
		return
	}
	queue.items = append(queue.items, item)
	queue.mu.Unlock()
	select {
	case queue.notify <- struct{}{}:
	default:
	}
}

// Close 关闭发送端：接收方取空后看到结束，对齐上游 `Sender` 被 drop 后的 `recv() -> None`。
func (queue *InboundQueue) Close() {
	queue.mu.Lock()
	queue.closed = true
	queue.mu.Unlock()
	select {
	case queue.notify <- struct{}{}:
	default:
	}
}

// Recv 取出一条入站消息；done 关闭、或队列已关闭且取空时返回 false，
// 对齐上游 `tokio::select! { item = inbound.recv() => item, _ = abort => return }`。
func (queue *InboundQueue) Recv(done <-chan struct{}) (Inbound, bool) {
	for {
		queue.mu.Lock()
		if len(queue.items) > 0 {
			item := queue.items[0]
			queue.items[0] = Inbound{}
			queue.items = queue.items[1:]
			queue.mu.Unlock()
			return item, true
		}
		closed := queue.closed
		queue.mu.Unlock()
		if closed {
			return Inbound{}, false
		}
		select {
		case <-queue.notify:
		case <-done:
			return Inbound{}, false
		}
	}
}

// Discard 丢弃接收端：未取走数据的预算全部归还，
// 对齐上游 `Receiver` 被 drop 时队列中 `Inbound` 的 Drop 语义。
func (queue *InboundQueue) Discard() {
	queue.mu.Lock()
	queue.closed = true
	items := queue.items
	queue.items = nil
	queue.mu.Unlock()
	for _, item := range items {
		if item.Held != nil {
			item.Held.Release()
		}
	}
}

// Outcome 是一条公共连接的结束原因，对齐上游 Outcome。
type Outcome string

const (
	// OutcomeClosed 是正常关闭。
	OutcomeClosed Outcome = "closed"
	// OutcomeReset 是重置。
	OutcomeReset Outcome = "reset"
	// OutcomeBridgeDisconnected 是桥接断开。
	OutcomeBridgeDisconnected Outcome = "bridge_disconnected"
	// OutcomeDeleted 是 tunnel 被删除。
	OutcomeDeleted Outcome = "deleted"
	// OutcomeBackpressure 是背压。
	OutcomeBackpressure Outcome = "backpressure"
	// OutcomeClientError 是客户端出错。
	OutcomeClientError Outcome = "client_error"
)

// Finish 记录一条公共连接是怎么结束的：只写一次，先写者胜，对齐上游 Finish。
type Finish struct {
	mu      sync.Mutex
	outcome *Outcome
	abort   chan struct{}
	once    sync.Once
}

// NewFinish 建立 Finish 与它的中止信号，对齐上游 Finish::new。
func NewFinish() (*Finish, <-chan struct{}) {
	abort := make(chan struct{})
	return &Finish{abort: abort}, abort
}

// Finish 记录结束原因，除非已有；abort 为真时立刻拆掉这条连接。
func (finish *Finish) Finish(outcome Outcome, abort bool) {
	finish.mu.Lock()
	if finish.outcome != nil {
		finish.mu.Unlock()
		return
	}
	value := outcome
	finish.outcome = &value
	finish.mu.Unlock()
	if abort {
		finish.once.Do(func() { close(finish.abort) })
	}
}

// Outcome 返回记录下来的结束原因。
func (finish *Finish) Outcome() *Outcome {
	finish.mu.Lock()
	defer finish.mu.Unlock()
	return finish.outcome
}

// ChannelHandle 是一条公共连接在桥接上的句柄，对齐上游 ChannelHandle。
type ChannelHandle struct {
	// Inbound 承载客户端的数据，无界（按字节由 Budget 限流）。
	Inbound *InboundQueue
	Finish  *Finish
	// BytesOut 是已写给访客的字节数。
	BytesOut *atomic.Uint64
	// Budget 是这条连接上等待访客的数据上限。
	Budget *Budget
	// DrainedAt 是访客最近一次取走数据（或数据开始等它）的 ticks。
	DrainedAt atomic.Uint64
}

// BridgeState 是一条桥接的附着状态，对齐上游 BridgeState。
type BridgeState struct {
	Attached bool
	// Detached 表示已因静默被退役或被服务器关闭，且已记账。
	Detached   bool
	Session    string
	Routes     []string
	MaxConns   *uint64
	AttachedAt uint64
	ActiveAt   uint64
	// ServerClose 是服务器发出的关闭码；客户端一直不回应时用它记账。
	ServerClose *uint16
}

// Bridge 是一条已注册的 tunnel 客户端连接，对齐上游 Bridge。
type Bridge struct {
	ID uint64
	Tx chan Outbound
	// Cancel 结束会话，用于被退役与被替换的桥接。
	Cancel context.CancelFunc
	// Done 是会话的取消信号（退役、被替换，或服务器发出关闭后的宽限期到点），对齐上游 `cancel` 的 CancellationToken。
	Done   <-chan struct{}
	Client ClientInfo
	// SeenAt 是服务器最近一次收到这条桥接消息的时刻，Unix 毫秒。
	SeenAt atomic.Uint64
	// SentAt 是写者最近一次给客户端发东西的 ticks。
	SentAt atomic.Uint64
	// Visitors 是这条桥接承载的公共连接数，从路由开始直到两个方向都结束。
	Visitors atomic.Int64

	// txMu 保护 Tx 的关闭与投递：上游丢弃接收端后 send 返回错误，Go 关闭后投递会 panic。
	txMu   sync.RWMutex
	txOpen bool

	stateMu sync.Mutex
	state   BridgeState

	channelsMu sync.Mutex
	channels   map[uint32]*ChannelHandle

	// InboundBudget 是这条桥接上等待访客的数据上限。
	InboundBudget *Budget
	// OutboundBudget 是这条桥接上等待客户端 socket 的数据上限。
	OutboundBudget *Budget
	// Buffer 是本机的字节预算，所有桥接共享。
	Buffer *Budget
}

// TrySend 非阻塞投递，队列满或已关闭时丢弃，对齐上游 try_send。
func (bridge *Bridge) TrySend(message Outbound) {
	bridge.txMu.RLock()
	defer bridge.txMu.RUnlock()
	if !bridge.txOpen {
		return
	}
	select {
	case bridge.Tx <- message:
	default:
	}
}

// Send 阻塞投递，对齐上游 tx.send(...).await；队列关闭后丢弃。
func (bridge *Bridge) Send(message Outbound) {
	bridge.txMu.RLock()
	defer bridge.txMu.RUnlock()
	if !bridge.txOpen {
		return
	}
	bridge.Tx <- message
}

func (bridge *Bridge) CloseTx() {
	bridge.txMu.Lock()
	defer bridge.txMu.Unlock()
	if !bridge.txOpen {
		return
	}
	bridge.txOpen = false
	close(bridge.Tx)
}

// IsAttached 报告这条桥接是否已附着且未被退役，对齐上游 Bridge::is_attached。
func (bridge *Bridge) IsAttached() bool {
	bridge.stateMu.Lock()
	defer bridge.stateMu.Unlock()
	return bridge.state.Attached && !bridge.state.Detached
}

// Snapshot 返回附着状态的副本，对齐上游 Bridge::snapshot。
func (bridge *Bridge) Snapshot() BridgeState {
	bridge.stateMu.Lock()
	defer bridge.stateMu.Unlock()
	return bridge.state.snapshot()
}

// snapshot 复制状态，深拷贝路由切片，避免调用方改到内部状态。
func (state BridgeState) snapshot() BridgeState {
	copied := state
	copied.Routes = append([]string{}, state.Routes...)
	if state.MaxConns != nil {
		value := *state.MaxConns
		copied.MaxConns = &value
	}
	if state.ServerClose != nil {
		value := *state.ServerClose
		copied.ServerClose = &value
	}
	return copied
}

// Claims 报告这条桥接是否声明了 route，对齐上游 Bridge::claims。
func (bridge *Bridge) Claims(route string) bool {
	bridge.stateMu.Lock()
	defer bridge.stateMu.Unlock()
	if !bridge.state.Attached || bridge.state.Detached {
		return false
	}
	for _, claimed := range bridge.state.Routes {
		if claimed == route {
			return true
		}
	}
	return false
}

// IsClosing 报告服务器是否已给这条桥接发过关闭，对齐上游 Bridge::is_closing。
func (bridge *Bridge) IsClosing() bool {
	bridge.stateMu.Lock()
	defer bridge.stateMu.Unlock()
	return bridge.state.ServerClose != nil
}

// Touch 记录服务器刚收到这条桥接的消息，对齐上游 Bridge::touch。
func (bridge *Bridge) Touch(now uint64) {
	bridge.SeenAt.Store(now)
}

// Close 排队一个关闭帧，客户端一直不回应时在宽限期后结束会话，对齐上游 Bridge::close。
func (bridge *Bridge) Close(code uint16, reason string) {
	bridge.stateMu.Lock()
	value := code
	bridge.state.ServerClose = &value
	bridge.stateMu.Unlock()
	bridge.TrySend(Outbound{Kind: OutboundClose, Code: code, Reason: reason})
	if bridge.Cancel != nil {
		time.AfterFunc(bridgeCloseGrace, bridge.Cancel)
	}
}

// FinishChannels 结束这条桥接上的全部公共连接，对齐上游 Bridge::finish_channels。
func (bridge *Bridge) FinishChannels(outcome Outcome) {
	channels := bridge.takeChannels()
	for _, channel := range channels {
		channel.Finish.Finish(outcome, true)
	}
}

// takeChannels 取走并清空连接表，对齐上游 channels.lock().drain()。
func (bridge *Bridge) takeChannels() []*ChannelHandle {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	channels := make([]*ChannelHandle, 0, len(bridge.channels))
	for key, channel := range bridge.channels {
		channels = append(channels, channel)
		delete(bridge.channels, key)
	}
	return channels
}

// OpenChannels 返回这条桥接上仍登记的公共连接数，对齐上游 Bridge::open_channels。
func (bridge *Bridge) OpenChannels() int {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	return len(bridge.channels)
}

// Channel 返回某条公共连接的句柄，对齐上游 channels.get。
func (bridge *Bridge) Channel(conn uint32) *ChannelHandle {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	return bridge.channels[conn]
}

// Channels 返回连接表的快照，对齐上游 channels.lock() 的遍历（reset_stalled 用）。
func (bridge *Bridge) Channels() map[uint32]*ChannelHandle {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	channels := make(map[uint32]*ChannelHandle, len(bridge.channels))
	for conn, channel := range bridge.channels {
		channels[conn] = channel
	}
	return channels
}

// TakeChannel 摘除并返回某条公共连接的句柄，对齐上游 channels.remove(&conn)。
func (bridge *Bridge) TakeChannel(conn uint32) *ChannelHandle {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	channel := bridge.channels[conn]
	delete(bridge.channels, conn)
	return channel
}

// HasChannel 报告某编号是否已被占用，对齐上游 channels.contains_key。
func (bridge *Bridge) HasChannel(conn uint32) bool {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	_, ok := bridge.channels[conn]
	return ok
}

// AddChannel 登记一条公共连接。
func (bridge *Bridge) AddChannel(conn uint32, channel *ChannelHandle) {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	bridge.channels[conn] = channel
}

// RemoveChannel 注销一条公共连接（客户端结束或重置后）。
func (bridge *Bridge) RemoveChannel(conn uint32) {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	delete(bridge.channels, conn)
}

// ConnLimit 返回这条桥接可以同时承载的公共连接数：客户端自报的上限，不超过 limit，
// 对齐上游 Bridge::conn_limit。
func (bridge *Bridge) ConnLimit(limit int) int {
	bridge.stateMu.Lock()
	maxConns := bridge.state.MaxConns
	bridge.stateMu.Unlock()
	if maxConns == nil {
		return limit
	}
	value := int(*maxConns)
	if uint64(value) != *maxConns {
		return limit
	}
	if value < 1 {
		return 1
	}
	if value > limit {
		return limit
	}
	return value
}

// isValidRoute 校验路由名，对齐上游 protocol::names::is_valid_route。
func isValidRoute(route string) bool {
	return protocol.IsValidRoute(route)
}
