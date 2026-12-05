package service

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

const (
	// ChannelBudget is the maximum data waiting for visitors on one public connection.
	ChannelBudget uint64 = 512 * 1024
	// BridgeBudget is the maximum data waiting for visitors on one bridge.
	BridgeBudget uint64 = 4 * 1024 * 1024
	// OutboundBudget is the maximum data waiting for the client socket on one bridge.
	OutboundBudget uint64 = 1024 * 1024
	// OutboundQueue is the length of the message queue to the bridge WebSocket writer.
	OutboundQueue = 256
)

// ticksBase is the monotonic clock origin for ticks.
var ticksBase = time.Now()

// Ticks returns monotonic milliseconds for comparing times across goroutines.
func Ticks() uint64 {
	return uint64(time.Since(ticksBase).Milliseconds())
}

// Budget is a byte budget.
// It tracks reserved bytes instead of permits; Go requires an explicit Release.
type Budget struct {
	mu    sync.Mutex
	limit uint64
	used  uint64
	freed chan struct{}
}

// NewBudget creates a budget with the given limit.
func NewBudget(limit uint64) *Budget {
	return &Budget{limit: limit, freed: make(chan struct{})}
}

// TryTake tries to reserve n bytes and returns false when there is not enough (try_acquire equivalent).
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

// Release returns n bytes.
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

// Used returns the number of bytes in use.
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

// Held is the budget occupied by queued connection data, explicitly returned when the write finishes (like a permit drop).
type Held struct {
	channel   *Budget
	bridge    *Budget
	global    *Budget
	bytes     uint64
	drainedAt *atomic.Uint64
	once      sync.Once
}

// NewHeld reserves connection, bridge, and local budgets in order; if any layer is short it rolls back and returns false.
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

// HeldFrom builds a Held from three already-reserved budget layers.
func HeldFrom(channel, bridge, global *Budget, bytes uint64, drainedAt *atomic.Uint64) *Held {
	return &Held{
		channel:   channel,
		bridge:    bridge,
		global:    global,
		bytes:     bytes,
		drainedAt: drainedAt,
	}
}

// DrainedAt returns the connection's drained_at.
func (held *Held) DrainedAt() *atomic.Uint64 {
	return held.drainedAt
}

// Release returns all budget and records drained_at; repeated calls take effect only once.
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

// OutboundKind is the kind of message sent to the bridge WebSocket writer.
type OutboundKind uint8

const (
	// OutboundText is a text frame.
	OutboundText OutboundKind = iota
	// OutboundBinary is a binary frame.
	OutboundBinary
	// OutboundData is visitor data; its budget is returned after writing.
	OutboundData
	// OutboundPong answers a client ping.
	OutboundPong
	// OutboundClose is a close frame.
	OutboundClose
)

// Outbound is one outbound message.
type Outbound struct {
	Kind   OutboundKind
	Text   string
	Binary []byte
	// Held is the budget occupied by a Data message; it must be released after writing.
	Held   *Held
	Code   uint16
	Reason string
}

// InboundKind is the kind of message coming from the client.
type InboundKind uint8

const (
	// InboundData is data; its budget is returned after writing.
	InboundData InboundKind = iota
	// InboundEnd means the client ended this connection.
	InboundEnd
)

// Inbound is one inbound message.
type Inbound struct {
	Kind InboundKind
	Data []byte
	// Held is the budget occupied by a Data message; it must be released after writing.
	Held *Held
}

// InboundQueue is an unbounded queue of client data on one public connection:
// senders never block (total memory is bounded by the three budget layers).
type InboundQueue struct {
	mu     sync.Mutex
	items  []Inbound
	closed bool
	notify chan struct{}
}

// NewInboundQueue creates an empty inbound data stream.
func NewInboundQueue() *InboundQueue {
	return &InboundQueue{notify: make(chan struct{}, 1)}
}

// Send appends an inbound message and never blocks or fails;
// when the queue is already discarded, it returns the message's budget directly.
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

// Close closes the sending side: receivers see the end after draining the queue.
func (queue *InboundQueue) Close() {
	queue.mu.Lock()
	queue.closed = true
	queue.mu.Unlock()
	select {
	case queue.notify <- struct{}{}:
	default:
	}
}

// Recv takes one inbound message; it returns false when done closes or the queue is closed and empty.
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

// Discard discards the receiving side: all budget for unread data is returned.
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

// Outcome is the reason a public connection ended.
type Outcome string

const (
	// OutcomeClosed is a normal close.
	OutcomeClosed Outcome = "closed"
	// OutcomeReset is a reset.
	OutcomeReset Outcome = "reset"
	// OutcomeBridgeDisconnected means the bridge disconnected.
	OutcomeBridgeDisconnected Outcome = "bridge_disconnected"
	// OutcomeDeleted means the tunnel was deleted.
	OutcomeDeleted Outcome = "deleted"
	// OutcomeBackpressure is backpressure.
	OutcomeBackpressure Outcome = "backpressure"
	// OutcomeClientError means the client errored.
	OutcomeClientError Outcome = "client_error"
)

// Finish records how a public connection ended: only once, first writer wins.
type Finish struct {
	mu      sync.Mutex
	outcome *Outcome
	abort   chan struct{}
	once    sync.Once
}

// NewFinish creates a Finish and its abort signal.
func NewFinish() (*Finish, <-chan struct{}) {
	abort := make(chan struct{})
	return &Finish{abort: abort}, abort
}

// Finish records the outcome unless one exists; when abort is true it tears down the connection immediately.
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

// Outcome returns the recorded outcome.
func (finish *Finish) Outcome() *Outcome {
	finish.mu.Lock()
	defer finish.mu.Unlock()
	return finish.outcome
}

// ChannelHandle is one public connection's handle on a bridge.
type ChannelHandle struct {
	// Inbound carries client data, unbounded (rate-limited in bytes by Budget).
	Inbound *InboundQueue
	Finish  *Finish
	// BytesOut is the number of bytes written to visitors.
	BytesOut *atomic.Uint64
	// Budget is the maximum data waiting for visitors on this connection.
	Budget *Budget
	// DrainedAt is the tick when a visitor last took data (or when data started waiting).
	DrainedAt atomic.Uint64
}

// BridgeState is the attachment state of one bridge.
type BridgeState struct {
	Attached bool
	// Detached means the bridge was retired for silence or closed by the server, and accounted for.
	Detached   bool
	Session    string
	Routes     []string
	MaxConns   *uint64
	AttachedAt uint64
	ActiveAt   uint64
	// ServerClose is the close code sent by the server; used for accounting when the client never answers.
	ServerClose *uint16
}

// Bridge is one registered tunnel client connection.
type Bridge struct {
	ID uint64
	Tx chan Outbound
	// Cancel ends the session, used for retired and replaced bridges.
	Cancel context.CancelFunc
	// Done is the session's cancellation signal (retired, replaced, or the grace period after a server close expired).
	Done   <-chan struct{}
	Client ClientInfo
	// SeenAt is when the server last received a message from this bridge, in Unix milliseconds.
	SeenAt atomic.Uint64
	// SentAt is the tick when the writer last sent something to the client.
	SentAt atomic.Uint64
	// Visitors is the number of public connections carried by this bridge, from routing until both directions end.
	Visitors atomic.Int64

	// txMu guards closing and delivery on Tx: sending after close would panic in Go.
	txMu     sync.RWMutex
	txOpen   bool
	sendDone chan struct{}
	sendWG   sync.WaitGroup

	stateMu sync.Mutex
	state   BridgeState

	channelsMu sync.Mutex
	channels   map[uint32]*ChannelHandle

	// InboundBudget is the maximum data waiting for visitors on this bridge.
	InboundBudget *Budget
	// OutboundBudget is the maximum data waiting for the client socket on this bridge.
	OutboundBudget *Budget
	// Buffer is this machine's shared byte budget.
	Buffer *Budget
}

// releaseOutbound returns a message's held budget when it will never be written.
func releaseOutbound(message Outbound) {
	if message.Held != nil {
		message.Held.Release()
	}
}

// TrySend delivers without blocking and drops the message when the queue is full or closed.
func (bridge *Bridge) TrySend(message Outbound) {
	bridge.txMu.RLock()
	defer bridge.txMu.RUnlock()
	if !bridge.txOpen {
		releaseOutbound(message)
		return
	}
	select {
	case bridge.Tx <- message:
	default:
		releaseOutbound(message)
	}
}

// Send delivers with blocking; a closing bridge releases Held and returns false.
func (bridge *Bridge) Send(message Outbound) bool {
	bridge.txMu.RLock()
	if !bridge.txOpen {
		bridge.txMu.RUnlock()
		releaseOutbound(message)
		return false
	}
	bridge.sendWG.Add(1)
	tx := bridge.Tx
	sendDone := bridge.sendDone
	done := bridge.Done
	bridge.txMu.RUnlock()
	defer bridge.sendWG.Done()

	select {
	case tx <- message:
		return true
	case <-sendDone:
		releaseOutbound(message)
		return false
	case <-done:
		releaseOutbound(message)
		return false
	}
}

// CloseTx waits for in-flight senders, closes the queue, and drains queued
// messages so their Held budgets are returned even if the writer stopped.
func (bridge *Bridge) CloseTx() {
	bridge.txMu.Lock()
	if !bridge.txOpen {
		bridge.txMu.Unlock()
		return
	}
	bridge.txOpen = false
	if bridge.sendDone != nil {
		close(bridge.sendDone)
	}
	bridge.txMu.Unlock()

	bridge.sendWG.Wait()

	bridge.txMu.Lock()
	if bridge.Tx != nil {
		close(bridge.Tx)
	}
	bridge.txMu.Unlock()

	for {
		select {
		case message, ok := <-bridge.Tx:
			if !ok {
				return
			}
			releaseOutbound(message)
		default:
			return
		}
	}
}

// IsAttached reports whether this bridge is attached and not retired.
func (bridge *Bridge) IsAttached() bool {
	bridge.stateMu.Lock()
	defer bridge.stateMu.Unlock()
	return bridge.state.Attached && !bridge.state.Detached
}

// Snapshot returns a copy of the attachment state.
func (bridge *Bridge) Snapshot() BridgeState {
	bridge.stateMu.Lock()
	defer bridge.stateMu.Unlock()
	return bridge.state.snapshot()
}

// snapshot copies the state and deep-copies the route slice so callers cannot mutate internal state.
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

// Claims reports whether this bridge claims a route.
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

// IsClosing reports whether the server has sent a close to this bridge.
func (bridge *Bridge) IsClosing() bool {
	bridge.stateMu.Lock()
	defer bridge.stateMu.Unlock()
	return bridge.state.ServerClose != nil
}

// Touch records that the server just received a message from this bridge.
func (bridge *Bridge) Touch(now uint64) {
	bridge.SeenAt.Store(now)
}

// Close queues a close frame and, if the client never answers, ends the session after the grace period.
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

// FinishChannels ends every public connection on this bridge.
func (bridge *Bridge) FinishChannels(outcome Outcome) {
	channels := bridge.takeChannels()
	for _, channel := range channels {
		channel.Finish.Finish(outcome, true)
	}
}

// takeChannels takes and clears the connection table.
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

// OpenChannels returns the number of public connections still registered on this bridge.
func (bridge *Bridge) OpenChannels() int {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	return len(bridge.channels)
}

// Channel returns a handle for one public connection.
func (bridge *Bridge) Channel(conn uint32) *ChannelHandle {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	return bridge.channels[conn]
}

// Channels returns a snapshot of the connection table.
func (bridge *Bridge) Channels() map[uint32]*ChannelHandle {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	channels := make(map[uint32]*ChannelHandle, len(bridge.channels))
	for conn, channel := range bridge.channels {
		channels[conn] = channel
	}
	return channels
}

// TakeChannel removes and returns a handle for one public connection.
func (bridge *Bridge) TakeChannel(conn uint32) *ChannelHandle {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	channel := bridge.channels[conn]
	delete(bridge.channels, conn)
	return channel
}

// HasChannel reports whether a connection number is already in use.
func (bridge *Bridge) HasChannel(conn uint32) bool {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	_, ok := bridge.channels[conn]
	return ok
}

// AddChannel registers one public connection.
func (bridge *Bridge) AddChannel(conn uint32, channel *ChannelHandle) {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	bridge.channels[conn] = channel
}

// RemoveChannel unregisters a public connection (after the client ended or reset it).
func (bridge *Bridge) RemoveChannel(conn uint32) {
	bridge.channelsMu.Lock()
	defer bridge.channelsMu.Unlock()
	delete(bridge.channels, conn)
}

// ConnLimit returns how many public connections this bridge may carry at once: the client's
// reported limit, capped at limit.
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

// isValidRoute validates a route name.
func isValidRoute(route string) bool {
	return protocol.IsValidRoute(route)
}
