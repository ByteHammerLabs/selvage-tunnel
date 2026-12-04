// 每台机器与其它机器各保持一条私有网 TCP 链路，通过它复制「哪台机器持有哪些 bridge」的位置表
// 并广播隧道事件。
//
//   - 成员：来自一个 DNS 名（按本机内部端口解析）与静态地址；一对地址里较高的那个延迟后才拨，
//     通常每对只建一条链路；两台机器的两条链路同时存在时双方按同一规则留下一条。
//   - 链路：内部监听上做挑战应答，**永不发送共享密钥**——拨号方发
//     `mesh magic <machine> <nonce>\n`，接收方回 `<machine> <nonce> <proof>\n`，
//     拨号方再回 `<proof>\n`；两段 proof 都是 `peer_auth` 的 HMAC-SHA256（常量时间校验）。
//     之后是帧：4 字节大端长度 + JSON。`hello` 若来自另一台机器即断链。
//   - 表：每台机器只写自己的条目，故无需共识；重启的机器有新 `epoch`，其快照替换旧生命期。
//   - 事件：隧道创建 / 证书变化 / 隧道删除 / 离开 / 任务入队，作为 `Notice` 交给 service；
//     链路断开期间的事件会丢，故每条新链路上报一次 `NoticeLinkUp`。
package mesh

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/peer_auth"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// Version 是 `hello` 里的帧格式版本；未知帧类型与字段一律忽略，故加字段不必升版本。
const Version uint32 = 1

// 帧与队列的容量上限，对齐上游同名常量。
const (
	MaxFrame        = 16 << 20
	MaxHello        = 4 << 10
	SnapshotChunk   = 4 << 20
	MaxClockAheadMS = 5_000
	LinkQueue       = 200_000
	WriteBatch      = 1 << 20
)

// 各类超时与退避，对齐上游同名常量。
const (
	ConnectTimeout     = 3 * time.Second
	HandshakeTimeout   = 5 * time.Second
	FrameBodyTimeout   = 60 * time.Second
	FirstBackoff       = 200 * time.Millisecond
	MaxBackoff         = 5 * time.Second
	HigherDialDelay    = 2 * time.Second
	ForgetAfter        = 30 * time.Second
	maxGreetingBytes   = 1024
	maxMachineIDLength = 191
	minNonceLength     = 16
	maxNonceLength     = 128
)

// Config 对齐上游 MeshConfig：对端来源、周期与地址校验。
type Config struct {
	// DNS 是一个机器名的 DNS 名，其地址就是各对端，端口取本机的内部端口。
	DNS *string `json:"dns"`
	// Peers 是静态对端地址，`host:port`。
	Peers []string `json:"peers"`
	// Discovery 是重新解析对端的周期。
	Discovery time.Duration `json:"-"`
	// Ping 是空闲时的 ping 周期。
	Ping time.Duration `json:"-"`
	// Dead 是对端多久没有动静即判定下线。
	Dead time.Duration `json:"-"`
	// MachineDNS 是本机自己地址的模板（`{}` 换成机器 ID）；对端 `hello` 的地址必须在其解析结果里。
	MachineDNS *string `json:"machine_dns"`
	// VerifyAddress 要求对端 `hello` 的地址就是它的连接来源（或被拨的地址）。
	VerifyAddress bool `json:"verify_address"`
	// SnapshotChunk 是每帧快照按编码后大小的上限。
	SnapshotChunk int `json:"snapshot_chunk"`
	// Magic/AcceptLabel/DialLabel come from the brand protocol configuration.
	Magic       string `json:"-"`
	AcceptLabel string `json:"-"`
	DialLabel   string `json:"-"`
}

// DefaultConfig 返回上游 `impl Default for MeshConfig` 的默认值。
func DefaultConfig() Config {
	protocol := protocol.DefaultBrand().Protocol
	return Config{
		Peers:         nil,
		Discovery:     5 * time.Second,
		Ping:          1 * time.Second,
		Dead:          5 * time.Second,
		VerifyAddress: true,
		SnapshotChunk: SnapshotChunk,
		Magic:         protocol.MeshMagic,
		AcceptLabel:   protocol.MeshAcceptLabel,
		DialLabel:     protocol.MeshDialLabel,
	}
}

// Entry 是一个已接上的 bridge 及它声称的路由，对齐上游 Entry。
type Entry struct {
	Tunnel string `json:"tunnel"`
	// Bridge 在机器的单次生命期内唯一。
	Bridge uint64   `json:"bridge"`
	Routes []string `json:"routes"`
	// AttachedAt 是持有者的时钟（Unix 毫秒）：两台机器争同一条路由时新的接上者胜。
	AttachedAt uint64 `json:"attached_at"`
}

// EventKind 是事件标签，对齐上游 `#[serde(tag = "type", rename_all = "snake_case")]`。
type EventKind string

const (
	EventTunnelCreated      EventKind = "tunnel_created"
	EventCertificateChanged EventKind = "certificate_changed"
	EventTunnelDeleted      EventKind = "tunnel_deleted"
	EventLeaving            EventKind = "leaving"
	EventJobEnqueued        EventKind = "job_enqueued"
	EventUnknown            EventKind = "unknown"
)

// Event 是隧道事件，对齐上游 Event（`Unknown` 由 `#[serde(other)]` 兜底）。
type Event struct {
	Kind EventKind
	// Tunnel 只在三个带 `tunnel` 字段的变体上有值。
	Tunnel string
}

// MarshalJSON 复刻上游内部标签的线上形状。
func (event Event) MarshalJSON() ([]byte, error) {
	switch event.Kind {
	case EventTunnelCreated, EventCertificateChanged, EventTunnelDeleted:
		return json.Marshal(struct {
			Type   EventKind `json:"type"`
			Tunnel string    `json:"tunnel"`
		}{event.Kind, event.Tunnel})
	}
	return json.Marshal(struct {
		Type EventKind `json:"type"`
	}{event.Kind})
}

// UnmarshalJSON 复刻上游 `#[serde(other)]`：任何未知标签都落到 `EventUnknown`。
func (event *Event) UnmarshalJSON(data []byte) error {
	var probe struct {
		Type   string  `json:"type"`
		Tunnel *string `json:"tunnel"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return err
	}
	switch EventKind(probe.Type) {
	case EventTunnelCreated, EventCertificateChanged, EventTunnelDeleted:
		if probe.Tunnel == nil {
			return fmt.Errorf("missing field `tunnel`")
		}
		*event = Event{Kind: EventKind(probe.Type), Tunnel: *probe.Tunnel}
	case EventLeaving, EventJobEnqueued:
		*event = Event{Kind: EventKind(probe.Type)}
	default:
		*event = Event{Kind: EventUnknown}
	}
	return nil
}

// Hello 是链路建立后第一帧的内容，对齐上游 Hello。
type Hello struct {
	Version   uint32 `json:"version"`
	MachineID string `json:"machine_id"`
	Region    string `json:"region"`
	// Address 是内部监听地址，转发的访客去那里。
	Address string `json:"address"`
	// Epoch 每个进程生命期随机生成。
	Epoch     uint64 `json:"epoch"`
	StartedAt uint64 `json:"started_at"`
	Draining  bool   `json:"draining"`
}

// FrameKind 是帧标签。
type FrameKind string

const (
	FrameHello        FrameKind = "hello"
	FrameSnapshot     FrameKind = "snapshot"
	FrameSnapshotPart FrameKind = "snapshot_part"
	FrameAttached     FrameKind = "attached"
	FrameDetached     FrameKind = "detached"
	FrameEvent        FrameKind = "event"
	FramePing         FrameKind = "ping"
	FrameUnknown      FrameKind = "unknown"
)

// Snapshot 是本机表的首帧，对齐上游 `Frame::Snapshot`。
type Snapshot struct {
	Epoch   uint64  `json:"epoch"`
	Seq     uint64  `json:"seq"`
	SentAt  uint64  `json:"sent_at"`
	Entries []Entry `json:"entries"`
	// More 表示后面还有 `snapshot_part`。
	More bool `json:"more,omitempty"`
}

// SnapshotPart 是快照的后续帧，对齐上游 `Frame::SnapshotPart`（`more` 总会序列化）。
type SnapshotPart struct {
	Entries []Entry `json:"entries"`
	More    bool    `json:"more"`
}

// Attached 是本机新接上一个 bridge，对齐上游 `Frame::Attached`。
type Attached struct {
	Seq    uint64 `json:"seq"`
	SentAt uint64 `json:"sent_at"`
	Entry  Entry  `json:"entry"`
}

// Detached 是本机一个 bridge 消失，对齐上游 `Frame::Detached`。
type Detached struct {
	Seq    uint64 `json:"seq"`
	SentAt uint64 `json:"sent_at"`
	Tunnel string `json:"tunnel"`
	Bridge uint64 `json:"bridge"`
}

// EventFrame 携带一条隧道事件，对齐上游 `Frame::Event`。
type EventFrame struct {
	SentAt uint64 `json:"sent_at"`
	Event  Event  `json:"event"`
}

// Ping 是空闲保活，对齐上游 `Frame::Ping`。
type Ping struct {
	SentAt uint64 `json:"sent_at"`
}

// Frame 是线上的一帧，对齐上游 Frame（带 `type` 标签的联合）。
type Frame struct {
	Kind         FrameKind
	Hello        *Hello
	Snapshot     *Snapshot
	SnapshotPart *SnapshotPart
	Attached     *Attached
	Detached     *Detached
	Event        *EventFrame
	Ping         *Ping
}

// MarshalJSON 复刻上游内部标签：变体字段与 `type` 平铺在同一对象里。
func (frame Frame) MarshalJSON() ([]byte, error) {
	switch frame.Kind {
	case FrameHello:
		return json.Marshal(struct {
			Type FrameKind `json:"type"`
			Hello
		}{FrameHello, *frame.Hello})
	case FrameSnapshot:
		snapshot := *frame.Snapshot
		if snapshot.Entries == nil {
			snapshot.Entries = []Entry{}
		}
		return json.Marshal(struct {
			Type FrameKind `json:"type"`
			Snapshot
		}{FrameSnapshot, snapshot})
	case FrameSnapshotPart:
		part := *frame.SnapshotPart
		if part.Entries == nil {
			part.Entries = []Entry{}
		}
		return json.Marshal(struct {
			Type FrameKind `json:"type"`
			SnapshotPart
		}{FrameSnapshotPart, part})
	case FrameAttached:
		return json.Marshal(struct {
			Type FrameKind `json:"type"`
			Attached
		}{FrameAttached, *frame.Attached})
	case FrameDetached:
		return json.Marshal(struct {
			Type FrameKind `json:"type"`
			Detached
		}{FrameDetached, *frame.Detached})
	case FrameEvent:
		return json.Marshal(struct {
			Type FrameKind `json:"type"`
			EventFrame
		}{FrameEvent, *frame.Event})
	case FramePing:
		return json.Marshal(struct {
			Type FrameKind `json:"type"`
			Ping
		}{FramePing, *frame.Ping})
	}
	return json.Marshal(struct {
		Type FrameKind `json:"type"`
	}{FrameUnknown})
}

// UnmarshalJSON 复刻上游 `#[serde(other)]`：未知帧类型落到 `FrameUnknown`，未知字段忽略。
func (frame *Frame) UnmarshalJSON(data []byte) error {
	var probe struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return err
	}
	switch FrameKind(probe.Type) {
	case FrameHello:
		value := Hello{}
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		*frame = Frame{Kind: FrameHello, Hello: &value}
	case FrameSnapshot:
		value := Snapshot{}
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		*frame = Frame{Kind: FrameSnapshot, Snapshot: &value}
	case FrameSnapshotPart:
		value := SnapshotPart{}
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		*frame = Frame{Kind: FrameSnapshotPart, SnapshotPart: &value}
	case FrameAttached:
		value := Attached{}
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		*frame = Frame{Kind: FrameAttached, Attached: &value}
	case FrameDetached:
		value := Detached{}
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		*frame = Frame{Kind: FrameDetached, Detached: &value}
	case FrameEvent:
		value := EventFrame{}
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		*frame = Frame{Kind: FrameEvent, Event: &value}
	case FramePing:
		value := Ping{}
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		*frame = Frame{Kind: FramePing, Ping: &value}
	default:
		*frame = Frame{Kind: FrameUnknown}
	}
	return nil
}

// NoticeKind 区分 service 收到的两类消息。
type NoticeKind int

const (
	// NoticeEvent 是一条隧道事件。
	NoticeEvent NoticeKind = iota
	// NoticeLinkUp 表示一条链路刚建立：链路断开期间可能漏过事件。
	NoticeLinkUp
)

// Notice 是 service 从 mesh 听到的东西，对齐上游 Notice。
type Notice struct {
	Kind  NoticeKind
	Event Event
}

// Location 是一台持有某路由的机器，对齐上游 Location。
type Location struct {
	MachineID string
	Region    string
	Address   string
}

// MachineSize 是 `TableSizes` 的一行。
type MachineSize struct {
	MachineID string
	Bridges   int
}

// AddressState 是对端地址的三态，对齐上游 AddressState。
type AddressState int

const (
	// Connecting 表示正在拨号或等待重拨。
	Connecting AddressState = iota
	// Up 表示链路已建立。
	Up
	// Unreachable 表示最近一次拨号失败。
	Unreachable
)

// String 返回上游 `as_str` 的字符串。
func (state AddressState) String() string {
	switch state {
	case Up:
		return "up"
	case Unreachable:
		return "unreachable"
	}
	return "connecting"
}

type subscriber struct {
	queue  *frameQueue
	cancel context.CancelFunc
}

// local 是本机自己的条目与它们被广播的链路，对齐上游 Local。
type local struct {
	seq     uint64
	entries map[uint64]Entry
	links   map[uint64]subscriber
}

// peer 是一条已建立的对端链路，对齐上游 Peer。
type peer struct {
	hello       Hello
	link        uint64
	dialer      string
	cancel      context.CancelFunc
	connectedAt uint64
	seq         uint64
	entries     map[uint64]Entry
	// snapshotOpen 表示一帧分多段的快照正在到达。
	snapshotOpen bool
}

type bridgeKey struct {
	machine string
	bridge  uint64
}

// remote 是所有对端的表与索引，对齐上游 Remote。
type remote struct {
	peers map[string]*peer
	// index 从隧道映射到 `(machine, bridge)`。
	index map[string]map[bridgeKey]struct{}
}

func indexAdd(index map[string]map[bridgeKey]struct{}, machine string, entry Entry) {
	holders, ok := index[entry.Tunnel]
	if !ok {
		holders = map[bridgeKey]struct{}{}
		index[entry.Tunnel] = holders
	}
	holders[bridgeKey{machine, entry.Bridge}] = struct{}{}
}

func indexRemove(index map[string]map[bridgeKey]struct{}, machine string, entry Entry) {
	holders, ok := index[entry.Tunnel]
	if !ok {
		return
	}
	delete(holders, bridgeKey{machine, entry.Bridge})
	if len(holders) == 0 {
		delete(index, entry.Tunnel)
	}
}

// clear 清空一台对端的条目，对齐上游 `Remote::clear`。
func (rem *remote) clear(machine string) {
	known, ok := rem.peers[machine]
	if !ok {
		return
	}
	for _, entry := range known.entries {
		indexRemove(rem.index, machine, entry)
	}
	known.entries = map[uint64]Entry{}
}

type address struct {
	state AddressState
	// current 表示在上一次 DNS 答案里，或静态地址。
	current  bool
	isStatic bool
	seen     time.Time
}

// Mesh 是本机在 mesh 中的全部状态，对齐上游 Mesh。
type Mesh struct {
	MachineID string
	Region    string
	Epoch     uint64
	StartedAt uint64

	address        atomic.Pointer[string]
	secret         *peer_auth.Secret
	clock          clock.Clock
	config         Config
	statics        sync.Mutex
	staticsSet     []string
	local          sync.Mutex
	localSet       local
	remote         sync.Mutex
	remoteSet      remote
	addresses      sync.Mutex
	addressSet     map[netip.AddrPort]*address
	notices        *noticeQueue
	nextLink       atomic.Uint64
	draining       atomic.Bool
	discoverSignal chan struct{}
	halted         context.Context
	halt           context.CancelFunc
	silent         atomic.Bool
	held           sync.Mutex
	heldSet        []heldConn
	partitioned    sync.Mutex
	partitions     map[string]struct{}
	advertised     sync.Mutex
	advertise      *string
}

type heldConn struct {
	reader *bufio.Reader
	writer *bufio.Writer
}

// New 建出一台机器的 mesh，对齐上游 `Mesh::new`：返回本机与通知接收端。
func New(machineID string, region string, token string, clk clock.Clock, config Config) (*Mesh, *noticeQueue) {
	if config.Discovery == 0 {
		config.Discovery = DefaultConfig().Discovery
	}
	if config.Ping == 0 {
		config.Ping = DefaultConfig().Ping
	}
	if config.Dead == 0 {
		config.Dead = DefaultConfig().Dead
	}
	if config.SnapshotChunk == 0 {
		config.SnapshotChunk = SnapshotChunk
	}
	if config.Magic == "" || config.AcceptLabel == "" || config.DialLabel == "" {
		defaults := DefaultConfig()
		if config.Magic == "" {
			config.Magic = defaults.Magic
		}
		if config.AcceptLabel == "" {
			config.AcceptLabel = defaults.AcceptLabel
		}
		if config.DialLabel == "" {
			config.DialLabel = defaults.DialLabel
		}
	}
	notices := NewNoticeQueue()
	halted, halt := context.WithCancel(context.Background())
	machine := &Mesh{
		MachineID:      machineID,
		Region:         region,
		Epoch:          randomU64(),
		StartedAt:      clk.NowMS(),
		secret:         peer_auth.NewSecret(token),
		clock:          clk,
		config:         config,
		staticsSet:     append([]string(nil), config.Peers...),
		localSet:       local{entries: map[uint64]Entry{}, links: map[uint64]subscriber{}},
		remoteSet:      remote{peers: map[string]*peer{}, index: map[string]map[bridgeKey]struct{}{}},
		addressSet:     map[netip.AddrPort]*address{},
		notices:        notices,
		discoverSignal: make(chan struct{}, 1),
		halted:         halted,
		halt:           halt,
		partitions:     map[string]struct{}{},
	}
	machine.nextLink.Store(1)
	return machine, notices
}

// Magic returns the configured mesh greeting prefix.
func (m *Mesh) Magic() string { return m.config.Magic }

// SetAddress 设置本机的内部监听地址，对齐上游 `set_address`：只第一次生效。
func (m *Mesh) SetAddress(value string) {
	if m.address.Load() == nil {
		copied := value
		m.address.CompareAndSwap(nil, &copied)
	}
}

// SetAddressForTests 让 `hello` 谎报一个地址，对齐上游 `set_address_for_tests`。
func (m *Mesh) SetAddressForTests(value string) {
	m.advertised.Lock()
	defer m.advertised.Unlock()
	copied := value
	m.advertise = &copied
}

// Address 返回本机内部监听地址，未设置时为空串，对齐上游 `address`。
func (m *Mesh) Address() string {
	if value := m.address.Load(); value != nil {
		return *value
	}
	return ""
}

func (m *Mesh) ownAddress() (netip.AddrPort, bool) {
	parsed, err := netip.ParseAddrPort(m.Address())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return parsed, true
}

func (m *Mesh) now() uint64 {
	return m.clock.NowMS()
}

// hello 组装本机的 `hello`，对齐上游 `hello`。
func (m *Mesh) hello() Hello {
	m.advertised.Lock()
	address := m.Address()
	if m.advertise != nil {
		address = *m.advertise
	}
	m.advertised.Unlock()
	return Hello{
		Version:   Version,
		MachineID: m.MachineID,
		Region:    m.Region,
		Address:   address,
		Epoch:     m.Epoch,
		StartedAt: m.StartedAt,
		Draining:  m.draining.Load(),
	}
}

// broadcast 向每条链路发一帧；队列满的链路直接关闭（它会带新快照重连），对齐上游 `broadcast`。
func broadcast(state *local, frame []byte) {
	for link, sub := range state.links {
		if sub.queue.TrySend(frame) {
			continue
		}
		sub.cancel()
		sub.queue.Close()
		delete(state.links, link)
	}
}

// Attached 广播本机新接上的一个 bridge，对齐上游 `attached`。
func (m *Mesh) Attached(tunnel string, bridge uint64, routes []string, attachedAt uint64) {
	entry := Entry{Tunnel: tunnel, Bridge: bridge, Routes: append([]string(nil), routes...), AttachedAt: attachedAt}
	m.local.Lock()
	m.localSet.seq++
	frame := encode(Frame{Kind: FrameAttached, Attached: &Attached{
		Seq:    m.localSet.seq,
		SentAt: m.now(),
		Entry:  entry,
	}})
	m.localSet.entries[bridge] = entry
	broadcast(&m.localSet, frame)
	count := len(m.localSet.entries)
	m.local.Unlock()
	setMeshTable(m.MachineID, &count)
}

// Detached 广播本机一个 bridge 消失；从未广播过的 bridge 什么都不做，对齐上游 `detached`。
func (m *Mesh) Detached(tunnel string, bridge uint64) {
	m.local.Lock()
	if _, ok := m.localSet.entries[bridge]; !ok {
		m.local.Unlock()
		return
	}
	delete(m.localSet.entries, bridge)
	m.localSet.seq++
	frame := encode(Frame{Kind: FrameDetached, Detached: &Detached{
		Seq:    m.localSet.seq,
		SentAt: m.now(),
		Tunnel: tunnel,
		Bridge: bridge,
	}})
	broadcast(&m.localSet, frame)
	count := len(m.localSet.entries)
	m.local.Unlock()
	setMeshTable(m.MachineID, &count)
}

// Publish 把一条事件发给当前链接着的每台对端，对齐上游 `publish`。
func (m *Mesh) Publish(event Event) {
	frame := encode(Frame{Kind: FrameEvent, Event: &EventFrame{SentAt: m.now(), Event: event}})
	m.local.Lock()
	defer m.local.Unlock()
	broadcast(&m.localSet, frame)
}

// Leave 告诉每台对端本机正在停机，让它们别再往这里送访客，对齐上游 `leave`。
func (m *Mesh) Leave() {
	m.draining.Store(true)
	m.Publish(Event{Kind: EventLeaving})
}

// subscribe 建出一条新链路的队列，先放本机表的快照；之后广播的一切都在它后面按序到达。
func (m *Mesh) subscribe(cancel context.CancelFunc) (uint64, *frameQueue) {
	link := m.nextLink.Add(1) - 1
	queue := newFrameQueue(LinkQueue)
	m.local.Lock()
	defer m.local.Unlock()
	chunks := [][]Entry{{}}
	size := 0
	for _, entry := range m.localSet.entries {
		encoded, err := json.Marshal(entry)
		length := 0
		if err == nil {
			length = len(encoded)
		}
		if size+length > m.config.SnapshotChunk && len(chunks[len(chunks)-1]) > 0 {
			chunks = append(chunks, []Entry{})
			size = 0
		}
		size += length
		chunks[len(chunks)-1] = append(chunks[len(chunks)-1], entry)
	}
	count := len(chunks)
	for index, entries := range chunks {
		more := index+1 < count
		var frame Frame
		if index == 0 {
			frame = Frame{Kind: FrameSnapshot, Snapshot: &Snapshot{
				Epoch:   m.Epoch,
				Seq:     m.localSet.seq,
				SentAt:  m.now(),
				Entries: entries,
				More:    more,
			}}
		} else {
			frame = Frame{Kind: FrameSnapshotPart, SnapshotPart: &SnapshotPart{Entries: entries, More: more}}
		}
		queue.TrySend(encode(frame))
	}
	m.localSet.links[link] = subscriber{queue: queue, cancel: cancel}
	return link, queue
}

func (m *Mesh) unsubscribe(link uint64) {
	m.local.Lock()
	sub, ok := m.localSet.links[link]
	if ok {
		delete(m.localSet.links, link)
	}
	m.local.Unlock()
	if ok {
		sub.queue.Close()
	}
}

// Locate 返回持有某隧道某路由的在线机器（多条声明时取最新的接上者），`except` 排除一台，对齐上游 `locate`。
func (m *Mesh) Locate(tunnel string, route string, except *string) *Location {
	m.remote.Lock()
	defer m.remote.Unlock()
	holders := m.remoteSet.index[tunnel]
	var best *peer
	var bestAt uint64
	for key := range holders {
		if except != nil && key.machine == *except {
			continue
		}
		known, ok := m.remoteSet.peers[key.machine]
		if !ok {
			continue
		}
		entry, ok := known.entries[key.bridge]
		if !ok {
			continue
		}
		if known.hello.Draining || !containsString(entry.Routes, route) {
			continue
		}
		if best == nil || entry.AttachedAt >= bestAt {
			best = known
			bestAt = entry.AttachedAt
		}
	}
	if best == nil {
		return nil
	}
	return &Location{MachineID: best.hello.MachineID, Region: best.hello.Region, Address: best.hello.Address}
}

// Holders 返回持有某隧道任意一条 `routes` 的在线机器（`routes` 为空时匹配任意），对齐上游 `holders`。
func (m *Mesh) Holders(tunnel string, routes []string) []Location {
	m.remote.Lock()
	defer m.remote.Unlock()
	found := make([]Location, 0, 4)
	for key := range m.remoteSet.index[tunnel] {
		known, ok := m.remoteSet.peers[key.machine]
		if !ok {
			continue
		}
		entry, ok := known.entries[key.bridge]
		if !ok {
			continue
		}
		claims := len(routes) == 0 || overlaps(entry.Routes, routes)
		if known.hello.Draining || !claims || hasMachine(found, key.machine) {
			continue
		}
		found = append(found, Location{
			MachineID: known.hello.MachineID,
			Region:    known.hello.Region,
			Address:   known.hello.Address,
		})
	}
	return found
}

// PeerAddress 返回一台已链接机器的内部地址（即它 `hello` 给的、链路校验过的地址），对齐上游 `peer_address`。
func (m *Mesh) PeerAddress(machineID string) (string, bool) {
	m.remote.Lock()
	defer m.remote.Unlock()
	known, ok := m.remoteSet.peers[machineID]
	if !ok {
		return "", false
	}
	return known.hello.Address, true
}

// IsUp 报告该 ID 的机器此刻是否链接，对齐上游 `is_up`。
func (m *Mesh) IsUp(machineID string) bool {
	m.remote.Lock()
	defer m.remote.Unlock()
	_, ok := m.remoteSet.peers[machineID]
	return ok
}

func (m *Mesh) linked(target netip.AddrPort) bool {
	m.remote.Lock()
	defer m.remote.Unlock()
	for _, known := range m.remoteSet.peers {
		parsed, err := netip.ParseAddrPort(known.hello.Address)
		if err == nil && parsed == target {
			return true
		}
	}
	return false
}

// Complete 报告按地址认识的所有机器是否都已链接；未链接时事件可能漏，缓存答案只可信一小会儿。
func (m *Mesh) Complete() bool {
	current := make([]netip.AddrPort, 0, 8)
	m.addresses.Lock()
	for addr, known := range m.addressSet {
		if known.current {
			current = append(current, addr)
		}
	}
	m.addresses.Unlock()
	for _, addr := range current {
		if !m.linked(addr) {
			return false
		}
	}
	return true
}

func (m *Mesh) Peers() []string {
	m.remote.Lock()
	ids := make([]string, 0, len(m.remoteSet.peers))
	for id := range m.remoteSet.peers {
		ids = append(ids, id)
	}
	m.remote.Unlock()
	sort.Strings(ids)
	return ids
}

// TableSizes 返回每台机器的表内 bridge 数（本机在前），对齐上游 `table_sizes`。
func (m *Mesh) TableSizes() []MachineSize {
	m.local.Lock()
	sizes := []MachineSize{{MachineID: m.MachineID, Bridges: len(m.localSet.entries)}}
	m.local.Unlock()
	m.remote.Lock()
	rest := make([]MachineSize, 0, len(m.remoteSet.peers))
	for _, known := range m.remoteSet.peers {
		rest = append(rest, MachineSize{MachineID: known.hello.MachineID, Bridges: len(known.entries)})
	}
	m.remote.Unlock()
	sort.Slice(rest, func(left, right int) bool { return rest[left].MachineID < rest[right].MachineID })
	return append(sizes, rest...)
}

// View 返回 `/api/admin/stats` 用的全部机器与链路，对齐上游 `view`。
func (m *Mesh) View() map[string]any {
	summary := func(entries map[uint64]Entry) (int, int, int) {
		tunnels := map[string]struct{}{}
		routes := 0
		for _, entry := range entries {
			tunnels[entry.Tunnel] = struct{}{}
			routes += len(entry.Routes)
		}
		return len(entries), len(tunnels), routes
	}
	machines := make([]map[string]any, 0, 8)
	m.local.Lock()
	bridges, tunnels, routes := summary(m.localSet.entries)
	machines = append(machines, map[string]any{
		"machine_id": m.MachineID,
		"region":     m.Region,
		"address":    m.Address(),
		"bridges":    bridges,
		"tunnels":    tunnels,
		"routes":     routes,
		"link":       "self",
		"draining":   m.draining.Load(),
		"epoch":      fmt.Sprintf("%d", m.Epoch),
		"started_at": m.StartedAt,
		"seq":        m.localSet.seq,
	})
	m.local.Unlock()
	m.remote.Lock()
	for _, known := range m.remoteSet.peers {
		bridges, tunnels, routes := summary(known.entries)
		machines = append(machines, map[string]any{
			"machine_id":   known.hello.MachineID,
			"region":       known.hello.Region,
			"address":      known.hello.Address,
			"bridges":      bridges,
			"tunnels":      tunnels,
			"routes":       routes,
			"link":         "up",
			"draining":     known.hello.Draining,
			"epoch":        fmt.Sprintf("%d", known.hello.Epoch),
			"started_at":   known.hello.StartedAt,
			"seq":          known.seq,
			"connected_at": known.connectedAt,
		})
	}
	m.remote.Unlock()
	sort.SliceStable(machines, func(left, right int) bool {
		leftRegion, _ := machines[left]["region"].(string)
		rightRegion, _ := machines[right]["region"].(string)
		if leftRegion != rightRegion {
			return leftRegion < rightRegion
		}
		leftID, _ := machines[left]["machine_id"].(string)
		rightID, _ := machines[right]["machine_id"].(string)
		return leftID < rightID
	})
	regions := map[string]int{}
	total := 0
	for _, machine := range machines {
		bridges, _ := machine["bridges"].(int)
		total += bridges
		region, _ := machine["region"].(string)
		regions[region] += bridges
	}
	states := map[string]int{}
	list := make([]map[string]any, 0, 8)
	for _, entry := range m.addressStates() {
		name := entry.state.String()
		states[name]++
		list = append(list, map[string]any{"address": entry.addr.String(), "state": name})
	}
	sort.SliceStable(list, func(left, right int) bool {
		leftAddress, _ := list[left]["address"].(string)
		rightAddress, _ := list[right]["address"].(string)
		return leftAddress < rightAddress
	})
	return map[string]any{
		"bridges":   total,
		"regions":   regions,
		"machines":  machines,
		"peers":     states,
		"addresses": list,
		"complete":  m.Complete(),
	}
}

// encode 把一帧编成 4 字节大端长度 + JSON，对齐上游 `encode`。
func encode(frame Frame) []byte {
	payload, err := json.Marshal(frame)
	if err != nil {
		panic("mesh: frames serialize: " + err.Error())
	}
	out := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(out, uint32(len(payload)))
	copy(out[4:], payload)
	return out
}

// deadlineSetter 是能设读超时的读端（`net.Conn`）；内存读端为 nil 时跳过设超时。
type deadlineSetter interface {
	SetReadDeadline(deadline time.Time) error
}

// frameReader 把缓冲读与超时能力绑在一起，替代上游 `read_frame` 的泛型读端。
type frameReader struct {
	reader    *bufio.Reader
	deadlines deadlineSetter
}

func (source frameReader) setDeadline(wait time.Duration) {
	if source.deadlines != nil {
		_ = source.deadlines.SetReadDeadline(time.Now().Add(wait))
	}
}

// readFrame 读一帧：先读长度（`wait` 为上限），长度超过 `max` 时在读体之前就拒绝，
// 再读体（`FrameBodyTimeout` 为上限）并解码，对齐上游 `read_frame`。
func readFrame(source frameReader, buffer *[]byte, wait time.Duration, max int) (Frame, error) {
	source.setDeadline(wait)
	var lengthBytes [4]byte
	if _, err := io.ReadFull(source.reader, lengthBytes[:]); err != nil {
		if isTimeout(err) {
			return Frame{}, fmt.Errorf("no frame for %s", rustDuration(wait))
		}
		return Frame{}, fmt.Errorf("reading a frame: %w", err)
	}
	length := int(binary.BigEndian.Uint32(lengthBytes[:]))
	if length > max {
		return Frame{}, fmt.Errorf("a frame of %d bytes", length)
	}
	if cap(*buffer) < length {
		*buffer = make([]byte, length)
	} else {
		*buffer = (*buffer)[:length]
	}
	source.setDeadline(FrameBodyTimeout)
	if _, err := io.ReadFull(source.reader, *buffer); err != nil {
		if isTimeout(err) {
			return Frame{}, fmt.Errorf("a frame body took over %s", rustDuration(FrameBodyTimeout))
		}
		return Frame{}, fmt.Errorf("reading a frame: %w", err)
	}
	var frame Frame
	if err := json.Unmarshal(*buffer, &frame); err != nil {
		return Frame{}, fmt.Errorf("decoding a frame: %w", err)
	}
	return frame, nil
}

// saneTime 返回对端的时间；比本机钟快过 `MaxClockAheadMS` 时取 `now`，对齐上游 `sane_time`。
func saneTime(at uint64, now uint64) uint64 {
	if at > now+MaxClockAheadMS {
		return now
	}
	return at
}

// validID 校验机器 ID 能否出现在握手行里，对齐上游 `valid_id`。
func validID(id string) bool {
	if id == "" || len(id) > maxMachineIDLength {
		return false
	}
	for index := 0; index < len(id); index++ {
		character := id[index]
		if character <= ' ' || character > '~' {
			return false
		}
	}
	return true
}

// validNonce 校验握手行里的 nonce，对齐上游 `valid_nonce`。
func validNonce(nonce string) bool {
	if len(nonce) < minNonceLength || len(nonce) > maxNonceLength {
		return false
	}
	for index := 0; index < len(nonce); index++ {
		if !isHexDigit(nonce[index]) {
			return false
		}
	}
	return true
}

// readLine 在 `HandshakeTimeout` 内读一行（不含换行），对齐上游 `read_line`。
func readLine(reader *bufio.Reader, deadlines deadlineSetter) (string, error) {
	if deadlines != nil {
		_ = deadlines.SetReadDeadline(time.Now().Add(HandshakeTimeout))
	}
	line := make([]byte, 0, 128)
	for len(line) < maxGreetingBytes {
		character, err := reader.ReadByte()
		if err != nil {
			if isTimeout(err) {
				return "", errors.New("no greeting")
			}
			return "", err
		}
		line = append(line, character)
		if character == '\n' {
			return string(line[:len(line)-1]), nil
		}
	}
	return "", errors.New("no greeting")
}

// proven 是握手确立的对端身份，对齐上游 Proven。
type proven struct {
	machine string
	remote  netip.Addr
}

func randomU64() uint64 {
	raw := crypto.RandomBytes(8)
	return binary.BigEndian.Uint64(raw)
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func overlaps(values []string, others []string) bool {
	for _, value := range values {
		if containsString(others, value) {
			return true
		}
	}
	return false
}

func hasMachine(found []Location, machine string) bool {
	for _, known := range found {
		if known.MachineID == machine {
			return true
		}
	}
	return false
}

func isHexDigit(character byte) bool {
	switch {
	case character >= '0' && character <= '9':
		return true
	case character >= 'a' && character <= 'f':
		return true
	case character >= 'A' && character <= 'F':
		return true
	}
	return false
}
