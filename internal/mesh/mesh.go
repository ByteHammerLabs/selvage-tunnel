// Each machine keeps a private-network TCP link to every other machine, using it to
// replicate the location table of which machine holds which bridge and to broadcast
// tunnel events.
//
//   - Membership: peers come from one DNS name (resolved with this machine's internal
//     port) and from static addresses; when both addresses of a pair are known, the
//     higher one dials after a delay, so a pair usually has one link. If two links
//     exist at once, both ends keep the same one.
//   - Link: a challenge-response on the internal listener that never sends the shared
//     secret. The dialer sends `mesh magic <machine> <nonce>\n`, the acceptor replies
//     `<machine> <nonce> <proof>\n`, and the dialer answers `<proof>\n`; both proofs
//     are HMAC-SHA256 over `peer_auth` (verified in constant time). Frames follow:
//     4-byte big-endian length plus JSON. A `hello` from another machine closes the link.
//   - Table: each machine writes only its own entries, so no consensus is needed; a
//     restarted machine has a new `epoch`, whose snapshot replaces the old lifetime.
//   - Events: tunnel created / certificate changed / tunnel deleted / leaving / job
//     enqueued are delivered to the service as `Notice`; events during a link outage
//     are lost, so every new link reports one `NoticeLinkUp`.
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

// Version is the frame format version in `hello`; unknown frame types and fields are ignored, so adding fields does not require a version bump.
const Version uint32 = 1

// Capacity limits for frames and queues.
const (
	MaxFrame        = 16 << 20
	MaxHello        = 4 << 10
	SnapshotChunk   = 4 << 20
	MaxClockAheadMS = 5_000
	LinkQueue       = 200_000
	WriteBatch      = 1 << 20
)

// Timeouts and backoff values.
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

// Config controls peer discovery, timers, and address verification.
type Config struct {
	// DNS names a DNS name whose addresses are the peers; the port is this machine's internal port.
	DNS *string `json:"dns"`
	// Peers lists static peer addresses as `host:port`.
	Peers []string `json:"peers"`
	// Discovery is the interval for re-resolving peers.
	Discovery time.Duration `json:"-"`
	// Ping is the idle ping interval.
	Ping time.Duration `json:"-"`
	// Dead is how long a peer may be silent before it is considered down.
	Dead time.Duration `json:"-"`
	// MachineDNS is the template for this machine's own address (`{}` is replaced with the machine ID); a peer's `hello` address must resolve to it.
	MachineDNS *string `json:"machine_dns"`
	// VerifyAddress requires a peer's `hello` address to match where it connects from (or the address that was dialed).
	VerifyAddress bool `json:"verify_address"`
	// SnapshotChunk is the encoded-size limit for each snapshot frame.
	SnapshotChunk int `json:"snapshot_chunk"`
	// Magic/AcceptLabel/DialLabel come from the brand protocol configuration.
	Magic       string `json:"-"`
	AcceptLabel string `json:"-"`
	DialLabel   string `json:"-"`
}

// DefaultConfig returns the default mesh configuration.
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

// Entry is one attached bridge and the routes it claims.
type Entry struct {
	Tunnel string `json:"tunnel"`
	// Bridge is unique within one lifetime of a machine.
	Bridge uint64   `json:"bridge"`
	Routes []string `json:"routes"`
	// AttachedAt is the holder's clock in Unix milliseconds: when two machines claim the same route, the newer attach wins.
	AttachedAt uint64 `json:"attached_at"`
}

// EventKind is an event tag.
type EventKind string

const (
	EventTunnelCreated      EventKind = "tunnel_created"
	EventCertificateChanged EventKind = "certificate_changed"
	EventTunnelDeleted      EventKind = "tunnel_deleted"
	EventLeaving            EventKind = "leaving"
	EventJobEnqueued        EventKind = "job_enqueued"
	EventUnknown            EventKind = "unknown"
)

// Event is a tunnel event; `Unknown` catches unrecognized tags.
type Event struct {
	Kind EventKind
	// Tunnel is set only on the three variants that carry a `tunnel` field.
	Tunnel string
}

// MarshalJSON writes the internally tagged wire shape.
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

// UnmarshalJSON maps any unknown tag to `EventUnknown`.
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

// Hello is the content of the first frame after a link is established.
type Hello struct {
	Version   uint32 `json:"version"`
	MachineID string `json:"machine_id"`
	Region    string `json:"region"`
	// Address is the internal listener address where forwarded visitors are sent.
	Address string `json:"address"`
	// Epoch is random per process lifetime.
	Epoch     uint64 `json:"epoch"`
	StartedAt uint64 `json:"started_at"`
	Draining  bool   `json:"draining"`
}

// FrameKind is a frame tag.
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

// Snapshot is the first frame of this machine's table.
type Snapshot struct {
	Epoch   uint64  `json:"epoch"`
	Seq     uint64  `json:"seq"`
	SentAt  uint64  `json:"sent_at"`
	Entries []Entry `json:"entries"`
	// More reports that a `snapshot_part` follows.
	More bool `json:"more,omitempty"`
}

// SnapshotPart is a continuation of a snapshot (`more` is always serialized).
type SnapshotPart struct {
	Entries []Entry `json:"entries"`
	More    bool    `json:"more"`
}

// Attached reports that this machine attached a new bridge.
type Attached struct {
	Seq    uint64 `json:"seq"`
	SentAt uint64 `json:"sent_at"`
	Entry  Entry  `json:"entry"`
}

// Detached reports that a bridge disappeared on this machine.
type Detached struct {
	Seq    uint64 `json:"seq"`
	SentAt uint64 `json:"sent_at"`
	Tunnel string `json:"tunnel"`
	Bridge uint64 `json:"bridge"`
}

// EventFrame carries one tunnel event.
type EventFrame struct {
	SentAt uint64 `json:"sent_at"`
	Event  Event  `json:"event"`
}

// Ping is an idle keepalive.
type Ping struct {
	SentAt uint64 `json:"sent_at"`
}

// Frame is one frame on the wire (a union tagged with `type`).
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

// MarshalJSON writes the internally tagged wire shape: variant fields are flattened alongside `type`.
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

// UnmarshalJSON maps unknown frame types to `FrameUnknown` and ignores unknown fields.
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

// NoticeKind distinguishes the two kinds of messages the service receives.
type NoticeKind int

const (
	// NoticeEvent is a tunnel event.
	NoticeEvent NoticeKind = iota
	// NoticeLinkUp reports that a link was just established: events may have been missed while it was down.
	NoticeLinkUp
)

// Notice is a message the service receives from the mesh.
type Notice struct {
	Kind  NoticeKind
	Event Event
}

// Location is a machine that holds a route.
type Location struct {
	MachineID string
	Region    string
	Address   string
}

// MachineSize is one row of `TableSizes`.
type MachineSize struct {
	MachineID string
	Bridges   int
}

// AddressState is the three-state status of a peer address.
type AddressState int

const (
	// Connecting means dialing is in progress or waiting to retry.
	Connecting AddressState = iota
	// Up means the link is established.
	Up
	// Unreachable means the most recent dial failed.
	Unreachable
)

// String returns the state name used on the wire and in stats.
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

// local holds this machine's own entries and the links they are broadcast on.
type local struct {
	seq     uint64
	entries map[uint64]Entry
	links   map[uint64]subscriber
}

// peer is an established link to another machine.
type peer struct {
	hello       Hello
	link        uint64
	dialer      string
	cancel      context.CancelFunc
	connectedAt uint64
	seq         uint64
	entries     map[uint64]Entry
	// snapshotOpen reports that a multi-part snapshot is arriving.
	snapshotOpen bool
}

type bridgeKey struct {
	machine string
	bridge  uint64
}

// remote holds every peer table and index.
type remote struct {
	peers map[string]*peer
	// index maps a tunnel to `(machine, bridge)`.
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

// clear removes one peer's entries.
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
	// current reports whether the address was in the latest DNS answer or is static.
	current  bool
	isStatic bool
	seen     time.Time
}

// Mesh holds all of this machine's mesh state.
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

// New creates a machine's mesh and returns it together with the notice receiver.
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

// SetAddress sets this machine's internal listener address; only the first call takes effect.
func (m *Mesh) SetAddress(value string) {
	if m.address.Load() == nil {
		copied := value
		m.address.CompareAndSwap(nil, &copied)
	}
}

// SetAddressForTests makes `hello` advertise a different address.
func (m *Mesh) SetAddressForTests(value string) {
	m.advertised.Lock()
	defer m.advertised.Unlock()
	copied := value
	m.advertise = &copied
}

// Address returns this machine's internal listener address, or an empty string when unset.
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

// hello builds this machine's `hello`.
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

// broadcast sends one frame to every link; a link whose queue is full is closed (it will reconnect with a new snapshot).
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

// Attached broadcasts a bridge newly attached on this machine.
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

// Detached broadcasts that a bridge disappeared on this machine; a bridge that was never broadcast is ignored.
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

// Publish sends an event to every currently linked peer.
func (m *Mesh) Publish(event Event) {
	frame := encode(Frame{Kind: FrameEvent, Event: &EventFrame{SentAt: m.now(), Event: event}})
	m.local.Lock()
	defer m.local.Unlock()
	broadcast(&m.localSet, frame)
}

// Leave tells every peer that this machine is shutting down so they stop sending visitors here.
func (m *Mesh) Leave() {
	m.draining.Store(true)
	m.Publish(Event{Kind: EventLeaving})
}

// subscribe creates the queue for a new link, starting with a snapshot of this machine's table; everything broadcast afterwards follows in order.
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

// Locate returns an online machine that holds the given route of a tunnel (the newest attach wins when several claim it); `except` excludes one machine.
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

// Holders returns online machines that hold any of the tunnel's `routes` (an empty `routes` matches any).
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

// PeerAddress returns the internal address of a linked machine (the verified address from its `hello`).
func (m *Mesh) PeerAddress(machineID string) (string, bool) {
	m.remote.Lock()
	defer m.remote.Unlock()
	known, ok := m.remoteSet.peers[machineID]
	if !ok {
		return "", false
	}
	return known.hello.Address, true
}

// IsUp reports whether the machine with this ID is linked right now.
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

// Complete reports whether every machine known by address is linked; while one is missing, events may be lost, so cached answers are only briefly trusted.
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

// TableSizes returns the number of bridges in each machine's table (this machine first).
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

// View returns every machine and link for `/api/admin/stats`.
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

// encode frames a message as a 4-byte big-endian length plus JSON.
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

// deadlineSetter is a reader that can set a read deadline (`net.Conn`); in-memory readers have none, so the deadline is skipped.
type deadlineSetter interface {
	SetReadDeadline(deadline time.Time) error
}

// frameReader binds a buffered reader to its deadline support.
type frameReader struct {
	reader    *bufio.Reader
	deadlines deadlineSetter
}

func (source frameReader) setDeadline(wait time.Duration) {
	if source.deadlines != nil {
		_ = source.deadlines.SetReadDeadline(time.Now().Add(wait))
	}
}

// readFrame reads one frame: first the length (bounded by `wait`), rejecting a length over `max` before reading the body, then the body (bounded by `FrameBodyTimeout`) and its decode.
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

// saneTime returns the peer's timestamp, clamped to `now` when it is more than `MaxClockAheadMS` ahead of this clock.
func saneTime(at uint64, now uint64) uint64 {
	if at > now+MaxClockAheadMS {
		return now
	}
	return at
}

// validID validates a machine ID for use in a handshake line.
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

// validNonce validates a nonce in a handshake line.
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

// readLine reads one line without the newline within `HandshakeTimeout`.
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

// proven is the peer identity established by the handshake.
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
