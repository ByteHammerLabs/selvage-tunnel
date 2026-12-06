// Package peerroom implements the server side of the selvage-tunnel peer mode:
// an in-memory room registry for the "selvage-tunnel.p2p.v1" signaling subprotocol
// (the legacy P2P subprotocol is still accepted) and a paired byte relay for
// "selvage-tunnel.p2p.relay.v1" (legacy relay name accepted).
//
// The package is deliberately independent of internal/p2p: it only moves
// WebSocket text/binary frames and never imports ICE, QUIC, or the client
// transport. The server therefore never parses peer TLS; the relay only sees
// ciphertext.
package peerroom

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/websocket"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

// Config bounds an in-memory room manager. Zero fields take the defaults from
// pkg/protocol/p2p.
type Config struct {
	MaxRooms    int
	JoinTimeout time.Duration
	PairTimeout time.Duration
	MaxLifetime time.Duration
	MaxSignal   int
	MaxRelay    int
	Queue       int
	// UsedTTL bounds how long a closed room key is remembered. A reused key
	// is rejected for this window (one-time room IDs, magic-wormhole style).
	UsedTTL time.Duration
	// MaxUsed bounds the tombstone map. The oldest key is evicted first.
	MaxUsed int
	// MaxConnectionsPerIP bounds concurrent signaling+relay sockets per source IP.
	MaxConnectionsPerIP int
}

func DefaultConfig() Config {
	return Config{
		MaxRooms:            peerproto.MaxRooms,
		JoinTimeout:         peerproto.JoinTimeout,
		PairTimeout:         peerproto.PairTimeout,
		MaxLifetime:         peerproto.MaxLifetime,
		MaxSignal:           peerproto.MaxSignalMessage,
		MaxRelay:            peerproto.MaxRelayFrame,
		Queue:               peerproto.MaxSignalingQueue,
		UsedTTL:             2 * time.Hour,
		MaxUsed:             4096,
		MaxConnectionsPerIP: 64,
	}
}

func (c Config) withDefaults() Config {
	if c.MaxRooms <= 0 {
		c.MaxRooms = peerproto.MaxRooms
	}
	if c.JoinTimeout <= 0 {
		c.JoinTimeout = peerproto.JoinTimeout
	}
	if c.PairTimeout <= 0 {
		c.PairTimeout = peerproto.PairTimeout
	}
	if c.MaxLifetime <= 0 {
		c.MaxLifetime = peerproto.MaxLifetime
	}
	if c.MaxSignal <= 0 {
		c.MaxSignal = peerproto.MaxSignalMessage
	}
	if c.MaxRelay <= 0 {
		c.MaxRelay = peerproto.MaxRelayFrame
	}
	if c.Queue <= 0 {
		c.Queue = peerproto.MaxSignalingQueue
	}
	if c.UsedTTL <= 0 {
		c.UsedTTL = 2 * time.Hour
	}
	if c.MaxUsed <= 0 {
		c.MaxUsed = 4096
	}
	if c.MaxConnectionsPerIP == 0 {
		c.MaxConnectionsPerIP = 64
	}
	return c
}

var (
	errClosed       = errors.New("peerroom: closed")
	errTooManyRooms = errors.New("peerroom: too many rooms")
	errRoleTaken    = errors.New("peerroom: role taken")
	errRoomFull     = errors.New("peerroom: room full")
	errInvalidRole  = errors.New("peerroom: invalid role")
	errInvalidRelay = errors.New("peerroom: invalid relay token")
	errRelayFull    = errors.New("peerroom: relay full")
	errInternal     = errors.New("peerroom: internal")
)

// Manager owns the in-memory room table. It is safe for concurrent use and
// implements the api.PeerHandler contract.
type Manager struct {
	cfg    Config
	mu     sync.Mutex
	rooms  map[string]*room
	used   map[string]time.Time
	perIP  map[string]int
	closed bool
}

// NewManager creates a manager with the given bounds.
func NewManager(cfg Config) *Manager {
	return &Manager{
		cfg:   cfg.withDefaults(),
		rooms: make(map[string]*room),
		used:  make(map[string]time.Time),
		perIP: make(map[string]int),
	}
}

func remoteIP(conn net.Conn) string {
	if conn == nil || conn.RemoteAddr() == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}

func quotaIP(conn net.Conn, source netip.Addr) string {
	if source.IsValid() {
		return source.Unmap().String()
	}
	return remoteIP(conn)
}

func (m *Manager) acquireIP(conn net.Conn) bool {
	return m.acquireIPFor(conn, netip.Addr{})
}

func (m *Manager) acquireIPFor(conn net.Conn, source netip.Addr) bool {
	ip := quotaIP(conn, source)
	if ip == "" {
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	if m.cfg.MaxConnectionsPerIP > 0 && m.perIP[ip] >= m.cfg.MaxConnectionsPerIP {
		return false
	}
	m.perIP[ip]++
	return true
}

func (m *Manager) releaseIP(conn net.Conn) {
	m.releaseIPFor(conn, netip.Addr{})
}

func (m *Manager) releaseIPFor(conn net.Conn, source netip.Addr) {
	ip := quotaIP(conn, source)
	if ip == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.perIP[ip] <= 1 {
		delete(m.perIP, ip)
	} else {
		m.perIP[ip]--
	}
}

// Connect runs one signaling WebSocket from the first join through close.
func (m *Manager) Connect(ctx context.Context, version peerproto.Version, code string, conn net.Conn) {
	m.connect(ctx, version, code, conn, netip.Addr{})
}

// ConnectWithSource is Connect with a trusted client address from the API layer.
func (m *Manager) ConnectWithSource(ctx context.Context, version peerproto.Version, code string, conn net.Conn, source netip.Addr) {
	m.connect(ctx, version, code, conn, source)
}

func (m *Manager) connect(ctx context.Context, version peerproto.Version, code string, conn net.Conn, source netip.Addr) {
	if !m.acquireIPFor(conn, source) {
		reject(conn, peerproto.CodeTooManyConnections, "too many connections from this address", 1013)
		return
	}
	defer m.releaseIPFor(conn, source)
	if !validVersion(version) {
		reject(conn, peerproto.CodeInvalidJoin, "invalid protocol version", 1008)
		return
	}
	if !validRoom(version, code) {
		reject(conn, peerproto.CodeInvalidCode, "invalid room code", 1008)
		return
	}
	if m.roomUsed(roomKey(version, code)) {
		reject(conn, peerproto.CodeRoomExpired, "room already used", 1008)
		return
	}
	reader := websocket.NewReader(conn, m.cfg.MaxSignal)
	writer := websocket.NewWriter(conn)
	joinCtx, cancel := context.WithTimeout(ctx, m.cfg.JoinTimeout)
	message, ok, err := reader.Next(joinCtx)
	cancel()
	if err != nil {
		var tooLarge *websocket.TooLargeError
		if errors.As(err, &tooLarge) {
			rejectWriter(conn, writer, peerproto.CodeInvalidMessage, "message too large", 1009)
			return
		}
		errorCode := peerproto.CodeInvalidJoin
		reason := "join required"
		if errors.Is(err, context.DeadlineExceeded) {
			errorCode = peerproto.CodeJoinTimeout
			reason = "join timeout"
		}
		rejectWriter(conn, writer, errorCode, reason, 1008)
		return
	}
	if !ok {
		_ = conn.Close()
		return
	}
	if message.Kind != websocket.KindText {
		rejectWriter(conn, writer, peerproto.CodeInvalidJoin, "join required", 1008)
		return
	}
	var join peerproto.Join
	if err := json.Unmarshal([]byte(message.Text), &join); err != nil || join.Type != peerproto.TypeJoin {
		rejectWriter(conn, writer, peerproto.CodeInvalidJoin, "invalid join", 1008)
		return
	}
	if !peerproto.RoleValid(join.Role) {
		rejectWriter(conn, writer, peerproto.CodeInvalidJoin, "invalid role", 1008)
		return
	}
	if len(join.Transports) > peerproto.MaxTransports {
		rejectWriter(conn, writer, peerproto.CodeInvalidJoin, "too many transports", 1008)
		return
	}
	for _, name := range join.Transports {
		if len(name) > peerproto.MaxTransportName {
			rejectWriter(conn, writer, peerproto.CodeInvalidJoin, "transport name too long", 1008)
			return
		}
	}
	peer, err := newPeer(conn, reader, writer, join.Role, join.Transports, join.Private, join.PrivateVersion, m.cfg.Queue)
	if err != nil {
		rejectWriter(conn, writer, peerproto.CodeInternal, "internal error", 1011)
		return
	}
	room, newlyPaired, err := m.register(version, code, peer)
	if err != nil {
		peer.reject(err)
		return
	}
	go peer.writeLoop()
	if newlyPaired {
		room.pair()
	}
	peer.readLoop()
}

// Relay runs one side of the paired byte relay after the API has upgraded the
// WebSocket. The token is revalidated here to close the race with ValidRelay.
func (m *Manager) Relay(ctx context.Context, version peerproto.Version, code, token string, conn net.Conn) {
	m.relay(ctx, version, code, token, conn, netip.Addr{})
}

// RelayWithSource is Relay with a trusted client address from the API layer.
func (m *Manager) RelayWithSource(ctx context.Context, version peerproto.Version, code, token string, conn net.Conn, source netip.Addr) {
	m.relay(ctx, version, code, token, conn, source)
}

func (m *Manager) relay(ctx context.Context, version peerproto.Version, code, token string, conn net.Conn, source netip.Addr) {
	if !m.acquireIPFor(conn, source) {
		reject(conn, peerproto.CodeTooManyConnections, "too many connections from this address", 1013)
		return
	}
	defer m.releaseIPFor(conn, source)
	if !validVersion(version) || !validRoom(version, code) || !m.ValidRelay(version, code, token) {
		reject(conn, peerproto.CodeInvalidRelay, "invalid relay token", 1008)
		return
	}
	relay, err := newRelayPeer(conn, m.cfg.MaxRelay, m.cfg.Queue)
	if err != nil {
		reject(conn, peerproto.CodeInternal, "internal error", 1011)
		return
	}
	m.mu.Lock()
	room := m.rooms[roomKey(version, code)]
	m.mu.Unlock()
	if room == nil {
		reject(conn, peerproto.CodeInvalidRelay, "invalid relay token", 1008)
		return
	}
	if err := room.attachRelay(relay, token); err != nil {
		relay.reject(err)
		return
	}
	go relay.writeLoop()
	relay.readLoop()
}

// ValidRelay reports whether code/token may open a relay slot. The API uses it
// before upgrading so an invalid token is a plain HTTP 404.
func (m *Manager) ValidRelay(version peerproto.Version, code, token string) bool {
	if !validVersion(version) || !validRoom(version, code) {
		return false
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return false
	}
	room := m.rooms[roomKey(version, code)]
	m.mu.Unlock()
	if room == nil {
		return false
	}
	return room.validRelay(token)
}

// Close closes every room and rejects future joins/relays. It is idempotent.
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	rooms := make([]*room, 0, len(m.rooms))
	for _, room := range m.rooms {
		rooms = append(rooms, room)
	}
	m.rooms = make(map[string]*room)
	m.mu.Unlock()
	for _, room := range rooms {
		room.close(1001, "server shutting down")
	}
}

func (m *Manager) register(version peerproto.Version, code string, peer *peer) (*room, bool, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, false, errClosed
	}
	key := roomKey(version, code)
	room := m.rooms[key]
	if room == nil {
		if len(m.rooms) >= m.cfg.MaxRooms {
			m.mu.Unlock()
			return nil, false, errTooManyRooms
		}
		created, err := newRoom(m, version, code, m.cfg)
		if err != nil {
			m.mu.Unlock()
			return nil, false, errInternal
		}
		m.rooms[key] = created
		room = created
	}
	m.mu.Unlock()
	return room.join(peer)
}

func (m *Manager) remove(room *room) {
	m.mu.Lock()
	if m.rooms[room.key] == room {
		delete(m.rooms, room.key)
		m.rememberUsed(room.key)
	}
	m.mu.Unlock()
}

// roomUsed reports whether key was closed within UsedTTL. Expired entries are
// removed opportunistically.
func (m *Manager) roomUsed(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	expiry, ok := m.used[key]
	if !ok {
		return false
	}
	if !time.Now().Before(expiry) {
		delete(m.used, key)
		return false
	}
	return true
}

// rememberUsed records a closed room key; the caller holds m.mu.
func (m *Manager) rememberUsed(key string) {
	now := time.Now()
	for used, expiry := range m.used {
		if !now.Before(expiry) {
			delete(m.used, used)
		}
	}
	m.used[key] = now.Add(m.cfg.UsedTTL)
	for len(m.used) > m.cfg.MaxUsed {
		oldestKey := ""
		var oldest time.Time
		for used, expiry := range m.used {
			if oldestKey == "" || expiry.Before(oldest) {
				oldestKey = used
				oldest = expiry
			}
		}
		delete(m.used, oldestKey)
	}
}

func roomKey(version peerproto.Version, code string) string {
	return string(version) + ":" + code
}

func validVersion(version peerproto.Version) bool {
	return version == peerproto.VersionV2 || version == peerproto.VersionV3
}

func validRoom(version peerproto.Version, code string) bool {
	if version == peerproto.VersionV3 {
		return peerproto.ValidNameplate(code)
	}
	return peerproto.ValidCode(code)
}

func newRoom(manager *Manager, version peerproto.Version, code string, cfg Config) (*room, error) {
	var raw [64]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	creatorToken := hex.EncodeToString(raw[:32])
	joinerToken := hex.EncodeToString(raw[32:])
	room := &room{
		manager:     manager,
		key:         roomKey(version, code),
		version:     version,
		code:        code,
		relayTokens: [2]string{creatorToken, joinerToken},
	}
	room.pairTimer = time.AfterFunc(cfg.PairTimeout, func() {
		room.closeWithError(peerproto.CodePairTimeout, "pair timeout", 1008, "pair timeout")
	})
	room.lifeTimer = time.AfterFunc(cfg.MaxLifetime, func() {
		room.closeWithError(peerproto.CodeRoomExpired, "room expired", 1001, "room expired")
	})
	return room, nil
}

func tokenEqual(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func reject(conn net.Conn, errorCode, message string, closeCode uint16) {
	rejectWriter(conn, websocket.NewWriter(conn), errorCode, message, closeCode)
}

func rejectWriter(conn net.Conn, writer *websocket.Writer, errorCode, message string, closeCode uint16) {
	body, err := json.Marshal(peerproto.PeerError{Type: peerproto.TypePeerError, Code: errorCode, Message: message})
	if err == nil {
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_ = writer.Text(string(body))
	}
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	_ = writer.Close(&websocket.CloseFrame{Code: closeCode, Reason: errorCode})
	_ = conn.Close()
}

func (p *peer) reject(err error) {
	errorCode, message, closeCode := registerError(err)
	rejectWriter(p.conn, p.writer, errorCode, message, closeCode)
}

func (p *relayPeer) reject(err error) {
	errorCode, message, closeCode := registerError(err)
	rejectWriter(p.conn, p.writer, errorCode, message, closeCode)
}

func registerError(err error) (string, string, uint16) {
	switch {
	case errors.Is(err, errRoleTaken):
		return peerproto.CodeRoleTaken, "role is already taken", 1008
	case errors.Is(err, errRoomFull):
		return peerproto.CodeRoomFull, "room is full", 1008
	case errors.Is(err, errTooManyRooms):
		return peerproto.CodeTooManyRooms, "too many rooms", 1013
	case errors.Is(err, errInvalidRelay):
		return peerproto.CodeInvalidRelay, "invalid relay token", 1008
	case errors.Is(err, errRelayFull):
		return peerproto.CodeRelayFull, "relay is full", 1008
	case errors.Is(err, errClosed):
		return peerproto.CodeRoomExpired, "room is closed", 1001
	default:
		return peerproto.CodeInternal, "internal error", 1011
	}
}
