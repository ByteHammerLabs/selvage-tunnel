package peer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/p2p"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

type exchangeMessage struct {
	Type string `json:"type"`
	p2p.Offer
}

// sealedSignal is the v2 offer/answer envelope. The server sees only the
// message type and the opaque AEAD blob.
type sealedSignal struct {
	Type   string `json:"type"`
	Sealed []byte `json:"sealed"`
}

type readyMessage struct {
	Type      string `json:"type"`
	Transport string `json:"transport"`
}

type pathMessage struct {
	Type   string `json:"type"`
	Direct bool   `json:"direct"`
}

const relayDialTimeout = 5 * time.Second

var errNoDirectTransport = errors.New("peer: no common direct transport")

type signaler struct {
	conn          *websocket.Conn
	httpClient    *http.Client
	relayPlain    *http.Client
	relaySecure   *http.Client
	base          *url.URL
	wire          protocol.Protocol
	role          string
	version       p2p.Version
	private       bool
	signalKey     [32]byte
	direct        bool
	relayEndpoint string
	relayToken    string
	relayURLs     []string

	sendMu     sync.Mutex
	exchangeCh chan p2p.Offer
	readyCh    chan struct{}
	pathCh     chan pathMessage

	ctx       context.Context
	cancel    context.CancelFunc
	errMu     sync.Mutex
	err       error
	closeOnce sync.Once
}

func dialSignaler(ctx context.Context, apiClient *client.Client, roomID, code string, creator bool, transports []string, version p2p.Version, private bool, relayURLs []string) (*signaler, error) {
	base := apiClient.API().Base()
	if base == nil {
		return nil, &client.NoAPIError{Message: apiClient.Brand().Render(apiClient.Brand().NoAPIError, client.Version)}
	}
	protocolConfig := apiClient.Brand().Protocol
	subprotocols := []string{protocolConfig.P2PSubprotocolV2}
	if version == p2p.VersionV3 {
		subprotocols = []string{protocolConfig.P2PSubprotocolV3}
	}
	target, secure := websocketTarget(base, "/api/peer/"+url.PathEscape(roomID)+"/connect", nil)
	conn, response, err := websocket.Dial(ctx, target, &websocket.DialOptions{
		HTTPClient:   apiClient.WebSocketHTTPClient(secure),
		Subprotocols: subprotocols,
	})
	if err != nil {
		if response != nil {
			_ = response.Body.Close()
			return nil, fmt.Errorf("peer: signaling websocket: %w (HTTP %d)", err, response.StatusCode)
		}
		return nil, fmt.Errorf("peer: signaling websocket: %w", err)
	}
	if !allowedSignalSubprotocol(conn.Subprotocol(), version, protocolConfig) {
		_ = conn.CloseNow()
		return nil, fmt.Errorf("peer: signaling selected subprotocol %q", conn.Subprotocol())
	}
	conn.SetReadLimit(int64(peerproto.MaxSignalMessage))
	role := peerproto.RoleJoiner
	if creator {
		role = peerproto.RoleCreator
	}
	signaler := &signaler{
		conn:        conn,
		httpClient:  apiClient.WebSocketHTTPClient(secure),
		relayPlain:  apiClient.WebSocketHTTPClient(false),
		relaySecure: apiClient.WebSocketHTTPClient(true),
		base:        base,
		wire:        apiClient.Brand().Protocol,
		role:        role,
		version:     version,
		relayURLs:   append([]string(nil), relayURLs...),
		signalKey:   signalKeyFor(version, code, roomID),
		exchangeCh:  make(chan p2p.Offer, 1),
		readyCh:     make(chan struct{}, 1),
		pathCh:      make(chan pathMessage, 8),
	}
	privateVersion := 0
	if private {
		privateVersion = peerproto.PrivateCellV2
	}
	if err := writeJSON(ctx, conn, peerproto.Join{
		Type:           peerproto.TypeJoin,
		Role:           role,
		Transports:     transports,
		Client:         peerproto.Client{Version: client.Version},
		Private:        private,
		PrivateVersion: privateVersion,
	}); err != nil {
		_ = conn.CloseNow()
		return nil, fmt.Errorf("peer: join: %w", err)
	}

	var joined peerproto.Joined
	var relay peerproto.Relay
	haveJoined, haveRelay := false, false
	for !haveJoined || !haveRelay {
		messageType, data, err := conn.Read(ctx)
		if err != nil {
			_ = conn.CloseNow()
			return nil, fmt.Errorf("peer: waiting for room: %w", err)
		}
		if messageType != websocket.MessageText {
			_ = conn.CloseNow()
			return nil, errors.New("peer: signaling returned a binary frame")
		}
		var envelope peerproto.Envelope
		if err := json.Unmarshal(data, &envelope); err != nil {
			_ = conn.CloseNow()
			return nil, fmt.Errorf("peer: invalid signaling message: %w", err)
		}
		switch envelope.Type {
		case peerproto.TypeJoined:
			if err := json.Unmarshal(data, &joined); err != nil {
				_ = conn.CloseNow()
				return nil, fmt.Errorf("peer: invalid joined message: %w", err)
			}
			haveJoined = true
		case peerproto.TypeRelay:
			if err := json.Unmarshal(data, &relay); err != nil {
				_ = conn.CloseNow()
				return nil, fmt.Errorf("peer: invalid relay message: %w", err)
			}
			haveRelay = true
		case peerproto.TypePeerError:
			var peerError peerproto.PeerError
			_ = json.Unmarshal(data, &peerError)
			_ = conn.CloseNow()
			return nil, fmt.Errorf("peer: %s: %s", peerError.Code, peerError.Message)
		case peerproto.TypeClose:
			_ = conn.CloseNow()
			return nil, errors.New("peer: room closed")
		}
	}
	if joined.Role != role {
		_ = conn.CloseNow()
		return nil, fmt.Errorf("peer: server assigned role %q, want %q", joined.Role, role)
	}
	if private && (!joined.Private || joined.PrivateVersion != peerproto.PrivateCellV2) {
		_ = conn.CloseNow()
		return nil, errors.New("peer: the other side or server does not support private mode v2")
	}
	signaler.private = joined.Private
	signaler.direct = joinedHas(joined.Transports, p2p.TransportICEQUIC)
	signaler.relayEndpoint = relay.Endpoint
	signaler.relayToken = relay.Token
	signaler.ctx, signaler.cancel = context.WithCancel(ctx)
	go signaler.readLoop()
	return signaler, nil
}

func joinedHas(values []string, name string) bool {
	for _, value := range values {
		if value == name {
			return true
		}
	}
	return false
}

func writeJSON(ctx context.Context, conn *websocket.Conn, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return conn.Write(writeCtx, websocket.MessageText, body)
}

func (s *signaler) send(value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	return s.conn.Write(ctx, websocket.MessageText, body)
}

func (s *signaler) readLoop() {
	for {
		messageType, data, err := s.conn.Read(s.ctx)
		if err != nil {
			s.fail(err)
			return
		}
		if messageType != websocket.MessageText {
			s.fail(errors.New("peer: signaling returned a binary frame"))
			return
		}
		var envelope peerproto.Envelope
		if err := json.Unmarshal(data, &envelope); err != nil {
			s.fail(fmt.Errorf("peer: invalid signaling message: %w", err))
			return
		}
		switch envelope.Type {
		case peerproto.TypeOffer, peerproto.TypeAnswer:
			var offer p2p.Offer
			if s.version == p2p.VersionV2 || s.version == p2p.VersionV3 {
				var message sealedSignal
				if err := json.Unmarshal(data, &message); err != nil {
					s.fail(fmt.Errorf("peer: invalid sealed offer/answer: %w", err))
					return
				}
				plaintext, err := peerproto.OpenSignal(s.signalKey, message.Sealed)
				if err != nil {
					s.fail(fmt.Errorf("peer: opening sealed offer/answer: %w", err))
					return
				}
				if err := json.Unmarshal(plaintext, &offer); err != nil {
					s.fail(fmt.Errorf("peer: invalid offer/answer payload: %w", err))
					return
				}
			} else {
				var message exchangeMessage
				if err := json.Unmarshal(data, &message); err != nil {
					s.fail(fmt.Errorf("peer: invalid offer/answer: %w", err))
					return
				}
				offer = message.Offer
			}
			select {
			case s.exchangeCh <- offer:
			default:
				s.fail(errors.New("peer: duplicate offer/answer"))
				return
			}
		case peerproto.TypeReady:
			select {
			case s.readyCh <- struct{}{}:
			default:
			}
		case peerproto.TypePath:
			var message pathMessage
			if err := json.Unmarshal(data, &message); err != nil {
				s.fail(fmt.Errorf("peer: invalid path message: %w", err))
				return
			}
			select {
			case s.pathCh <- message:
			default:
				s.fail(errors.New("peer: path queue is full"))
				return
			}
		case peerproto.TypePeerError:
			var peerError peerproto.PeerError
			_ = json.Unmarshal(data, &peerError)
			s.fail(fmt.Errorf("peer: %s: %s", peerError.Code, peerError.Message))
			return
		case peerproto.TypeClose:
			var closeMessage peerproto.Close
			_ = json.Unmarshal(data, &closeMessage)
			if closeMessage.Reason != "" {
				s.fail(fmt.Errorf("peer: closed: %s", closeMessage.Reason))
			} else {
				s.fail(errors.New("peer: closed"))
			}
			return
		}
	}
}

func (s *signaler) fail(err error) {
	s.errMu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.errMu.Unlock()
	s.cancel()
}

func (s *signaler) failure() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	if s.err != nil {
		return s.err
	}
	return context.Canceled
}

func (s *signaler) Exchange(ctx context.Context, local p2p.Offer) (p2p.Offer, error) {
	if !s.direct {
		return p2p.Offer{}, errNoDirectTransport
	}
	kind := peerproto.TypeAnswer
	if s.role == peerproto.RoleCreator {
		kind = peerproto.TypeOffer
	}
	if s.version == p2p.VersionV2 || s.version == p2p.VersionV3 {
		plaintext, err := json.Marshal(local)
		if err != nil {
			return p2p.Offer{}, err
		}
		sealed, err := peerproto.SealSignal(s.signalKey, plaintext)
		if err != nil {
			return p2p.Offer{}, fmt.Errorf("peer: sealing offer/answer: %w", err)
		}
		if err := s.send(sealedSignal{Type: kind, Sealed: sealed}); err != nil {
			return p2p.Offer{}, err
		}
	} else {
		if err := s.send(exchangeMessage{Type: kind, Offer: local}); err != nil {
			return p2p.Offer{}, err
		}
	}
	select {
	case offer := <-s.exchangeCh:
		return offer, nil
	case <-ctx.Done():
		return p2p.Offer{}, ctx.Err()
	case <-s.ctx.Done():
		return p2p.Offer{}, s.failure()
	}
}

func (s *signaler) Ready(ctx context.Context) error {
	if s.role != peerproto.RoleJoiner {
		return nil
	}
	return s.send(readyMessage{Type: peerproto.TypeReady, Transport: p2p.TransportICEQUIC})
}

func (s *signaler) WaitReady(ctx context.Context) error {
	select {
	case <-s.readyCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-s.ctx.Done():
		return s.failure()
	}
}

func (s *signaler) Path(ctx context.Context, direct bool) (bool, error) {
	if err := s.send(pathMessage{Type: peerproto.TypePath, Direct: direct}); err != nil {
		return false, err
	}
	select {
	case report := <-s.pathCh:
		return direct && report.Direct, nil
	case <-ctx.Done():
		return false, ctx.Err()
	case <-s.ctx.Done():
		return false, s.failure()
	}
}

// Close detaches the signaling socket without sending the application close
// message. The relay (if established) keeps the peer room alive; a signaling
// close before the relay is established makes the server close the room.
func (s *signaler) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.cancel()
		_ = s.conn.Close(websocket.StatusNormalClosure, "")
	})
}

func (s *signaler) privateKeys() (send, recv [32]byte) {
	if !s.private {
		return send, recv
	}
	return privateCellKeys(s.signalKey, s.role == peerproto.RoleCreator)
}

func (s *signaler) relayRequest() (http.Header, []string) {
	headers := http.Header{}
	subprotocols := []string{s.wire.P2PRelaySubprotocolV2}
	headers.Set("Authorization", "Bearer "+s.relayToken)
	if s.version == p2p.VersionV3 {
		subprotocols = []string{s.wire.P2PRelaySubprotocolV3}
	}
	return headers, subprotocols
}

// relayDialers returns one dialer per candidate in the configured order. The
// p2p layer runs TLS and pairing authentication per candidate, so a WebSocket
// that succeeds but fails TLS/auth can fall through to the next one.
func (s *signaler) relayDialers() []p2p.RelayDialer {
	targets, configErrs := relayPoolTargets(s.base, s.relayEndpoint, s.relayURLs)
	if len(targets) == 0 && len(configErrs) == 0 {
		return nil
	}
	headers, subprotocols := s.relayRequest()
	dialers := make([]p2p.RelayDialer, 0, len(targets)+len(configErrs))
	for _, target := range targets {
		target := target
		dialers = append(dialers, func(ctx context.Context) (net.Conn, error) {
			conn, err := s.dialRelayTarget(ctx, target, headers, subprotocols)
			if err != nil {
				return nil, err
			}
			sendKey, recvKey := s.privateKeys()
			return newRelayConn(conn, s.private, sendKey, recvKey), nil
		})
	}
	for _, configErr := range configErrs {
		configErr := configErr
		dialers = append(dialers, func(context.Context) (net.Conn, error) {
			return nil, configErr
		})
	}
	return dialers
}

func (s *signaler) dialRelay(ctx context.Context) (net.Conn, error) {
	if s.relayEndpoint == "" || s.relayToken == "" {
		return nil, p2p.ErrNoRelay
	}
	targets, configErrs := relayPoolTargets(s.base, s.relayEndpoint, s.relayURLs)
	if len(targets) == 0 {
		return nil, errors.Join(configErrs...)
	}
	headers, subprotocols := s.relayRequest()
	var failures []error
	for index, target := range targets {
		conn, err := s.dialRelayTarget(ctx, target, headers, subprotocols)
		if err == nil {
			sendKey, recvKey := s.privateKeys()
			return newRelayConn(conn, s.private, sendKey, recvKey), nil
		}
		failures = append(failures, fmt.Errorf("peer: relay candidate %d: %w", index+1, err))
		if ctx.Err() != nil {
			break
		}
	}
	failures = append(failures, configErrs...)
	if len(failures) == 0 {
		return nil, p2p.ErrNoRelay
	}
	return nil, errors.Join(failures...)
}

// httpClientFor picks the proxy/TLS client matching the candidate scheme.
func (s *signaler) httpClientFor(target string) *http.Client {
	if strings.HasPrefix(target, "wss://") || strings.HasPrefix(target, "https://") {
		if s.relaySecure != nil {
			return s.relaySecure
		}
	} else if s.relayPlain != nil {
		return s.relayPlain
	}
	return s.httpClient
}

// sanitizeRelayError removes the URL (and any userinfo/query) that
// net/http embeds in *url.Error values.
func sanitizeRelayError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if urlErr.Err != nil {
			return urlErr.Err
		}
		return errors.New("relay transport error")
	}
	return errors.New("relay transport error")
}

func (s *signaler) dialRelayTarget(ctx context.Context, target string, headers http.Header, subprotocols []string) (*websocket.Conn, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, relayDialTimeout)
	defer cancel()
	conn, response, err := websocket.Dial(attemptCtx, target, &websocket.DialOptions{
		HTTPClient:   s.httpClientFor(target),
		HTTPHeader:   headers,
		Subprotocols: subprotocols,
	})
	if err != nil {
		safe := sanitizeRelayError(err)
		if response != nil {
			_ = response.Body.Close()
			return nil, fmt.Errorf("relay websocket: %w (HTTP %d)", safe, response.StatusCode)
		}
		return nil, fmt.Errorf("relay websocket: %w", safe)
	}
	if !allowedRelaySubprotocol(conn.Subprotocol(), s.version, s.wire) {
		_ = conn.CloseNow()
		return nil, fmt.Errorf("relay selected subprotocol %q", conn.Subprotocol())
	}
	return conn, nil
}

// relayPoolTargets returns the server-provided endpoint first, then each
// configured relay base in order. Configured values may be absolute relay
// origins/prefixes or paths relative to the API origin.
func relayPoolTargets(base *url.URL, endpoint string, configured []string) ([]string, []error) {
	if base == nil {
		return nil, []error{errors.New("peer: relay URL needs an API base")}
	}
	primary, _ := websocketTarget(base, endpoint, nil)
	targets := []string{primary}
	var configErrs []error
	for index, raw := range configured {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		target, err := relayPoolTarget(base, value, endpoint)
		if err != nil {
			configErrs = append(configErrs, fmt.Errorf("peer: relay candidate %d: %w", index+2, err))
			continue
		}
		if !containsRelayTarget(targets, target) {
			targets = append(targets, target)
		}
	}
	return targets, configErrs
}

func relayPoolTarget(base *url.URL, value, endpoint string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("peer: invalid relay URL: %w", sanitizeRelayError(err))
	}
	var target url.URL
	if parsed.IsAbs() {
		target = *parsed
		switch target.Scheme {
		case "https":
			target.Scheme = "wss"
		case "http":
			if !loopbackRelayHost(target.Hostname()) {
				return "", errors.New("peer: plaintext relay URL is only allowed for loopback")
			}
			target.Scheme = "ws"
		case "wss":
		case "ws":
			if !loopbackRelayHost(target.Hostname()) {
				return "", errors.New("peer: plaintext relay URL is only allowed for loopback")
			}
		default:
			return "", fmt.Errorf("peer: unsupported relay URL scheme %q", target.Scheme)
		}
		if target.Hostname() == "" {
			return "", errors.New("peer: relay URL has no host")
		}
		if target.User != nil {
			return "", errors.New("peer: relay URL must not contain userinfo")
		}
	} else {
		if base == nil {
			return "", errors.New("peer: relay URL needs an API base")
		}
		target = *base.ResolveReference(parsed)
		switch target.Scheme {
		case "https":
			target.Scheme = "wss"
		case "wss":
		case "http":
			if !loopbackRelayHost(target.Hostname()) {
				return "", errors.New("peer: plaintext relay URL is only allowed for loopback")
			}
			target.Scheme = "ws"
		case "ws":
			if !loopbackRelayHost(target.Hostname()) {
				return "", errors.New("peer: plaintext relay URL is only allowed for loopback")
			}
		default:
			return "", fmt.Errorf("peer: unsupported relay URL scheme %q", target.Scheme)
		}
		if target.Hostname() == "" {
			return "", errors.New("peer: relay URL has no host")
		}
		if target.User != nil {
			return "", errors.New("peer: relay URL must not contain userinfo")
		}
	}
	appendURLPath(&target, endpoint)
	target.RawQuery = ""
	target.Fragment = ""
	return target.String(), nil
}

// appendURLPath appends a plain path segment to the URL while keeping Path and
// RawPath consistent, so escaped base paths are not lost.
func appendURLPath(target *url.URL, path string) {
	basePath := target.Path
	baseRaw := target.EscapedPath()
	decoded, err := url.PathUnescape(path)
	if err != nil {
		decoded = path
	}
	target.Path = joinRelayPath(basePath, decoded)
	target.RawPath = joinRelayPath(baseRaw, path)
}

func joinRelayPath(prefix, endpoint string) string {
	if prefix == "" || prefix == "/" {
		return endpoint
	}
	if endpoint == "" {
		return prefix
	}
	return strings.TrimRight(prefix, "/") + "/" + strings.TrimLeft(endpoint, "/")
}

func loopbackRelayHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func containsRelayTarget(targets []string, target string) bool {
	for _, existing := range targets {
		if existing == target {
			return true
		}
	}
	return false
}

// signalKeyFor derives the v3 key from the separate secret, or the v2 key
// from the full v2 code.
func signalKeyFor(version p2p.Version, code, roomID string) [32]byte {
	if version == p2p.VersionV3 {
		return peerproto.SignalKeyV3(code, roomID)
	}
	return peerproto.SignalKey(code, roomID)
}

// allowedSignalSubprotocol rejects a silent downgrade when v2/v3 was requested.
func allowedSignalSubprotocol(value string, version p2p.Version, wire protocol.Protocol) bool {
	if version == p2p.VersionV3 {
		return value == wire.P2PSubprotocolV3
	}
	return value == wire.P2PSubprotocolV2
}

// allowedRelaySubprotocol applies the same downgrade rule to the relay socket.
func allowedRelaySubprotocol(value string, version p2p.Version, wire protocol.Protocol) bool {
	if version == p2p.VersionV3 {
		return value == wire.P2PRelaySubprotocolV3
	}
	return value == wire.P2PRelaySubprotocolV2
}

func websocketTarget(base *url.URL, path string, query url.Values) (string, bool) {
	target := *base
	switch target.Scheme {
	case "https":
		target.Scheme = "wss"
	default:
		target.Scheme = "ws"
	}
	appendURLPath(&target, path)
	target.RawQuery = query.Encode()
	target.Fragment = ""
	return target.String(), target.Scheme == "wss"
}
