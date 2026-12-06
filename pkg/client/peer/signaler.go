package peer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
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

var errNoDirectTransport = errors.New("peer: no common direct transport")

type signaler struct {
	conn          *websocket.Conn
	httpClient    *http.Client
	base          *url.URL
	wire          protocol.Protocol
	role          string
	version       p2p.Version
	signalKey     [32]byte
	direct        bool
	relayEndpoint string
	relayToken    string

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

func dialSignaler(ctx context.Context, apiClient *client.Client, roomID, code string, creator bool, transports []string, version p2p.Version) (*signaler, error) {
	base := apiClient.API().Base()
	if base == nil {
		return nil, &client.NoAPIError{Message: apiClient.Brand().Render(apiClient.Brand().NoAPIError, client.Version)}
	}
	protocolConfig := apiClient.Brand().Protocol
	subprotocols := []string{protocolConfig.P2PSubprotocol, protocolConfig.P2PLegacySubprotocol}
	switch version {
	case p2p.VersionV3:
		subprotocols = []string{protocolConfig.P2PSubprotocolV3}
	case p2p.VersionV2:
		subprotocols = []string{protocolConfig.P2PSubprotocolV2}
	}
	target, secure := websocketTarget(base, "/api/peer/"+roomID+"/connect", nil)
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
	role := peerproto.RoleJoiner
	if creator {
		role = peerproto.RoleCreator
	}
	signaler := &signaler{
		conn:       conn,
		httpClient: apiClient.WebSocketHTTPClient(secure),
		base:       base,
		wire:       apiClient.Brand().Protocol,
		role:       role,
		version:    version,
		signalKey:  signalKeyFor(version, code, roomID),
		exchangeCh: make(chan p2p.Offer, 1),
		readyCh:    make(chan struct{}, 1),
		pathCh:     make(chan pathMessage, 8),
	}
	if err := writeJSON(ctx, conn, peerproto.Join{
		Type:       peerproto.TypeJoin,
		Role:       role,
		Transports: transports,
		Client:     peerproto.Client{Version: client.Version},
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

func (s *signaler) dialRelay(ctx context.Context) (net.Conn, error) {
	if s.relayEndpoint == "" || s.relayToken == "" {
		return nil, p2p.ErrNoRelay
	}
	var query url.Values
	headers := http.Header{}
	subprotocols := []string{s.wire.P2PRelaySubprotocol, s.wire.P2PLegacyRelaySubprotocol}
	if s.version == p2p.VersionV2 || s.version == p2p.VersionV3 {
		headers.Set("Authorization", "Bearer "+s.relayToken)
		if s.version == p2p.VersionV3 {
			subprotocols = []string{s.wire.P2PRelaySubprotocolV3}
		} else {
			subprotocols = []string{s.wire.P2PRelaySubprotocolV2}
		}
	} else {
		query = url.Values{"token": {s.relayToken}}
	}
	target, _ := websocketTarget(s.base, s.relayEndpoint, query)
	conn, response, err := websocket.Dial(ctx, target, &websocket.DialOptions{
		HTTPClient:   s.httpClient,
		HTTPHeader:   headers,
		Subprotocols: subprotocols,
	})
	if err != nil {
		if response != nil {
			_ = response.Body.Close()
			return nil, fmt.Errorf("peer: relay websocket: %w (HTTP %d)", err, response.StatusCode)
		}
		return nil, fmt.Errorf("peer: relay websocket: %w", err)
	}
	if !allowedRelaySubprotocol(conn.Subprotocol(), s.version, s.wire) {
		_ = conn.CloseNow()
		return nil, fmt.Errorf("peer: relay selected subprotocol %q", conn.Subprotocol())
	}
	return newRelayConn(conn), nil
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
	switch version {
	case p2p.VersionV3:
		return value == wire.P2PSubprotocolV3
	case p2p.VersionV2:
		return value == wire.P2PSubprotocolV2
	default:
		return value == wire.P2PSubprotocol || value == wire.P2PLegacySubprotocol
	}
}

// allowedRelaySubprotocol applies the same downgrade rule to the relay socket.
func allowedRelaySubprotocol(value string, version p2p.Version, wire protocol.Protocol) bool {
	switch version {
	case p2p.VersionV3:
		return value == wire.P2PRelaySubprotocolV3
	case p2p.VersionV2:
		return value == wire.P2PRelaySubprotocolV2
	default:
		return value == wire.P2PRelaySubprotocol || value == wire.P2PLegacyRelaySubprotocol
	}
}

func websocketTarget(base *url.URL, path string, query url.Values) (string, bool) {
	target := *base
	switch target.Scheme {
	case "https":
		target.Scheme = "wss"
	default:
		target.Scheme = "ws"
	}
	target.Path = path
	target.RawQuery = query.Encode()
	target.Fragment = ""
	return target.String(), target.Scheme == "wss"
}
