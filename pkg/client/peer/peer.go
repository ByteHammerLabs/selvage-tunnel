// Package peer is the optional client side of selvage-tunnel's peer mode.
//
// It is a subpackage of pkg/client so the core client neither imports ICE/QUIC
// nor links the peer stack. The first version exposes a single reliable byte
// stream over stdio: Host creates a room, Join joins it, and Pump copies
// stdin/stdout until EOF. See docs/P2P.md §9.
package peer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/p2p"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

// Config is the peer client configuration. Client is required; it supplies the
// API base URL, trust roots, and proxy rules. A nil STUN list uses host
// candidates only. A nil Transports list defaults to ["ice-quic"]; an empty
// non-nil slice forces relay-only.
type Config struct {
	Client       *client.Client
	STUN         []string
	Transports   []string
	DirectBudget time.Duration
	// PortMin/PortMax restrict the ICE UDP port range; 0 lets the system pick.
	PortMin uint16
	PortMax uint16
	// LegacyPairing forces the v1 pairing protocol. v1 is not blind against a
	// malicious signaling/relay server; use it only for old peers.
	LegacyPairing bool
	// V2Pairing uses the v2 pairing protocol with a 26-character code. It is
	// a transition mode for servers that do not support v3 yet.
	V2Pairing bool
	// ExpectedSAS, when non-empty, requires the derived six-digit SAS to match.
	// Both peers exchange it out of band, so a code-leaking control plane
	// cannot silently impersonate a peer.
	ExpectedSAS string
	// ExpectedIdentity, when non-empty, requires the peer's Ed25519 identity
	// fingerprint to match. TOFU pins a first-seen identity otherwise.
	ExpectedIdentity string
	// net is a test/lab-only transport.Net hook; production CLI users cannot
	// set it because it is unexported.
	net transport.Net
}

// NewCode returns a fresh 26-character v2 room code.
func NewCode() (string, error) { return peerproto.NewCode() }

// NewCodeV3 returns a fresh nameplate-secret v3 room code.
func NewCodeV3() (string, error) { return peerproto.NewCodeV3() }

// Host creates the creator side of a room and returns the established session.
// The caller prints code to a data-free channel (stderr) before calling Host;
// Host blocks until the joiner pairs and the transport is selected.
func Host(ctx context.Context, cfg Config, code string) (*Session, error) {
	return open(ctx, cfg, code, true)
}

// Join creates the joiner side of an existing room.
func Join(ctx context.Context, cfg Config, code string) (*Session, error) {
	return open(ctx, cfg, code, false)
}

func open(ctx context.Context, cfg Config, code string, creator bool) (*Session, error) {
	if cfg.Client == nil {
		return nil, errors.New("peer: client is required")
	}
	if cfg.V2Pairing && cfg.LegacyPairing {
		return nil, errors.New("peer: v2 and v1 pairing are mutually exclusive")
	}
	urls, err := parseSTUN(cfg.STUN)
	if err != nil {
		return nil, err
	}
	transports := cfg.Transports
	if transports == nil {
		transports = []string{p2p.TransportICEQUIC}
	}
	version := p2p.VersionV3
	var roomID, secret string
	var alpn, sasDomain string
	switch {
	case cfg.LegacyPairing:
		if !peerproto.ValidCode(code) {
			return nil, errors.New("peer: invalid room code")
		}
		version = p2p.VersionV1
		roomID = code
		secret = code
		alpn = cfg.Client.Brand().Protocol.P2PALPN
		sasDomain = cfg.Client.Brand().Protocol.P2PSASDomain
	case cfg.V2Pairing:
		if !peerproto.ValidCode(code) {
			return nil, errors.New("peer: invalid room code")
		}
		version = p2p.VersionV2
		roomID, err = peerproto.RoomID(code)
		if err != nil {
			return nil, fmt.Errorf("peer: deriving the room ID: %w", err)
		}
		secret = code
		alpn = cfg.Client.Brand().Protocol.P2PALPNV2
		sasDomain = cfg.Client.Brand().Protocol.P2PSASDomainV2
	default:
		nameplate, parsedSecret, err := peerproto.ParseCodeV3(code)
		if err != nil {
			return nil, errors.New("peer: invalid room code")
		}
		roomID = nameplate
		secret = parsedSecret
		alpn = cfg.Client.Brand().Protocol.P2PALPNV3
		sasDomain = cfg.Client.Brand().Protocol.P2PSASDomainV3
	}
	signaler, err := dialSignaler(ctx, cfg.Client, roomID, secret, creator, transports, version)
	if err != nil {
		return nil, err
	}
	relay := func(ctx context.Context) (net.Conn, error) { return signaler.dialRelay(ctx) }
	transport := p2p.NewICEQUIC()
	var identity *peerproto.Identity
	var trust *peerproto.TrustStore
	if version == p2p.VersionV3 {
		identity, err = LoadIdentity(cfg.Client)
		if err != nil {
			signaler.Close()
			return nil, fmt.Errorf("peer: loading identity: %w", err)
		}
		trust, err = LoadTrust(cfg.Client)
		if err != nil {
			signaler.Close()
			return nil, fmt.Errorf("peer: loading trust: %w", err)
		}
	}
	config := p2p.Config{
		Signal:           signaler,
		Relay:            relay,
		Secret:           []byte(secret),
		URLs:             urls,
		DirectBudget:     cfg.DirectBudget,
		PortMin:          cfg.PortMin,
		PortMax:          cfg.PortMax,
		Net:              cfg.net,
		Version:          version,
		RoomID:           roomID,
		Identity:         identity,
		Trust:            trust,
		ExpectedIdentity: cfg.ExpectedIdentity,
		ALPN:             alpn,
		SASDomain:        sasDomain,
	}
	var inner *p2p.Session
	if creator {
		inner, err = transport.Dial(ctx, config)
	} else {
		inner, err = transport.Accept(ctx, config)
	}
	if err != nil {
		signaler.Close()
		return nil, err
	}
	if cfg.ExpectedSAS != "" && inner.SAS() != cfg.ExpectedSAS {
		signaler.Close()
		_ = inner.Close()
		return nil, errors.New("peer: SAS mismatch")
	}
	failover, err := newFailover(inner.DirectStream(), inner.RelayStream(), failoverConfig{})
	if err != nil {
		signaler.Close()
		_ = inner.Close()
		return nil, err
	}
	return &Session{inner: inner, failover: failover, signaler: signaler}, nil
}

func parseSTUN(values []string) ([]*stun.URI, error) {
	urls := make([]*stun.URI, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		parsed, err := stun.ParseURI(value)
		if err != nil {
			return nil, fmt.Errorf("peer: invalid STUN URL %q: %w", value, err)
		}
		urls = append(urls, parsed)
	}
	return urls, nil
}

// Session is the public peer byte stream. It is safe to use from one reader
// and one writer goroutine, matching a net.Conn.
type Session struct {
	inner    *p2p.Session
	failover *failover
	signaler *signaler
}

// Read implements io.Reader.
func (s *Session) Read(buffer []byte) (int, error) { return s.failover.Read(buffer) }

// Write implements io.Writer.
func (s *Session) Write(buffer []byte) (int, error) { return s.failover.Write(buffer) }

// Close closes the session and its transport. It is idempotent.
func (s *Session) Close() error {
	if s.failover != nil {
		_ = s.failover.Close()
	}
	err := s.inner.Close()
	if s.signaler != nil {
		s.signaler.Close()
	}
	return err
}

// Direct reports whether the session currently uses the direct ICE/QUIC path.
// It becomes false after a direct→relay failover.
func (s *Session) Direct() bool {
	return s.inner.Direct() && (s.failover == nil || !s.failover.Switched())
}

// SAS returns the six-digit short authentication string.
func (s *Session) SAS() string { return s.inner.SAS() }

// PeerIdentity returns the verified peer Ed25519 fingerprint, or "" for v1/v2.
func (s *Session) PeerIdentity() string { return s.inner.PeerIdentity() }

// CloseWrite half-closes the sending side through the session frame layer.
func (s *Session) CloseWrite() error {
	if s.failover == nil {
		return io.ErrClosedPipe
	}
	return s.failover.CloseWrite()
}

type copyResult struct {
	read bool
	err  error
}

// Pump copies input to the session and session to output. On stdin EOF it
// half-closes the session. When the remote side ends, it keeps the local write
// side open until its own EOF/fin; the caller can cancel a blocked stdin. It
// returns the first non-nil copy error.
func Pump(session *Session, input io.Reader, output io.Writer) error {
	results := make(chan copyResult, 2)
	go func() {
		_, err := io.Copy(session, input)
		if err == nil {
			err = session.CloseWrite()
		}
		results <- copyResult{read: false, err: err}
	}()
	go func() {
		_, err := io.Copy(output, session)
		results <- copyResult{read: true, err: err}
	}()
	first := <-results
	if first.read {
		if first.err != nil {
			_ = session.Close()
			return first.err
		}
		// The peer half-closed its write side. Do not close the session here:
		// the local write side may still need to send its data/fin.
		return (<-results).err
	}
	if first.err != nil {
		_ = session.Close()
		return first.err
	}
	// Our stdin reached EOF and CloseWrite sent a fin; wait for peer EOF.
	return (<-results).err
}
