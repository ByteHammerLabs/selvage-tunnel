// Package p2p is the optional peer-to-peer transport for selvage-tunnel.
//
// "ice-quic": ICE (pion/ice) over STUN, QUIC (quic-go), and a pairing HMAC.
// The v1 relay is never replaced: callers provide a RelayDialer, the session is
// relay-first, and a failed direct path falls back to the relay.
//
// The package is deliberately independent: internal/relay and the core client
// do not import it; a deployment that does not use peer mode never links the
// ICE/QUIC stack.
package p2p

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
	"github.com/quic-go/quic-go"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

const (
	TransportICEQUIC = "ice-quic"
)

// Errors returned by the transport.
var (
	ErrNoSignal     = errors.New("p2p: no signaler")
	ErrNoSecret     = errors.New("p2p: empty pairing secret")
	ErrNoRelay      = errors.New("p2p: no relay configured")
	ErrAuthFailed   = errors.New("p2p: pairing authentication failed")
	ErrBadTransport = errors.New("p2p: unsupported transport")
)

// Offer is the transport-specific payload exchanged through the room. The
// fields other than Transport are private to the transport implementation.
type Offer struct {
	Transport  string   `json:"transport"`
	Ufrag      string   `json:"ufrag,omitempty"`
	Pwd        string   `json:"pwd,omitempty"`
	Candidates []string `json:"candidates,omitempty"`
}

// Signaler is the room-side signaling for one peer session. The server room
// rendezvous itself.
type Signaler interface {
	// Exchange publishes the local offer and returns the peer's offer.
	Exchange(ctx context.Context, local Offer) (Offer, error)
	// Ready marks the controlled side as accepting; the controlling side waits
	// for it before StartDial.
	Ready(ctx context.Context) error
	WaitReady(ctx context.Context) error
	// Path reports this side's direct-attempt result and returns the agreed
	// path. Both sides compute direct && peer.Direct; direct requires both.
	Path(ctx context.Context, direct bool) (bool, error)
}

// RelayDialer returns one end of a paired byte relay to the peer, established
// through the server. The relay only forwards ciphertext.
type RelayDialer func(ctx context.Context) (net.Conn, error)

// Config is the per-session transport configuration.
type Config struct {
	Signal Signaler
	Relay  RelayDialer
	Secret []byte
	// URLs are the STUN/TURN servers. STUN is required for NAT traversal;
	// TURN is optional and is not a hard dependency.
	URLs []*stun.URI
	// PortMin/PortMax restrict the ICE UDP port range; 0 lets the system pick.
	PortMin uint16
	PortMax uint16
	// DirectBudget is the ICE + QUIC direct-attempt budget (default 5s).
	DirectBudget time.Duration
	// Net is an optional transport.Net for tests or custom networks.
	Net transport.Net
	// ALPN and SASDomain come from the brand protocol configuration.
	ALPN      string
	SASDomain string
}

func (c Config) withProtocolDefaults() Config {
	if c.ALPN == "" {
		c.ALPN = protocol.DefaultBrand().Protocol.P2PALPN
	}
	if c.SASDomain == "" {
		c.SASDomain = protocol.DefaultBrand().Protocol.P2PSASDomain
	}
	return c
}

func (c Config) directBudget() time.Duration {
	if c.DirectBudget <= 0 {
		return 5 * time.Second
	}
	return c.DirectBudget
}

// Stream is the reliable byte stream of an established session.
type Stream interface {
	io.Reader
	io.Writer
	io.Closer
	SetDeadline(time.Time) error
}

// Session is an established peer session. Its stream is either direct (QUIC)
// or the relay (TLS over the paired relay stream); both are authenticated by
// the same pairing HMAC.
type Session struct {
	mu          sync.Mutex
	stream      Stream
	direct      bool
	sas         string
	conn        *quic.Conn
	relay       net.Conn
	relayStream Stream
	agent       io.Closer
	closed      bool
}

// Direct reports whether the session uses the direct path.
func (s *Session) Direct() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.direct
}

// Stream returns the session's active reliable byte stream.
func (s *Session) Stream() Stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stream
}

// DirectStream returns the direct QUIC stream, or nil for a relay-only session.
func (s *Session) DirectStream() Stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.direct {
		return s.stream
	}
	return nil
}

// RelayStream returns the paired relay TLS stream. A direct session keeps it as
func (s *Session) RelayStream() Stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.relayStream != nil {
		return s.relayStream
	}
	if !s.direct {
		return s.stream
	}
	return nil
}

// SAS returns the six-digit short authentication string derived from the
// pairing secret and the acceptor's certificate. Peers display it so users can
// detect an active signaling MITM (the first version only displays it).
func (s *Session) SAS() string { return s.sas }

// Close stops the session. It is idempotent.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var first error
	if s.stream != nil {
		if err := s.stream.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			first = err
		}
	}
	if s.conn != nil {
		_ = s.conn.CloseWithError(0, "")
	}
	if s.relayStream != nil && s.relayStream != s.stream {
		_ = s.relayStream.Close()
	}
	if s.relay != nil {
		_ = s.relay.Close()
	}
	if s.agent != nil {
		_ = s.agent.Close()
	}
	return first
}

// Transport is a named peer transport. The first implementation is ice-quic.
type Transport interface {
	Name() string
	Dial(ctx context.Context, cfg Config) (*Session, error)
	Accept(ctx context.Context, cfg Config) (*Session, error)
}

// Negotiate returns the first transport in local that is also in remote.
// Callers pass only implemented transport names; unknown names received from
// the peer are ignored because they cannot be in the local list. No overlap
// means the caller uses the relay.
func Negotiate(local, remote []string) (string, bool) {
	remoteSet := make(map[string]struct{}, len(remote))
	for _, name := range remote {
		remoteSet[name] = struct{}{}
	}
	for _, name := range local {
		if _, ok := remoteSet[name]; ok {
			return name, true
		}
	}
	return "", false
}

func pairingKey(secret []byte, domain string) [32]byte {
	return sha256.Sum256(append([]byte(domain+":"), secret...))
}

func pairingMAC(key [32]byte, label string, first, second []byte) [32]byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(label))
	mac.Write(first)
	mac.Write(second)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// sasCode derives the six-digit SAS from the pairing secret and the acceptor
// certificate. Both sides use the acceptor's certificate, so both derive the
// same code on either path.
func sasCode(secret []byte, cert *x509.Certificate, domain string) string {
	if cert == nil {
		return ""
	}
	h := sha256.New()
	h.Write([]byte(domain + ":sas:"))
	h.Write(secret)
	h.Write(cert.Raw)
	sum := h.Sum(nil)
	n := binary.BigEndian.Uint32(sum[:4]) % 1000000
	return fmt.Sprintf("%06d", n)
}

// authenticate runs the mutual HMAC challenge on the reliable stream.
func authenticate(ctx context.Context, stream Stream, secret []byte, domain string, controlling bool) error {
	key := pairingKey(secret, domain)
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = stream.SetDeadline(deadline)
	defer func() { _ = stream.SetDeadline(time.Time{}) }()

	var dialerNonce, acceptorNonce [32]byte
	if controlling {
		if _, err := rand.Read(dialerNonce[:]); err != nil {
			return err
		}
		if _, err := stream.Write(dialerNonce[:]); err != nil {
			return err
		}
		if _, err := io.ReadFull(stream, acceptorNonce[:]); err != nil {
			return err
		}
		var got [32]byte
		if _, err := io.ReadFull(stream, got[:]); err != nil {
			return err
		}
		want := pairingMAC(key, "acceptor", dialerNonce[:], acceptorNonce[:])
		if !hmac.Equal(got[:], want[:]) {
			return ErrAuthFailed
		}
		reply := pairingMAC(key, "dialer", acceptorNonce[:], dialerNonce[:])
		if _, err := stream.Write(reply[:]); err != nil {
			return err
		}
		return nil
	}
	if _, err := io.ReadFull(stream, dialerNonce[:]); err != nil {
		return err
	}
	if _, err := rand.Read(acceptorNonce[:]); err != nil {
		return err
	}
	if _, err := stream.Write(acceptorNonce[:]); err != nil {
		return err
	}
	proof := pairingMAC(key, "acceptor", dialerNonce[:], acceptorNonce[:])
	if _, err := stream.Write(proof[:]); err != nil {
		return err
	}
	var got [32]byte
	if _, err := io.ReadFull(stream, got[:]); err != nil {
		return err
	}
	want := pairingMAC(key, "dialer", acceptorNonce[:], dialerNonce[:])
	if !hmac.Equal(got[:], want[:]) {
		return ErrAuthFailed
	}
	return nil
}
