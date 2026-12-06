// Package p2p is the optional peer-to-peer transport for selvage-tunnel.
//
// It implements the transport side of docs/P2P.md. The first transport is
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
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

const (
	// TransportICEQUIC is the first transport name in docs/P2P.md.
	TransportICEQUIC = "ice-quic"
	// pairingExporterLabelV2 is the RFC 5705 exporter label used to bind the
	// v2 pairing proof to the TLS session.
	pairingExporterLabelV2 = "EXPORTER-opentunnel-p2p-v2"
	// pairingExporterLabelV3 is the v3 equivalent; the v3 transcript also binds
	// the one-time nameplate.
	pairingExporterLabelV3 = "EXPORTER-opentunnel-p2p-v3"
)

// Version is the pairing protocol version.
type Version = peerproto.Version

const (
	// VersionV1 is the legacy pairing protocol.
	VersionV1 = peerproto.VersionV1
	// VersionV2 separates the rendezvous ID from the secret and binds the
	// pairing HMAC to the TLS exporter.
	VersionV2 = peerproto.VersionV2
	// VersionV3 uses a one-time nameplate plus a separate secret.
	VersionV3 = peerproto.VersionV3
)

// Errors returned by the transport.
var (
	ErrNoSignal     = errors.New("p2p: no signaler")
	ErrNoSecret     = errors.New("p2p: empty pairing secret")
	ErrNoRelay      = errors.New("p2p: no relay configured")
	ErrAuthFailed   = errors.New("p2p: pairing authentication failed")
	ErrBadTransport = errors.New("p2p: unsupported transport")
	ErrNoIdentity   = errors.New("p2p: v3 identity/trust is missing")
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
// implementation (T-167) and tests implement it; the transport never opens a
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
	// Version selects the pairing transcript. The zero value is v1 so older
	// callers and tests keep their behavior.
	Version Version
	// RoomID is the public v2 rendezvous ID or v3 nameplate. It is ignored for v1.
	RoomID string
	// Identity and Trust are required for v3: the persistent Ed25519 identity
	// and the local TOFU store.
	Identity         *peerproto.Identity
	Trust            *peerproto.TrustStore
	ExpectedIdentity string
	// ALPN and SASDomain come from the brand protocol configuration.
	ALPN      string
	SASDomain string
}

func (c Config) withProtocolDefaults() Config {
	brand := protocol.DefaultBrand()
	if c.ALPN == "" {
		switch c.Version {
		case VersionV3:
			c.ALPN = brand.Protocol.P2PALPNV3
		case VersionV2:
			c.ALPN = brand.Protocol.P2PALPNV2
		default:
			c.ALPN = brand.Protocol.P2PALPN
		}
	}
	if c.SASDomain == "" {
		switch c.Version {
		case VersionV3:
			c.SASDomain = brand.Protocol.P2PSASDomainV3
		case VersionV2:
			c.SASDomain = brand.Protocol.P2PSASDomainV2
		default:
			c.SASDomain = brand.Protocol.P2PSASDomain
		}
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
	mu           sync.Mutex
	stream       Stream
	direct       bool
	sas          string
	peerIdentity string
	conn         *quic.Conn
	relay        net.Conn
	relayStream  Stream
	agent        io.Closer
	closed       bool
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
// a standby (T-169); a relay-only session returns its active stream.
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

// SAS returns the six-digit short authentication string. v3 binds it to both
// peer identity fingerprints; v1/v2 derive it from the acceptor certificate.
func (s *Session) SAS() string { return s.sas }

// PeerIdentity returns the verified v3 peer identity fingerprint, or "" for
// v1/v2 sessions.
func (s *Session) PeerIdentity() string { return s.peerIdentity }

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

// sasCodeV3 derives the v3 SAS from the secret and both identity
// fingerprints. The fingerprints are sorted so both peers derive the same code.
func sasCodeV3(secret []byte, identityA, identityB, domain string) string {
	if identityB < identityA {
		identityA, identityB = identityB, identityA
	}
	h := sha256.New()
	h.Write([]byte(domain + ":sas:v3:"))
	h.Write(secret)
	h.Write([]byte(identityA))
	h.Write([]byte(identityB))
	sum := h.Sum(nil)
	n := binary.BigEndian.Uint32(sum[:4]) % 1000000
	return fmt.Sprintf("%06d", n)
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

// pairingKeyV2 is the v2 pairing key. The domain is the brand's v2 SAS domain;
// the code remains the high-entropy secret.
func pairingKeyV2(secret []byte, domain string) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte(":pairing:v2:"))
	_, _ = h.Write(secret)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// writePairingField length-prefixes a transcript field so concatenation is
// unambiguous.
func writePairingField(w io.Writer, value []byte) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	_, _ = w.Write(length[:])
	_, _ = w.Write(value)
}

// pairingTranscriptV2 binds the pairing proof to the public room ID, the
// acceptor certificate, the TLS exporter, and both nonces. Both peers compute
// the same transcript; a relay that terminates TLS has a different exporter on
// each side, so the proof cannot be bridged.
func pairingTranscriptV2(domain, roomID string, acceptor *x509.Certificate, exporter, dialerNonce, acceptorNonce []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("opentunnel.p2p.v2:transcript"))
	writePairingField(h, []byte(domain))
	writePairingField(h, []byte(roomID))
	writePairingField(h, acceptor.Raw)
	writePairingField(h, exporter)
	writePairingField(h, dialerNonce)
	writePairingField(h, acceptorNonce)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// authenticateV2 runs the mutual HMAC challenge with the v2 transcript. The
// signature is intentionally separate from authenticate so v1 wire behavior is
// untouched.
func authenticateV2(ctx context.Context, stream Stream, secret []byte, domain, roomID string, controlling bool, acceptor *x509.Certificate, exporter []byte) error {
	if roomID == "" {
		return errors.New("p2p: v2 room ID is empty")
	}
	if acceptor == nil {
		return errors.New("p2p: v2 acceptor certificate is missing")
	}
	if len(exporter) == 0 {
		return errors.New("p2p: v2 TLS exporter is empty")
	}
	key := pairingKeyV2(secret, domain)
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
		transcript := pairingTranscriptV2(domain, roomID, acceptor, exporter, dialerNonce[:], acceptorNonce[:])
		want := pairingMAC(key, "acceptor", transcript[:], nil)
		if !hmac.Equal(got[:], want[:]) {
			return ErrAuthFailed
		}
		reply := pairingMAC(key, "dialer", transcript[:], nil)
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
	transcript := pairingTranscriptV2(domain, roomID, acceptor, exporter, dialerNonce[:], acceptorNonce[:])
	proof := pairingMAC(key, "acceptor", transcript[:], nil)
	if _, err := stream.Write(proof[:]); err != nil {
		return err
	}
	var got [32]byte
	if _, err := io.ReadFull(stream, got[:]); err != nil {
		return err
	}
	want := pairingMAC(key, "dialer", transcript[:], nil)
	if !hmac.Equal(got[:], want[:]) {
		return ErrAuthFailed
	}
	return nil
}

// pairingKeyV3 derives the v3 pairing key from the separate 128-bit secret.
func pairingKeyV3(secret []byte, domain string) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte(":pairing:v3:"))
	_, _ = h.Write(secret)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// pairingTranscriptV3 binds the one-time nameplate, acceptor certificate,
// TLS exporter, and both nonces. Unlike v2, the public identifier is not
// derived from the secret.
func pairingTranscriptV3(domain, nameplate string, acceptor *x509.Certificate, identityA, identityB string, exporter, dialerNonce, acceptorNonce []byte) [32]byte {
	if identityB < identityA {
		identityA, identityB = identityB, identityA
	}
	h := sha256.New()
	_, _ = h.Write([]byte("opentunnel.p2p.v3:transcript"))
	writePairingField(h, []byte(domain))
	writePairingField(h, []byte(nameplate))
	writePairingField(h, acceptor.Raw)
	writePairingField(h, []byte(identityA))
	writePairingField(h, []byte(identityB))
	writePairingField(h, exporter)
	writePairingField(h, dialerNonce)
	writePairingField(h, acceptorNonce)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// authenticateV3 runs the mutual HMAC challenge with the v3 transcript. The
// signature is intentionally separate from authenticate so v1 wire behavior is
// untouched.
func authenticateV3(ctx context.Context, stream Stream, secret []byte, domain, roomID string, controlling bool, acceptor *x509.Certificate, identityA, identityB string, exporter []byte) error {
	if roomID == "" {
		return errors.New("p2p: v3 nameplate is empty")
	}
	if acceptor == nil {
		return errors.New("p2p: v3 acceptor certificate is missing")
	}
	if len(exporter) == 0 {
		return errors.New("p2p: v3 TLS exporter is empty")
	}
	key := pairingKeyV3(secret, domain)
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
		transcript := pairingTranscriptV3(domain, roomID, acceptor, identityA, identityB, exporter, dialerNonce[:], acceptorNonce[:])
		want := pairingMAC(key, "acceptor", transcript[:], nil)
		if !hmac.Equal(got[:], want[:]) {
			return ErrAuthFailed
		}
		reply := pairingMAC(key, "dialer", transcript[:], nil)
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
	transcript := pairingTranscriptV3(domain, roomID, acceptor, identityA, identityB, exporter, dialerNonce[:], acceptorNonce[:])
	proof := pairingMAC(key, "acceptor", transcript[:], nil)
	if _, err := stream.Write(proof[:]); err != nil {
		return err
	}
	var got [32]byte
	if _, err := io.ReadFull(stream, got[:]); err != nil {
		return err
	}
	want := pairingMAC(key, "dialer", transcript[:], nil)
	if !hmac.Equal(got[:], want[:]) {
		return ErrAuthFailed
	}
	return nil
}
