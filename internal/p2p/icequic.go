package p2p

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/pion/ice/v4"
	"github.com/quic-go/quic-go"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

// iceQUIC is the "ice-quic" transport: ICE for the UDP path, QUIC for the
// encrypted stream, and a mutual HMAC over the first stream.
type iceQUIC struct{}

// NewICEQUIC returns the first peer transport.
func NewICEQUIC() Transport { return iceQUIC{} }

func (iceQUIC) Name() string { return TransportICEQUIC }

func (iceQUIC) Dial(ctx context.Context, cfg Config) (*Session, error) {
	return establish(ctx, cfg, true)
}

func (iceQUIC) Accept(ctx context.Context, cfg Config) (*Session, error) {
	return establish(ctx, cfg, false)
}

func establish(ctx context.Context, cfg Config, controlling bool) (*Session, error) {
	cfg = cfg.withProtocolDefaults()
	if cfg.Signal == nil {
		return nil, ErrNoSignal
	}
	if len(cfg.Secret) == 0 {
		return nil, ErrNoSecret
	}
	if cfg.Version != VersionV2 && cfg.Version != VersionV3 {
		return nil, fmt.Errorf("p2p: unsupported pairing version %q", cfg.Version)
	}
	if cfg.RoomID == "" {
		return nil, errors.New("p2p: room ID is required")
	}
	if cfg.Version == VersionV3 && (cfg.Identity == nil || cfg.Trust == nil) {
		return nil, ErrNoIdentity
	}
	cert, err := selfSigned()
	if err != nil {
		return nil, fmt.Errorf("p2p: local certificate: %w", err)
	}

	// relay-first: the relay is established before the direct attempt. If the
	// direct path fails or the peers do not agree on it, the already
	// authenticated relay is used immediately.
	var relayStream Stream
	var relayConn net.Conn
	var relaySAS, relayPeerIdentity string
	var relayErr error
	if cfg.Relay != nil || len(cfg.RelayCandidates) > 0 {
		// Each candidate gets its own budget inside openRelay. Wrapping the
		// whole loop in one timeout would let a hung primary consume the budget
		// and skip every later candidate (T-210 per-candidate failover).
		relayStream, relayConn, relaySAS, relayPeerIdentity, relayErr = openRelay(ctx, cfg, controlling, cert)
	} else {
		relayErr = ErrNoRelay
	}

	var directSession *Session
	var directErr error
	if cfg.DisableDirect {
		directErr = errors.New("p2p: direct is disabled")
	} else {
		directCtx, cancel := context.WithTimeout(ctx, cfg.directBudget())
		directSession, directErr = openDirect(directCtx, cfg, controlling, cert)
		cancel()
	}
	directOK := directErr == nil

	useDirect, err := cfg.Signal.Path(ctx, directOK)
	if err != nil {
		if directSession != nil {
			_ = directSession.Close()
		}
		closeRelay(relayStream, relayConn)
		return nil, fmt.Errorf("p2p: path consensus: %w", err)
	}
	if useDirect {
		if !directOK {
			closeRelay(relayStream, relayConn)
			return nil, fmt.Errorf("p2p: direct path was agreed but this side failed: %w", directErr)
		}
		// Keep the authenticated relay open on the direct path: it is the
		// fallback path (T-169) and keeps the server room alive until
		// Session.Close, avoiding a race with the path exchange and room close.
		directSession.relayStream = relayStream
		directSession.relay = relayConn
		return directSession, nil
	}
	if directSession != nil {
		_ = directSession.Close()
	}
	if relayStream == nil {
		return nil, joinErrors(directErr, relayErr)
	}
	return &Session{stream: relayStream, direct: false, sas: relaySAS, peerIdentity: relayPeerIdentity, relay: relayConn}, nil
}

func joinErrors(directErr, relayErr error) error {
	switch {
	case directErr == nil:
		return relayErr
	case relayErr == nil:
		return directErr
	default:
		return errors.Join(directErr, relayErr)
	}
}

func closeRelay(stream Stream, conn net.Conn) {
	if stream != nil {
		_ = stream.Close()
	}
	if conn != nil {
		_ = conn.Close()
	}
}

// openDirect gathers ICE candidates, exchanges them through the signaler, runs
// the QUIC handshake, and authenticates the peer. The local certificate is
// generated once per session and used for both the direct and relay paths.
func openDirect(ctx context.Context, cfg Config, controlling bool, cert tls.Certificate) (*Session, error) {
	options := []ice.AgentOption{
		ice.WithUrls(cfg.URLs),
		ice.WithPortRange(cfg.PortMin, cfg.PortMax),
		ice.WithNetworkTypes([]ice.NetworkType{ice.NetworkTypeUDP4}),
		ice.WithMulticastDNSMode(ice.MulticastDNSModeDisabled),
	}
	if cfg.Net != nil {
		options = append(options, ice.WithNet(cfg.Net))
	}
	agent, err := ice.NewAgentWithOptions(options...)
	if err != nil {
		return nil, fmt.Errorf("p2p: ice agent: %w", err)
	}
	success := false
	defer func() {
		if !success {
			_ = agent.Close()
		}
	}()

	var mu sync.Mutex
	var candidates []string
	if err := agent.OnCandidate(func(candidate ice.Candidate) {
		if candidate == nil {
			return
		}
		mu.Lock()
		candidates = append(candidates, candidate.Marshal())
		mu.Unlock()
	}); err != nil {
		return nil, err
	}
	if err := agent.GatherCandidates(); err != nil {
		return nil, err
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		state, err := agent.GetGatheringState()
		if err != nil {
			return nil, err
		}
		if state == ice.GatheringStateComplete {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
	mu.Lock()
	localCandidates := append([]string(nil), candidates...)
	mu.Unlock()

	ufrag, pwd, err := agent.GetLocalUserCredentials()
	if err != nil {
		return nil, err
	}
	peer, err := cfg.Signal.Exchange(ctx, Offer{
		Transport:  TransportICEQUIC,
		Ufrag:      ufrag,
		Pwd:        pwd,
		Candidates: localCandidates,
	})
	if err != nil {
		return nil, err
	}
	if peer.Transport != "" && peer.Transport != TransportICEQUIC {
		return nil, fmt.Errorf("%w: %q", ErrBadTransport, peer.Transport)
	}
	for _, raw := range peer.Candidates {
		candidate, err := ice.UnmarshalCandidate(raw)
		if err != nil {
			continue
		}
		_ = agent.AddRemoteCandidate(candidate)
	}

	var conn *ice.Conn
	if controlling {
		if err := cfg.Signal.WaitReady(ctx); err != nil {
			return nil, err
		}
		conn, err = agent.StartDial(peer.Ufrag, peer.Pwd)
	} else {
		conn, err = agent.StartAccept(peer.Ufrag, peer.Pwd)
		if err == nil {
			err = cfg.Signal.Ready(ctx)
		}
	}
	if err != nil {
		return nil, err
	}
	for {
		pair, err := agent.GetSelectedCandidatePair()
		if err != nil {
			return nil, err
		}
		if pair != nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}

	packetConn := &icePacketConn{conn: conn}
	var tlsConfig *tls.Config
	var verifier *peerproto.Verifier
	if cfg.Version == VersionV3 {
		tlsConfig, verifier, err = peerproto.TLSConfig(cfg.Identity, cfg.Trust, cfg.ExpectedIdentity, cfg.ALPN, !controlling)
		if err != nil {
			return nil, err
		}
	} else {
		tlsConfig = &tls.Config{
			Certificates:       []tls.Certificate{cert},
			NextProtos:         []string{cfg.ALPN},
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true, // self-signed; the pairing HMAC and SAS authenticate the peer
		}
	}
	quicConfig := &quic.Config{
		HandshakeIdleTimeout: cfg.directBudget(),
		MaxIdleTimeout:       30 * time.Second,
		KeepAlivePeriod:      2 * time.Second,
	}
	var stream Stream
	var qconn *quic.Conn
	var sas string
	if controlling {
		qconn, err = quic.Dial(ctx, packetConn, conn.RemoteAddr(), tlsConfig, quicConfig)
		if err != nil {
			return nil, fmt.Errorf("p2p: quic dial: %w", err)
		}
		s, err := qconn.OpenStreamSync(ctx)
		if err != nil {
			_ = qconn.CloseWithError(0, "")
			return nil, err
		}
		stream = s
		sas = sasCode(cfg.Secret, firstCertificate(qconn.ConnectionState().TLS.PeerCertificates), cfg.SASDomain)
	} else {
		listener, err := quic.Listen(packetConn, tlsConfig, quicConfig)
		if err != nil {
			return nil, fmt.Errorf("p2p: quic listen: %w", err)
		}
		defer func() { _ = listener.Close() }()
		qconn, err = listener.Accept(ctx)
		if err != nil {
			return nil, err
		}
		s, err := qconn.AcceptStream(ctx)
		if err != nil {
			_ = qconn.CloseWithError(0, "")
			return nil, err
		}
		stream = s
		sas = sasCode(cfg.Secret, cert.Leaf, cfg.SASDomain)
	}
	tlsState := qconn.ConnectionState().TLS
	if cfg.Version == VersionV3 {
		sas = sasCodeV3(cfg.Secret, cfg.Identity.Fingerprint, verifier.PeerFingerprint(), cfg.SASDomain)
	}
	if (cfg.Version == VersionV2 || cfg.Version == VersionV3) && tlsState.NegotiatedProtocol != cfg.ALPN {
		_ = stream.Close()
		_ = qconn.CloseWithError(0, "")
		return nil, fmt.Errorf("p2p: direct negotiated ALPN %q, want %q", tlsState.NegotiatedProtocol, cfg.ALPN)
	}
	var authErr error
	if cfg.Version == VersionV2 || cfg.Version == VersionV3 {
		acceptor := cert.Leaf
		if cfg.Version == VersionV3 {
			acceptor = tlsConfig.Certificates[0].Leaf
		}
		if controlling {
			acceptor = firstCertificate(tlsState.PeerCertificates)
		}
		label := pairingExporterLabelV2
		if cfg.Version == VersionV3 {
			label = pairingExporterLabelV3
		}
		exporter, err := tlsState.ExportKeyingMaterial(label, nil, 32)
		if err != nil {
			_ = stream.Close()
			_ = qconn.CloseWithError(0, "")
			return nil, fmt.Errorf("p2p: direct TLS exporter: %w", err)
		}
		if cfg.Version == VersionV3 {
			authErr = authenticateV3(ctx, stream, cfg.Secret, cfg.SASDomain, cfg.RoomID, controlling, acceptor, cfg.Identity.Fingerprint, verifier.PeerFingerprint(), exporter)
		} else {
			authErr = authenticateV2(ctx, stream, cfg.Secret, cfg.SASDomain, cfg.RoomID, controlling, acceptor, exporter)
		}
	}
	if authErr != nil {
		_ = stream.Close()
		_ = qconn.CloseWithError(0, "")
		return nil, authFailure(authErr)
	}
	success = true
	peerIdentity := ""
	if cfg.Version == VersionV3 {
		peerIdentity = verifier.PeerFingerprint()
	}
	return &Session{stream: stream, direct: true, sas: sas, peerIdentity: peerIdentity, conn: qconn, agent: agent}, nil
}

// openRelay tries the primary relay and then RelayCandidates. Each candidate
// completes TLS, ALPN, exporter binding, and pairing authentication before it
// is accepted; a failed candidate is closed and the next one is tried.
func openRelay(ctx context.Context, cfg Config, controlling bool, cert tls.Certificate) (Stream, net.Conn, string, string, error) {
	dialers := make([]RelayDialer, 0, 1+len(cfg.RelayCandidates))
	if cfg.Relay != nil {
		dialers = append(dialers, cfg.Relay)
	}
	dialers = append(dialers, cfg.RelayCandidates...)
	if len(dialers) == 0 {
		return nil, nil, "", "", ErrNoRelay
	}
	var failures []error
	for _, dial := range dialers {
		candidateCtx, cancel := context.WithTimeout(ctx, cfg.directBudget())
		stream, conn, sas, peerIdentity, err := openRelayCandidate(candidateCtx, cfg, controlling, cert, dial)
		cancel()
		if err == nil {
			return stream, conn, sas, peerIdentity, nil
		}
		failures = append(failures, err)
		if ctx.Err() != nil {
			break
		}
	}
	if len(failures) == 1 {
		return nil, nil, "", "", failures[0]
	}
	return nil, nil, "", "", errors.Join(failures...)
}

func openRelayCandidate(ctx context.Context, cfg Config, controlling bool, cert tls.Certificate, dial RelayDialer) (Stream, net.Conn, string, string, error) {
	raw, err := dial(ctx)
	if err != nil {
		return nil, nil, "", "", err
	}
	var tlsConfig *tls.Config
	var verifier *peerproto.Verifier
	if cfg.Version == VersionV3 {
		tlsConfig, verifier, err = peerproto.TLSConfig(cfg.Identity, cfg.Trust, cfg.ExpectedIdentity, cfg.ALPN, !controlling)
		if err != nil {
			_ = raw.Close()
			return nil, nil, "", "", err
		}
	} else {
		tlsConfig = &tls.Config{
			Certificates:       []tls.Certificate{cert},
			NextProtos:         []string{cfg.ALPN},
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true, // self-signed; the pairing HMAC and SAS authenticate the peer
		}
	}
	var conn *tls.Conn
	if controlling {
		conn = tls.Client(raw, tlsConfig)
	} else {
		conn = tls.Server(raw, tlsConfig)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		if cfg.Version == VersionV3 {
			return nil, nil, "", "", authFailure(err)
		}
		return nil, nil, "", "", fmt.Errorf("p2p: relay tls: %w", err)
	}
	var sas string
	if controlling {
		sas = sasCode(cfg.Secret, firstCertificate(conn.ConnectionState().PeerCertificates), cfg.SASDomain)
	} else {
		sas = sasCode(cfg.Secret, cert.Leaf, cfg.SASDomain)
	}
	if cfg.Version == VersionV3 {
		sas = sasCodeV3(cfg.Secret, cfg.Identity.Fingerprint, verifier.PeerFingerprint(), cfg.SASDomain)
	}
	state := conn.ConnectionState()
	if (cfg.Version == VersionV2 || cfg.Version == VersionV3) && state.NegotiatedProtocol != cfg.ALPN {
		_ = conn.Close()
		return nil, nil, "", "", fmt.Errorf("p2p: relay negotiated ALPN %q, want %q", state.NegotiatedProtocol, cfg.ALPN)
	}
	var authErr error
	if cfg.Version == VersionV2 || cfg.Version == VersionV3 {
		acceptor := cert.Leaf
		if cfg.Version == VersionV3 {
			acceptor = tlsConfig.Certificates[0].Leaf
		}
		if controlling {
			acceptor = firstCertificate(state.PeerCertificates)
		}
		label := pairingExporterLabelV2
		if cfg.Version == VersionV3 {
			label = pairingExporterLabelV3
		}
		exporter, err := state.ExportKeyingMaterial(label, nil, 32)
		if err != nil {
			_ = conn.Close()
			return nil, nil, "", "", fmt.Errorf("p2p: relay TLS exporter: %w", err)
		}
		if cfg.Version == VersionV3 {
			authErr = authenticateV3(ctx, conn, cfg.Secret, cfg.SASDomain, cfg.RoomID, controlling, acceptor, cfg.Identity.Fingerprint, verifier.PeerFingerprint(), exporter)
		} else {
			authErr = authenticateV2(ctx, conn, cfg.Secret, cfg.SASDomain, cfg.RoomID, controlling, acceptor, exporter)
		}
	}
	if authErr != nil {
		_ = conn.Close()
		return nil, nil, "", "", authFailure(authErr)
	}
	peerIdentity := ""
	if cfg.Version == VersionV3 {
		peerIdentity = verifier.PeerFingerprint()
	}
	return conn, raw, sas, peerIdentity, nil
}

func authFailure(err error) error {
	if errors.Is(err, ErrAuthFailed) {
		return err
	}
	return fmt.Errorf("%w: %v", ErrAuthFailed, err)
}

func firstCertificate(certs []*x509.Certificate) *x509.Certificate {
	if len(certs) == 0 {
		return nil
	}
	return certs[0]
}

type icePacketConn struct {
	conn *ice.Conn
}

func (p *icePacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	n, err := p.conn.Read(buffer)
	return n, p.conn.RemoteAddr(), err
}
func (p *icePacketConn) WriteTo(buffer []byte, _ net.Addr) (int, error) {
	return p.conn.Write(buffer)
}
func (p *icePacketConn) Close() error                       { return p.conn.Close() }
func (p *icePacketConn) LocalAddr() net.Addr                { return p.conn.LocalAddr() }
func (p *icePacketConn) SetDeadline(t time.Time) error      { return p.conn.SetDeadline(t) }
func (p *icePacketConn) SetReadDeadline(t time.Time) error  { return p.conn.SetReadDeadline(t) }
func (p *icePacketConn) SetWriteDeadline(t time.Time) error { return p.conn.SetWriteDeadline(t) }

// SetReadBuffer and SetWriteBuffer satisfy quic-go's optional socket-buffer
// interface. ice.Conn has no buffer controls, so these are no-ops; the
// underlying UDP buffers keep their defaults.
func (p *icePacketConn) SetReadBuffer(int) error  { return nil }
func (p *icePacketConn) SetWriteBuffer(int) error { return nil }

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate serial: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: protocol.DefaultBrand().Protocol.P2PCertCommonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("sign certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}
