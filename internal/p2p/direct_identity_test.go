package p2p

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

type directQUICServer struct {
	conn     net.PacketConn
	listener *quic.Listener
	verifier *peerproto.Verifier
}

func startDirectQUIC(t *testing.T, identity *peerproto.Identity, trust *peerproto.TrustStore, alpn string) *directQUICServer {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	tlsConfig, verifier, err := peerproto.TLSConfig(identity, trust, "", alpn, true)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("server TLS: %v", err)
	}
	listener, err := quic.Listen(conn, tlsConfig, &quic.Config{HandshakeIdleTimeout: 2 * time.Second})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("quic listen: %v", err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
		_ = conn.Close()
	})
	return &directQUICServer{conn: conn, listener: listener, verifier: verifier}
}

func directClientTLS(t *testing.T, identity *peerproto.Identity, trust *peerproto.TrustStore, expected, alpn string) *tlsConfig {
	t.Helper()
	config, verifier, err := peerproto.TLSConfig(identity, trust, expected, alpn, false)
	if err != nil {
		t.Fatalf("client TLS: %v", err)
	}
	return &tlsConfig{config: config, verifier: verifier}
}

// tlsConfig keeps the generated config and verifier together for tests.
type tlsConfig struct {
	config   *tls.Config
	verifier *peerproto.Verifier
}

func TestDirectQUICIdentityPinsPeer(t *testing.T) {
	serverIdentity, err := peerproto.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatalf("server identity: %v", err)
	}
	clientIdentity, err := peerproto.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatalf("client identity: %v", err)
	}
	serverTrust, _ := peerproto.LoadTrustStore(t.TempDir() + "/trust.json")
	clientTrust, _ := peerproto.LoadTrustStore(t.TempDir() + "/trust.json")
	server := startDirectQUIC(t, serverIdentity, serverTrust, "p2p-direct-v3")
	clientTLS := directClientTLS(t, clientIdentity, clientTrust, serverIdentity.Fingerprint, "p2p-direct-v3")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accepted := make(chan *quic.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := server.listener.Accept(ctx)
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()
	conn, err := quic.DialAddr(ctx, server.conn.LocalAddr().String(), clientTLS.config, &quic.Config{HandshakeIdleTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("direct quic dial: %v", err)
	}
	defer func() { _ = conn.CloseWithError(0, "") }()
	select {
	case serverConn := <-accepted:
		defer func() { _ = serverConn.CloseWithError(0, "") }()
		if server.verifier.PeerFingerprint() != clientIdentity.Fingerprint {
			t.Fatalf("server peer = %q, want %q", server.verifier.PeerFingerprint(), clientIdentity.Fingerprint)
		}
		if clientTLS.verifier.PeerFingerprint() != serverIdentity.Fingerprint {
			t.Fatalf("client peer = %q, want %q", clientTLS.verifier.PeerFingerprint(), serverIdentity.Fingerprint)
		}
	case err := <-acceptErr:
		t.Fatalf("server accept: %v", err)
	case <-ctx.Done():
		t.Fatal("server accept timed out")
	}
}

func TestDirectQUICRejectsIdentityMITM(t *testing.T) {
	serverIdentity, _ := peerproto.LoadOrCreateIdentity(t.TempDir())
	clientIdentity, _ := peerproto.LoadOrCreateIdentity(t.TempDir())
	thirdIdentity, _ := peerproto.LoadOrCreateIdentity(t.TempDir())
	serverTrust, _ := peerproto.LoadTrustStore(t.TempDir() + "/trust.json")
	clientTrust, _ := peerproto.LoadTrustStore(t.TempDir() + "/trust.json")
	server := startDirectQUIC(t, serverIdentity, serverTrust, "p2p-direct-v3")
	clientTLS := directClientTLS(t, clientIdentity, clientTrust, thirdIdentity.Fingerprint, "p2p-direct-v3")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		_, _ = server.listener.Accept(ctx)
	}()
	if _, err := quic.DialAddr(ctx, server.conn.LocalAddr().String(), clientTLS.config, &quic.Config{HandshakeIdleTimeout: 2 * time.Second}); err == nil {
		t.Fatal("direct QUIC accepted a server with the wrong pinned identity")
	}
}

func TestDirectQUICRejectsALPNDowngrade(t *testing.T) {
	serverIdentity, _ := peerproto.LoadOrCreateIdentity(t.TempDir())
	clientIdentity, _ := peerproto.LoadOrCreateIdentity(t.TempDir())
	serverTrust, _ := peerproto.LoadTrustStore(t.TempDir() + "/trust.json")
	clientTrust, _ := peerproto.LoadTrustStore(t.TempDir() + "/trust.json")
	server := startDirectQUIC(t, serverIdentity, serverTrust, "p2p-direct-v2")
	clientTLS := directClientTLS(t, clientIdentity, clientTrust, "", "p2p-direct-v3")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		_, _ = server.listener.Accept(ctx)
	}()
	if _, err := quic.DialAddr(ctx, server.conn.LocalAddr().String(), clientTLS.config, &quic.Config{HandshakeIdleTimeout: 2 * time.Second}); err == nil {
		t.Fatal("direct QUIC accepted an ALPN downgrade")
	}
}
