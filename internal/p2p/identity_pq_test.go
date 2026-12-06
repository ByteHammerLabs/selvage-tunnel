package p2p

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

func TestDirectQUICUsesHybridPostQuantum(t *testing.T) {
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
	server := startDirectQUIC(t, serverIdentity, serverTrust, "p2p-direct-pq")
	clientTLS := directClientTLS(t, clientIdentity, clientTrust, serverIdentity.Fingerprint, "p2p-direct-pq")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accepted := make(chan *quic.Conn, 1)
	go func() {
		conn, err := server.listener.Accept(ctx)
		if err == nil {
			accepted <- conn
		}
	}()
	conn, err := quic.DialAddr(ctx, server.conn.LocalAddr().String(), clientTLS.config, &quic.Config{HandshakeIdleTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("direct quic dial: %v", err)
	}
	defer func() { _ = conn.CloseWithError(0, "") }()
	curve := conn.ConnectionState().TLS.CurveID
	if curve != tls.X25519MLKEM768 && curve != tls.SecP256r1MLKEM768 {
		t.Fatalf("negotiated curve = %s (%d), want a hybrid post-quantum group", curve, curve)
	}
	select {
	case serverConn := <-accepted:
		_ = serverConn.CloseWithError(0, "")
	case <-ctx.Done():
		t.Fatal("server accept timed out")
	}
}
