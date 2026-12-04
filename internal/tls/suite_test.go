package tls

import (
	cryptotls "crypto/tls"
	stdnet "net"
	"testing"
	"time"
)

// TestAcceptorPrefersSHA256Suites checks that the acceptor's default suites do
// not negotiate AES-256-GCM-SHA384, which sorts last.
func TestAcceptorPrefersSHA256Suites(t *testing.T) {
	chain, key, _ := selfSigned(t)
	var certificate ServerCertificate
	if err := certificate.Install(chain, key); err != nil {
		t.Fatalf("install: %v", err)
	}
	serverSide, clientSide := stdnet.Pipe()
	defer func() { _ = serverSide.Close() }()
	defer func() { _ = clientSide.Close() }()
	serverDone := make(chan error, 1)
	go func() {
		server := cryptotls.Server(serverSide, Acceptor(&certificate))
		serverDone <- server.Handshake()
	}()
	client := cryptotls.Client(clientSide, &cryptotls.Config{
		InsecureSkipVerify: true,
		MinVersion:         cryptotls.VersionTLS13,
		MaxVersion:         cryptotls.VersionTLS13,
	})
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if suite := client.ConnectionState().CipherSuite; suite == cryptotls.TLS_AES_256_GCM_SHA384 {
		t.Fatalf("negotiated suite = %s, want a SHA-256/ChaCha suite", cryptotls.CipherSuiteName(suite))
	}
}
