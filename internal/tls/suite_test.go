package tls

import (
	cryptotls "crypto/tls"
	stdnet "net"
	"testing"
	"time"
)

// TestAcceptorPrefersSHA256Suites 对齐上游 `tls.rs:56-72`：SHA-384 套件排在最后。
// Go 不暴露套件顺序，只能锁定默认可选集合不会落到 AES-256-GCM-SHA384。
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
