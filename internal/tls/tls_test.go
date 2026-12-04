package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	cryptotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	stdnet "net"
	"testing"
	"time"
)

// selfSigned generates a test PEM pair (ECDSA P-256, in memory only).
func selfSigned(t *testing.T) (chainPEM, keyPEM string, leaf []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "api.example.test"},
		DNSNames:              []string{"api.example.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leaf, err = x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	chainPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}))
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return chainPEM, keyPEM, leaf
}

func TestInstallReplacesTheCurrentCertificate(t *testing.T) {
	var certificate ServerCertificate
	if certificate.IsInstalled() {
		t.Fatal("fresh certificate reports installed")
	}

	chainA, keyA, leafA := selfSigned(t)
	if err := certificate.Install(chainA, keyA); err != nil {
		t.Fatalf("install first certificate: %v", err)
	}
	if !certificate.IsInstalled() {
		t.Fatal("installed certificate not reported")
	}
	loaded, err := certificate.GetCertificate(nil)
	if err != nil {
		t.Fatalf("get certificate: %v", err)
	}
	if loaded == nil || string(loaded.Certificate[0]) != string(leafA) {
		t.Fatal("get certificate did not return the installed leaf")
	}

	chainB, keyB, leafB := selfSigned(t)
	if err := certificate.Install(chainB, keyB); err != nil {
		t.Fatalf("install second certificate: %v", err)
	}
	loaded, err = certificate.GetCertificate(nil)
	if err != nil {
		t.Fatalf("get certificate: %v", err)
	}
	if loaded == nil || string(loaded.Certificate[0]) != string(leafB) {
		t.Fatal("renewed certificate did not replace the previous leaf")
	}
}

func TestInstallRejectsAnEmptyChain(t *testing.T) {
	var certificate ServerCertificate
	_, keyPEM, _ := selfSigned(t)
	if err := certificate.Install("", keyPEM); err == nil || err.Error() != "certificate chain is empty" {
		t.Fatalf("install with empty chain: got %v, want %q", err, "certificate chain is empty")
	}
	if certificate.IsInstalled() {
		t.Fatal("failed install must not install a certificate")
	}
}

func TestInstallRejectsAnInvalidPrivateKey(t *testing.T) {
	var certificate ServerCertificate
	chainPEM, _, _ := selfSigned(t)
	err := certificate.Install(chainPEM, "not a private key")
	if err == nil {
		t.Fatal("install with invalid private key succeeded")
	}
	if certificate.IsInstalled() {
		t.Fatal("failed install must not install a certificate")
	}
}

func TestInstallRejectsATrailingGarbageChain(t *testing.T) {
	var certificate ServerCertificate
	chainPEM, keyPEM, _ := selfSigned(t)
	if err := certificate.Install(chainPEM+"garbage", keyPEM); err == nil {
		t.Fatal("install with trailing garbage succeeded")
	}
	if certificate.IsInstalled() {
		t.Fatal("failed install must not install a certificate")
	}
}

func TestGetCertificateWithoutACertificate(t *testing.T) {
	var certificate ServerCertificate
	loaded, err := certificate.GetCertificate(nil)
	if err != nil {
		t.Fatalf("get certificate: %v", err)
	}
	if loaded != nil {
		t.Fatal("get certificate without an installed certificate returned a certificate")
	}
}

func TestAcceptorServesTheAPIDomain(t *testing.T) {
	var certificate ServerCertificate
	config := Acceptor(&certificate)
	if config.MinVersion != cryptotls.VersionTLS12 {
		t.Fatalf("min version = %d, want %d", config.MinVersion, cryptotls.VersionTLS12)
	}
	want := []string{"h2", "http/1.1"}
	if len(config.NextProtos) != len(want) {
		t.Fatalf("next protocols = %q, want %q", config.NextProtos, want)
	}
	for index := range want {
		if config.NextProtos[index] != want[index] {
			t.Fatalf("next protocols = %q, want %q", config.NextProtos, want)
		}
	}
	if config.GetCertificate == nil {
		t.Fatal("acceptor has no certificate resolver")
	}
	loaded, err := config.GetCertificate(nil)
	if err != nil || loaded != nil {
		t.Fatalf("acceptor resolver returned (%v, %v), want (nil, nil)", loaded, err)
	}
}

func TestStringNamesTheCertificate(t *testing.T) {
	var certificate ServerCertificate
	if name := certificate.String(); name != "ServerCertificate" {
		t.Fatalf("string = %q, want %q", name, "ServerCertificate")
	}
}

// pair establishes a connected TCP pair and returns both ends for Replay tests.
func pair(t *testing.T) (client, server *stdnet.TCPConn) {
	t.Helper()
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()

	type dialResult struct {
		conn *stdnet.TCPConn
		err  error
	}
	address := listener.Addr().String()
	dialed := make(chan dialResult, 1)
	go func() {
		conn, err := stdnet.Dial("tcp", address)
		if err != nil {
			dialed <- dialResult{err: err}
			return
		}
		dialed <- dialResult{conn: conn.(*stdnet.TCPConn)}
	}()

	accepted, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	result := <-dialed
	if result.err != nil {
		_ = accepted.Close()
		t.Fatalf("dial: %v", result.err)
	}
	return result.conn, accepted.(*stdnet.TCPConn)
}

func TestReplayReplaysThePrefixThenDelegates(t *testing.T) {
	peer, near := pair(t)
	defer func() { _ = peer.Close() }()
	defer func() { _ = near.Close() }()
	if err := peer.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("peer deadline: %v", err)
	}
	if err := near.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("near deadline: %v", err)
	}

	replay := NewReplay([]byte("hello"), near)

	if _, err := peer.Write([]byte("world")); err != nil {
		t.Fatalf("peer write: %v", err)
	}
	if err := peer.CloseWrite(); err != nil {
		t.Fatalf("peer shutdown: %v", err)
	}
	received, err := io.ReadAll(replay)
	if err != nil {
		t.Fatalf("replay read: %v", err)
	}
	if string(received) != "helloworld" {
		t.Fatalf("replay read %q, want %q", received, "helloworld")
	}

	if _, err := replay.Write([]byte("ping")); err != nil {
		t.Fatalf("replay write: %v", err)
	}
	if err := replay.CloseWrite(); err != nil {
		t.Fatalf("replay shutdown: %v", err)
	}
	received, err = io.ReadAll(peer)
	if err != nil {
		t.Fatalf("peer read: %v", err)
	}
	if string(received) != "ping" {
		t.Fatalf("peer read %q, want %q", received, "ping")
	}
	if err := replay.Close(); err != nil {
		t.Fatalf("replay close: %v", err)
	}
}

// TestReplayHonorsPartialReads checks that a buffer smaller than the prefix is
// filled in chunks of the buffer size.
func TestReplayHonorsPartialReads(t *testing.T) {
	peer, near := pair(t)
	defer func() { _ = peer.Close() }()
	defer func() { _ = near.Close() }()
	replay := NewReplay([]byte("hello"), near)
	buffer := make([]byte, 2)
	var got string
	for len(got) < len("hello") {
		count, err := replay.Read(buffer)
		if err != nil {
			t.Fatalf("replay read: %v", err)
		}
		got += string(buffer[:count])
	}
	if got != "hello" {
		t.Fatalf("partial replay = %q, want hello", got)
	}
}

// TestReplayEmptyPrefixDelegates checks that an empty prefix reads directly from inner.
func TestReplayEmptyPrefixDelegates(t *testing.T) {
	peer, near := pair(t)
	defer func() { _ = peer.Close() }()
	defer func() { _ = near.Close() }()
	if _, err := peer.Write([]byte("direct")); err != nil {
		t.Fatal(err)
	}
	replay := NewReplay(nil, near)
	buffer := make([]byte, 16)
	count, err := replay.Read(buffer)
	if err != nil {
		t.Fatalf("replay read: %v", err)
	}
	if string(buffer[:count]) != "direct" {
		t.Fatalf("delegated read = %q", buffer[:count])
	}
}
