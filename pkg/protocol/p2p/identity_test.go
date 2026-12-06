package p2p

import (
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIdentityLoadOrCreateAndPermissions(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatalf("load/create: %v", err)
	}
	if !ValidIdentityFingerprint(first.Fingerprint) {
		t.Fatalf("fingerprint = %q", first.Fingerprint)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %v, %v", info, err)
	}
	for _, name := range []string{"identity.key", "identity.pem"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v", name, info.Mode().Perm())
		}
	}
	second, err := LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if second.Fingerprint != first.Fingerprint {
		t.Fatalf("fingerprints = %q/%q", first.Fingerprint, second.Fingerprint)
	}
}

func TestTrustStoreTOFU(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trust.json")
	store, err := LoadTrustStore(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	fingerprint := "0123456789abcdefghjkmnpqrs"
	known, err := store.Check(fingerprint, "peer")
	if err != nil || known {
		t.Fatalf("first check = %v, %v", known, err)
	}
	known, err = store.Check(fingerprint, "")
	if err != nil || !known {
		t.Fatalf("second check = %v, %v", known, err)
	}
	reloaded, err := LoadTrustStore(path)
	if err != nil || !reloaded.Known(fingerprint) {
		t.Fatalf("reload known = %v, %v", reloaded.Known(fingerprint), err)
	}
	if err := reloaded.Remove(fingerprint); err != nil || reloaded.Known(fingerprint) {
		t.Fatalf("remove = %v, known=%v", err, reloaded.Known(fingerprint))
	}
}

func TestTLSIdentityChainAndTOFU(t *testing.T) {
	serverIdentity, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatalf("server identity: %v", err)
	}
	clientIdentity, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatalf("client identity: %v", err)
	}
	serverTrust, err := LoadTrustStore(filepath.Join(t.TempDir(), "trust.json"))
	if err != nil {
		t.Fatalf("server trust: %v", err)
	}
	clientTrust, err := LoadTrustStore(filepath.Join(t.TempDir(), "trust.json"))
	if err != nil {
		t.Fatalf("client trust: %v", err)
	}
	serverConfig, serverVerifier, err := TLSConfig(serverIdentity, serverTrust, "", "p2p-test", true)
	if err != nil {
		t.Fatalf("server config: %v", err)
	}
	clientConfig, clientVerifier, err := TLSConfig(clientIdentity, clientTrust, "", "p2p-test", false)
	if err != nil {
		t.Fatalf("client config: %v", err)
	}
	serverConn, clientConn := net.Pipe()
	defer func() { _ = serverConn.Close() }()
	defer func() { _ = clientConn.Close() }()
	errs := make(chan error, 2)
	go func() { errs <- tls.Server(serverConn, serverConfig).Handshake() }()
	go func() { errs <- tls.Client(clientConn, clientConfig).Handshake() }()
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("handshake: %v", err)
		}
	}
	if serverVerifier.PeerFingerprint() != clientIdentity.Fingerprint {
		t.Fatalf("server peer = %q, want %q", serverVerifier.PeerFingerprint(), clientIdentity.Fingerprint)
	}
	if clientVerifier.PeerFingerprint() != serverIdentity.Fingerprint {
		t.Fatalf("client peer = %q, want %q", clientVerifier.PeerFingerprint(), serverIdentity.Fingerprint)
	}
	if !serverTrust.Known(clientIdentity.Fingerprint) || !clientTrust.Known(serverIdentity.Fingerprint) {
		t.Fatal("TOFU did not pin both identities")
	}
}

func TestTLSIdentityRejectsWrongExpected(t *testing.T) {
	serverIdentity, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatalf("server identity: %v", err)
	}
	clientIdentity, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatalf("client identity: %v", err)
	}
	serverTrust, _ := LoadTrustStore(filepath.Join(t.TempDir(), "trust.json"))
	clientTrust, _ := LoadTrustStore(filepath.Join(t.TempDir(), "trust.json"))
	serverConfig, _, err := TLSConfig(serverIdentity, serverTrust, "", "p2p-test", true)
	if err != nil {
		t.Fatalf("server config: %v", err)
	}
	clientConfig, _, err := TLSConfig(clientIdentity, clientTrust, "00000000000000000000000000", "p2p-test", false)
	if err != nil {
		t.Fatalf("client config: %v", err)
	}
	serverConn, clientConn := net.Pipe()
	defer func() { _ = serverConn.Close() }()
	defer func() { _ = clientConn.Close() }()
	errs := make(chan error, 2)
	go func() { errs <- tls.Server(serverConn, serverConfig).Handshake() }()
	go func() { errs <- tls.Client(clientConn, clientConfig).Handshake() }()
	deadline := time.After(5 * time.Second)
	failures := 0
	for i := 0; i < 2; i++ {
		select {
		case err := <-errs:
			if err != nil {
				failures++
			}
		case <-deadline:
			t.Fatal("handshake timed out")
		}
	}
	if failures == 0 {
		t.Fatal("wrong expected identity was accepted")
	}
}
