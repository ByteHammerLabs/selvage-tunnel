package p2p

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

// relayPairResult is one side of openRelay.
type relayPairResult struct {
	stream       Stream
	conn         net.Conn
	sas          string
	peerIdentity string
	err          error
}

// openRelayPair runs both sides against the supplied relay ends.
func openRelayPair(t *testing.T, cfgA, cfgB Config) (relayPairResult, relayPairResult) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	certA, err := selfSigned()
	if err != nil {
		t.Fatalf("cert A: %v", err)
	}
	certB, err := selfSigned()
	if err != nil {
		t.Fatalf("cert B: %v", err)
	}
	var a, b relayPairResult
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		a.stream, a.conn, a.sas, a.peerIdentity, a.err = openRelay(ctx, cfgA, true, certA)
	}()
	go func() {
		defer wg.Done()
		b.stream, b.conn, b.sas, b.peerIdentity, b.err = openRelay(ctx, cfgB, false, certB)
	}()
	wg.Wait()
	return a, b
}

// mitmRelay terminates TLS on both sides and forwards the plaintext between
// them. It models a malicious signaling/relay server that knows the room ID
// but not the pairing secret.
func mitmRelay(t *testing.T, alpn string) (control net.Conn, accept net.Conn) {
	t.Helper()
	controlPeer, controlMITM := net.Pipe()
	acceptPeer, acceptMITM := net.Pipe()
	cert, err := selfSigned()
	if err != nil {
		t.Fatalf("mitm cert: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = controlMITM.Close() }()
		defer func() { _ = acceptMITM.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		server := tls.Server(controlMITM, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{alpn},
			MinVersion:   tls.VersionTLS13,
		})
		client := tls.Client(acceptMITM, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{alpn},
			MinVersion:         tls.VersionTLS13,
		})
		errs := make(chan error, 2)
		go func() { errs <- server.HandshakeContext(ctx) }()
		go func() { errs <- client.HandshakeContext(ctx) }()
		for i := 0; i < 2; i++ {
			if err := <-errs; err != nil {
				return
			}
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = io.Copy(server, client) }()
		go func() { defer wg.Done(); _, _ = io.Copy(client, server) }()
		wg.Wait()
	}()
	t.Cleanup(func() {
		_ = controlPeer.Close()
		_ = acceptPeer.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	})
	return controlPeer, acceptPeer
}

func v2Config(t *testing.T, relay net.Conn) Config {
	t.Helper()
	brand := protocol.DefaultBrand()
	code, err := peerproto.NewCode()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	roomID, err := peerproto.RoomID(code)
	if err != nil {
		t.Fatalf("room id: %v", err)
	}
	return Config{
		Relay:     func(context.Context) (net.Conn, error) { return relay, nil },
		Secret:    []byte(code),
		RoomID:    roomID,
		Version:   VersionV2,
		ALPN:      brand.Protocol.P2PALPNV2,
		SASDomain: brand.Protocol.P2PSASDomainV2,
	}
}

func v3Config(t *testing.T, relay net.Conn) Config {
	t.Helper()
	brand := protocol.DefaultBrand()
	code, err := peerproto.NewCodeV3()
	if err != nil {
		t.Fatalf("new v3 code: %v", err)
	}
	nameplate, secret, err := peerproto.ParseCodeV3(code)
	if err != nil {
		t.Fatalf("parse v3 code: %v", err)
	}
	dir := t.TempDir()
	identity, err := peerproto.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	trust, err := peerproto.LoadTrustStore(filepath.Join(dir, "trust.json"))
	if err != nil {
		t.Fatalf("trust: %v", err)
	}
	return Config{
		Relay:     func(context.Context) (net.Conn, error) { return relay, nil },
		Secret:    []byte(secret),
		RoomID:    nameplate,
		Version:   VersionV3,
		Identity:  identity,
		Trust:     trust,
		ALPN:      brand.Protocol.P2PALPNV3,
		SASDomain: brand.Protocol.P2PSASDomainV3,
	}
}

// TestRelayTLSMITM is the POC gate: v2/v3 must reject a relay that terminates
// TLS and forwards the HMAC because the HMAC is bound to each TLS session.
func TestRelayTLSMITM(t *testing.T) {
	brand := protocol.DefaultBrand()

	t.Run("v2-channel-binding", func(t *testing.T) {
		control, accept := mitmRelay(t, brand.Protocol.P2PALPNV2)
		cfgA := v2Config(t, control)
		cfgB := v2Config(t, accept)
		cfgB.Secret = cfgA.Secret
		cfgB.RoomID = cfgA.RoomID
		a, b := openRelayPair(t, cfgA, cfgB)
		if !errors.Is(a.err, ErrAuthFailed) || !errors.Is(b.err, ErrAuthFailed) {
			t.Fatalf("v2 MITM was not rejected: controlling=%v acceptor=%v", a.err, b.err)
		}
	})

	t.Run("v3-channel-binding", func(t *testing.T) {
		control, accept := mitmRelay(t, brand.Protocol.P2PALPNV3)
		cfgA := v3Config(t, control)
		cfgB := v3Config(t, accept)
		cfgB.Secret = cfgA.Secret
		cfgB.RoomID = cfgA.RoomID
		a, b := openRelayPair(t, cfgA, cfgB)
		if !errors.Is(a.err, ErrAuthFailed) || !errors.Is(b.err, ErrAuthFailed) {
			t.Fatalf("v3 MITM was not rejected: controlling=%v acceptor=%v", a.err, b.err)
		}
	})
}

// TestV2RelayPairsWithoutMITM proves the v2 transcript still accepts an honest
// relay.
func TestV2RelayPairsWithoutMITM(t *testing.T) {
	relayA, relayB := net.Pipe()
	cfgA := v2Config(t, relayA)
	cfgB := v2Config(t, relayB)
	cfgB.Secret = cfgA.Secret
	cfgB.RoomID = cfgA.RoomID
	a, b := openRelayPair(t, cfgA, cfgB)
	if a.err != nil || b.err != nil {
		t.Fatalf("v2 relay: controlling=%v acceptor=%v", a.err, b.err)
	}
	defer func() { _ = a.stream.Close() }()
	defer func() { _ = b.stream.Close() }()
	if a.sas == "" || a.sas != b.sas {
		t.Fatalf("SAS mismatch: %q/%q", a.sas, b.sas)
	}
	_ = a.stream.SetDeadline(time.Now().Add(5 * time.Second))
	_ = b.stream.SetDeadline(time.Now().Add(5 * time.Second))
	writeErr := make(chan error, 1)
	go func() {
		_, err := a.stream.Write([]byte("v2-relay"))
		writeErr <- err
	}()
	buffer := make([]byte, len("v2-relay"))
	if _, err := io.ReadFull(b.stream, buffer); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write: %v", err)
	}
	if string(buffer) != "v2-relay" {
		t.Fatalf("payload = %q", buffer)
	}
}

func TestPairingTranscriptBindsExporter(t *testing.T) {
	cert, err := selfSigned()
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	first := pairingTranscriptV2("opentunnel.p2p.v2", "room", cert.Leaf, []byte("exporter-a"), []byte("dialer"), []byte("acceptor"))
	second := pairingTranscriptV2("opentunnel.p2p.v2", "room", cert.Leaf, []byte("exporter-b"), []byte("dialer"), []byte("acceptor"))
	if first == second {
		t.Fatal("pairing transcript ignored the TLS exporter")
	}
}

func TestV3RelayPairsWithoutMITM(t *testing.T) {
	relayA, relayB := net.Pipe()
	cfgA := v3Config(t, relayA)
	cfgB := v3Config(t, relayB)
	cfgB.Secret = cfgA.Secret
	cfgB.RoomID = cfgA.RoomID
	a, b := openRelayPair(t, cfgA, cfgB)
	if a.err != nil || b.err != nil {
		t.Fatalf("v3 relay: controlling=%v acceptor=%v", a.err, b.err)
	}
	defer func() { _ = a.stream.Close() }()
	defer func() { _ = b.stream.Close() }()
	if a.sas == "" || a.sas != b.sas {
		t.Fatalf("v3 SAS mismatch: %q/%q", a.sas, b.sas)
	}
	_ = a.stream.SetDeadline(time.Now().Add(5 * time.Second))
	_ = b.stream.SetDeadline(time.Now().Add(5 * time.Second))
	writeErr := make(chan error, 1)
	go func() {
		_, err := a.stream.Write([]byte("v3-relay"))
		writeErr <- err
	}()
	buffer := make([]byte, len("v3-relay"))
	if _, err := io.ReadFull(b.stream, buffer); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write: %v", err)
	}
	if string(buffer) != "v3-relay" {
		t.Fatalf("payload = %q", buffer)
	}
}

func TestPairingTranscriptV3BindsNameplate(t *testing.T) {
	cert, err := selfSigned()
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	first := pairingTranscriptV3("opentunnel.p2p.v3", "nameplate-a", cert.Leaf, "identity-a", "identity-b", []byte("exporter"), []byte("dialer"), []byte("acceptor"))
	second := pairingTranscriptV3("opentunnel.p2p.v3", "nameplate-b", cert.Leaf, "identity-a", "identity-b", []byte("exporter"), []byte("dialer"), []byte("acceptor"))
	if first == second {
		t.Fatal("v3 transcript ignored the nameplate")
	}
}

func TestRelayCandidatesPerCandidateBudget(t *testing.T) {
	goodA, goodB := net.Pipe()
	cfgA := v2Config(t, nil)
	cfgA.Relay = func(ctx context.Context) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	cfgA.RelayCandidates = []RelayDialer{func(context.Context) (net.Conn, error) { return goodA, nil }}
	cfgA.DirectBudget = 100 * time.Millisecond
	cfgB := v2Config(t, goodB)
	cfgB.Secret = cfgA.Secret
	cfgB.RoomID = cfgA.RoomID
	a, b := openRelayPair(t, cfgA, cfgB)
	if a.err != nil || b.err != nil {
		t.Fatalf("per-candidate budget: controlling=%v acceptor=%v", a.err, b.err)
	}
	defer func() { _ = a.stream.Close() }()
	defer func() { _ = b.stream.Close() }()
}

func TestRelayCandidatesFallbackAfterTLSFailure(t *testing.T) {
	badA, badB := net.Pipe()
	_ = badA.Close()
	_ = badB.Close()
	goodA, goodB := net.Pipe()
	cfgA := v2Config(t, badA)
	cfgB := v2Config(t, badB)
	cfgA.RelayCandidates = []RelayDialer{func(context.Context) (net.Conn, error) { return goodA, nil }}
	cfgB.RelayCandidates = []RelayDialer{func(context.Context) (net.Conn, error) { return goodB, nil }}
	cfgB.Secret = cfgA.Secret
	cfgB.RoomID = cfgA.RoomID
	a, b := openRelayPair(t, cfgA, cfgB)
	if a.err != nil || b.err != nil {
		t.Fatalf("relay candidate fallback: controlling=%v acceptor=%v", a.err, b.err)
	}
	defer func() { _ = a.stream.Close() }()
	defer func() { _ = b.stream.Close() }()
	if a.sas == "" || a.sas != b.sas {
		t.Fatalf("SAS mismatch: %q/%q", a.sas, b.sas)
	}
}
