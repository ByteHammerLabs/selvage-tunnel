package p2p_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5/vnet"
	"github.com/pion/turn/v5"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/p2p"
)

// testSignaler is the in-process room: offer exchange, ready handshake, and
// the path consensus (the controlling side decides).
type testSignaler struct {
	controlling bool
	myOffers    chan p2p.Offer
	peerOffers  chan p2p.Offer
	ready       chan struct{}
	readyOnce   sync.Once
	ctrlReport  chan bool
	joinReport  chan bool
	decision    chan bool
}

func newSignalerPair() (*testSignaler, *testSignaler) {
	toA := make(chan p2p.Offer, 1)
	toB := make(chan p2p.Offer, 1)
	ready := make(chan struct{})
	ctrlReport := make(chan bool, 1)
	joinReport := make(chan bool, 1)
	decision := make(chan bool, 1)
	a := &testSignaler{controlling: true, myOffers: toA, peerOffers: toB, ready: ready, ctrlReport: ctrlReport, joinReport: joinReport, decision: decision}
	b := &testSignaler{controlling: false, myOffers: toB, peerOffers: toA, ready: ready, ctrlReport: ctrlReport, joinReport: joinReport, decision: decision}
	return a, b
}

func (s *testSignaler) Exchange(ctx context.Context, local p2p.Offer) (p2p.Offer, error) {
	select {
	case s.myOffers <- local:
	case <-ctx.Done():
		return p2p.Offer{}, ctx.Err()
	}
	select {
	case peer := <-s.peerOffers:
		return peer, nil
	case <-ctx.Done():
		return p2p.Offer{}, ctx.Err()
	}
}

func (s *testSignaler) Ready(context.Context) error {
	s.readyOnce.Do(func() { close(s.ready) })
	return nil
}

func (s *testSignaler) WaitReady(ctx context.Context) error {
	select {
	case <-s.ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *testSignaler) Path(ctx context.Context, direct bool) (bool, error) {
	if s.controlling {
		select {
		case s.ctrlReport <- direct:
		case <-ctx.Done():
			return false, ctx.Err()
		}
		var peer bool
		select {
		case peer = <-s.joinReport:
		case <-ctx.Done():
			return false, ctx.Err()
		}
		result := direct && peer
		select {
		case s.decision <- result:
		case <-ctx.Done():
			return false, ctx.Err()
		}
		return result, nil
	}
	select {
	case s.joinReport <- direct:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	select {
	case result := <-s.decision:
		return result, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// lab is the vnet topology from docs/adr/ADR-006: a WAN with a STUN/TURN
// server and two LANs behind configurable NATs.
type lab struct {
	wan    *vnet.Router
	netA   *vnet.Net
	netB   *vnet.Net
	server *turn.Server
	stun   *stun.URI
}

const testRoomID = "00000000000000000000000000"

const (
	labWANIP    = "1.2.3.4"
	labGlobalA  = "27.1.1.1"
	labLocalA   = "192.168.0.1"
	labGlobalB  = "28.1.1.1"
	labLocalB   = "10.2.0.1"
	labSTUNPort = 3478
)

func newLab(t *testing.T, natA, natB *vnet.NATType) *lab {
	t.Helper()
	logger := logging.NewDefaultLoggerFactory()
	wan, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "0.0.0.0/0", LoggerFactory: logger})
	if err != nil {
		t.Fatalf("wan router: %v", err)
	}
	wanNet, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{labWANIP}})
	if err != nil {
		t.Fatalf("wan net: %v", err)
	}
	if err := wan.AddNet(wanNet); err != nil {
		t.Fatalf("wan add net: %v", err)
	}
	mkLAN := func(global, local, cidr string, nat *vnet.NATType) *vnet.Net {
		router, err := vnet.NewRouter(&vnet.RouterConfig{StaticIPs: []string{global}, CIDR: cidr, NATType: nat, LoggerFactory: logger})
		if err != nil {
			t.Fatalf("lan router: %v", err)
		}
		network, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{local}})
		if err != nil {
			t.Fatalf("lan net: %v", err)
		}
		if err := router.AddNet(network); err != nil {
			t.Fatalf("lan add net: %v", err)
		}
		if err := wan.AddRouter(router); err != nil {
			t.Fatalf("wan add router: %v", err)
		}
		return network
	}
	netA := mkLAN(labGlobalA, labLocalA, labLocalA+"/24", natA)
	netB := mkLAN(labGlobalB, labLocalB, labLocalB+"/24", natB)
	if err := wan.Start(); err != nil {
		t.Fatalf("wan start: %v", err)
	}
	packetConn, err := wanNet.ListenPacket("udp", fmt.Sprintf("%s:%d", labWANIP, labSTUNPort))
	if err != nil {
		t.Fatalf("stun socket: %v", err)
	}
	server, err := turn.NewServer(turn.ServerConfig{
		AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
			if ra.Username == "user" {
				return ra.Username, turn.GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
			}
			return "", nil, false
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: packetConn,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP(labWANIP),
				Address:      "0.0.0.0",
				Net:          wanNet,
			},
		}},
		Realm:         "pion.ly",
		LoggerFactory: logger,
	})
	if err != nil {
		t.Fatalf("stun server: %v", err)
	}
	return &lab{
		wan:    wan,
		netA:   netA,
		netB:   netB,
		server: server,
		stun:   &stun.URI{Scheme: stun.SchemeTypeSTUN, Host: labWANIP, Port: labSTUNPort, Proto: stun.ProtoTypeUDP},
	}
}

func (l *lab) close() {
	_ = l.server.Close()
	_ = l.wan.Stop()
}

func relayPair() (p2p.RelayDialer, p2p.RelayDialer) {
	a, b := net.Pipe()
	return func(context.Context) (net.Conn, error) { return a, nil },
		func(context.Context) (net.Conn, error) { return b, nil }
}

type pair struct {
	dialer   *p2p.Session
	acceptor *p2p.Session
}

func establish(t *testing.T, transport p2p.Transport, cfgA, cfgB p2p.Config, timeout time.Duration) (pair, error, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var wg sync.WaitGroup
	var dialer, acceptor *p2p.Session
	var dialErr, acceptErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		dialer, dialErr = transport.Dial(ctx, cfgA)
	}()
	go func() {
		defer wg.Done()
		acceptor, acceptErr = transport.Accept(ctx, cfgB)
	}()
	wg.Wait()
	return pair{dialer: dialer, acceptor: acceptor}, dialErr, acceptErr
}

func echo(t *testing.T, dialer, acceptor *p2p.Session, payload []byte) {
	t.Helper()
	errs := make(chan error, 1)
	go func() {
		stream := acceptor.Stream()
		_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
		buffer := make([]byte, len(payload))
		if _, err := io.ReadFull(stream, buffer); err != nil {
			errs <- err
			return
		}
		if !bytes.Equal(buffer, payload) {
			errs <- fmt.Errorf("acceptor read %d bytes mismatch", len(buffer))
			return
		}
		if _, err := stream.Write(buffer); err != nil {
			errs <- err
			return
		}
		errs <- nil
	}()
	stream := dialer.Stream()
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := stream.Write(payload); err != nil {
		t.Fatalf("dialer write: %v", err)
	}
	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, echoed); err != nil {
		t.Fatalf("dialer read: %v", err)
	}
	if err := <-errs; err != nil {
		t.Fatalf("acceptor: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("echoed %d bytes mismatch", len(echoed))
	}
}

func TestDirectOverNAT(t *testing.T) {
	cases := []struct {
		name string
		a, b *vnet.NATType
	}{
		{"full-full", &vnet.NATType{MappingBehavior: vnet.EndpointIndependent, FilteringBehavior: vnet.EndpointIndependent}, &vnet.NATType{MappingBehavior: vnet.EndpointIndependent, FilteringBehavior: vnet.EndpointIndependent}},
		{"full-port", &vnet.NATType{MappingBehavior: vnet.EndpointIndependent, FilteringBehavior: vnet.EndpointIndependent}, &vnet.NATType{MappingBehavior: vnet.EndpointIndependent, FilteringBehavior: vnet.EndpointAddrPortDependent}},
		{"port-port", &vnet.NATType{MappingBehavior: vnet.EndpointIndependent, FilteringBehavior: vnet.EndpointAddrPortDependent}, &vnet.NATType{MappingBehavior: vnet.EndpointIndependent, FilteringBehavior: vnet.EndpointAddrPortDependent}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			network := newLab(t, tc.a, tc.b)
			defer network.close()
			transport := p2p.NewICEQUIC()
			signalA, signalB := newSignalerPair()
			relayA, relayB := relayPair()
			cfgA := p2p.Config{RoomID: testRoomID, Signal: signalA, Relay: relayA, Secret: []byte("test-secret"), URLs: []*stun.URI{network.stun}, Net: network.netA, DirectBudget: 5 * time.Second}
			cfgB := p2p.Config{RoomID: testRoomID, Signal: signalB, Relay: relayB, Secret: []byte("test-secret"), URLs: []*stun.URI{network.stun}, Net: network.netB, DirectBudget: 5 * time.Second}
			sessions, dialErr, acceptErr := establish(t, transport, cfgA, cfgB, 20*time.Second)
			if dialErr != nil || acceptErr != nil {
				t.Fatalf("direct: dial=%v accept=%v", dialErr, acceptErr)
			}
			defer func() { _ = sessions.dialer.Close() }()
			defer func() { _ = sessions.acceptor.Close() }()
			if !sessions.dialer.Direct() || !sessions.acceptor.Direct() {
				t.Fatalf("not direct: %v/%v", sessions.dialer.Direct(), sessions.acceptor.Direct())
			}
			checkSAS(t, sessions.dialer, sessions.acceptor)
			echo(t, sessions.dialer, sessions.acceptor, bytes.Repeat([]byte("0123456789abcdef"), 64*1024))
		})
	}
}

func TestFallsBackToRelayOnSymmetricNAT(t *testing.T) {
	symmetric := &vnet.NATType{MappingBehavior: vnet.EndpointAddrPortDependent, FilteringBehavior: vnet.EndpointAddrPortDependent}
	network := newLab(t, symmetric, symmetric)
	defer network.close()
	transport := p2p.NewICEQUIC()
	signalA, signalB := newSignalerPair()
	relayA, relayB := relayPair()
	cfgA := p2p.Config{RoomID: testRoomID, Signal: signalA, Relay: relayA, Secret: []byte("test-secret"), URLs: []*stun.URI{network.stun}, Net: network.netA, DirectBudget: time.Second}
	cfgB := p2p.Config{RoomID: testRoomID, Signal: signalB, Relay: relayB, Secret: []byte("test-secret"), URLs: []*stun.URI{network.stun}, Net: network.netB, DirectBudget: time.Second}
	sessions, dialErr, acceptErr := establish(t, transport, cfgA, cfgB, 15*time.Second)
	if dialErr != nil || acceptErr != nil {
		t.Fatalf("relay session: dial=%v accept=%v", dialErr, acceptErr)
	}
	defer func() { _ = sessions.dialer.Close() }()
	defer func() { _ = sessions.acceptor.Close() }()
	if sessions.dialer.Direct() || sessions.acceptor.Direct() {
		t.Fatalf("expected relay, got direct=%v/%v", sessions.dialer.Direct(), sessions.acceptor.Direct())
	}
	checkSAS(t, sessions.dialer, sessions.acceptor)
	echo(t, sessions.dialer, sessions.acceptor, bytes.Repeat([]byte("relay-echo:"), 95*1024))
}

func TestRejectsWrongPairingSecret(t *testing.T) {
	full := &vnet.NATType{MappingBehavior: vnet.EndpointIndependent, FilteringBehavior: vnet.EndpointIndependent}
	network := newLab(t, full, full)
	defer network.close()
	transport := p2p.NewICEQUIC()
	signalA, signalB := newSignalerPair()
	relayA, relayB := relayPair()
	cfgA := p2p.Config{RoomID: testRoomID, Signal: signalA, Relay: relayA, Secret: []byte("secret-a"), URLs: []*stun.URI{network.stun}, Net: network.netA, DirectBudget: 5 * time.Second}
	cfgB := p2p.Config{RoomID: testRoomID, Signal: signalB, Relay: relayB, Secret: []byte("secret-b"), URLs: []*stun.URI{network.stun}, Net: network.netB, DirectBudget: 5 * time.Second}
	_, dialErr, acceptErr := establish(t, transport, cfgA, cfgB, 20*time.Second)
	if !errors.Is(dialErr, p2p.ErrAuthFailed) || !errors.Is(acceptErr, p2p.ErrAuthFailed) {
		t.Fatalf("wrong secret: dial=%v accept=%v", dialErr, acceptErr)
	}
}

func checkSAS(t *testing.T, a, b *p2p.Session) {
	t.Helper()
	if len(a.SAS()) != 6 || len(b.SAS()) != 6 {
		t.Fatalf("SAS length: %q/%q", a.SAS(), b.SAS())
	}
	if a.SAS() != b.SAS() {
		t.Fatalf("SAS mismatch: %q/%q", a.SAS(), b.SAS())
	}
	for _, r := range a.SAS() {
		if r < '0' || r > '9' {
			t.Fatalf("SAS is not numeric: %q", a.SAS())
		}
	}
}

type fixedSignaler struct {
	offer p2p.Offer
	path  bool
}

func (s fixedSignaler) Exchange(context.Context, p2p.Offer) (p2p.Offer, error) { return s.offer, nil }
func (s fixedSignaler) Ready(context.Context) error                            { return nil }
func (s fixedSignaler) WaitReady(context.Context) error                        { return nil }
func (s fixedSignaler) Path(context.Context, bool) (bool, error)               { return s.path, nil }

func TestConfigValidation(t *testing.T) {
	transport := p2p.NewICEQUIC()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := transport.Dial(ctx, p2p.Config{}); !errors.Is(err, p2p.ErrNoSignal) {
		t.Fatalf("no signaler: %v", err)
	}
	if _, err := transport.Accept(ctx, p2p.Config{RoomID: testRoomID, Signal: fixedSignaler{}}); !errors.Is(err, p2p.ErrNoSecret) {
		t.Fatalf("no secret: %v", err)
	}
	_, err := transport.Dial(ctx, p2p.Config{
		RoomID: testRoomID,
		Signal: fixedSignaler{offer: p2p.Offer{Transport: "not-ice-quic"}},
		Secret: []byte("secret"),
	})
	if !errors.Is(err, p2p.ErrBadTransport) {
		t.Fatalf("bad transport: %v", err)
	}
}

func TestNegotiate(t *testing.T) {
	if name, ok := p2p.Negotiate([]string{"ice-quic"}, []string{"ice-quic"}); !ok || name != "ice-quic" {
		t.Fatalf("negotiate = %q/%v", name, ok)
	}
	if name, ok := p2p.Negotiate([]string{"ice-quic", "libp2p-dcutr"}, []string{"libp2p-dcutr", "ice-quic"}); !ok || name != "ice-quic" {
		t.Fatalf("priority = %q/%v", name, ok)
	}
	if _, ok := p2p.Negotiate([]string{"ice-quic"}, []string{"libp2p-dcutr"}); ok {
		t.Fatal("negotiated an unknown transport")
	}
	if _, ok := p2p.Negotiate(nil, []string{"ice-quic"}); ok {
		t.Fatal("negotiated an empty local list")
	}
}
