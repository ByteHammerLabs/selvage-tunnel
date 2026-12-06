package p2p

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

type relayOnlySignaler struct {
	exchanged atomic.Bool
}

func (s *relayOnlySignaler) Exchange(context.Context, Offer) (Offer, error) {
	s.exchanged.Store(true)
	return Offer{}, errors.New("direct exchange must not run in relay-only mode")
}
func (s *relayOnlySignaler) Ready(context.Context) error     { return nil }
func (s *relayOnlySignaler) WaitReady(context.Context) error { return nil }
func (s *relayOnlySignaler) Path(context.Context, bool) (bool, error) {
	return false, nil
}

func TestRelayOnlySkipsICEAndSTUN(t *testing.T) {
	relayA, relayB := net.Pipe()
	brand := protocol.DefaultBrand()
	cfg := Config{
		Secret:        []byte("test-secret"),
		RoomID:        "00000000000000000000000000",
		Version:       VersionV2,
		ALPN:          brand.Protocol.P2PALPNV2,
		SASDomain:     brand.Protocol.P2PSASDomainV2,
		DirectBudget:  time.Second,
		DisableDirect: true,
	}
	cfgA, cfgB := cfg, cfg
	cfgA.Signal = &relayOnlySignaler{}
	cfgB.Signal = &relayOnlySignaler{}
	cfgA.Relay = func(context.Context) (net.Conn, error) { return relayA, nil }
	cfgB.Relay = func(context.Context) (net.Conn, error) { return relayB, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var a, b *Session
	var aErr, bErr error
	done := make(chan struct{}, 2)
	go func() {
		a, aErr = NewICEQUIC().Dial(ctx, cfgA)
		done <- struct{}{}
	}()
	go func() {
		b, bErr = NewICEQUIC().Accept(ctx, cfgB)
		done <- struct{}{}
	}()
	<-done
	<-done
	if aErr != nil || bErr != nil {
		t.Fatalf("relay-only session: dial=%v accept=%v", aErr, bErr)
	}
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	if a.Direct() || b.Direct() {
		t.Fatalf("relay-only session used direct: %v/%v", a.Direct(), b.Direct())
	}
	if cfgA.Signal.(*relayOnlySignaler).exchanged.Load() || cfgB.Signal.(*relayOnlySignaler).exchanged.Load() {
		t.Fatal("relay-only mode attempted ICE candidate exchange")
	}
}
