package bridge

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
)

func testBridge() *service.Bridge {
	return &service.Bridge{
		InboundBudget:  service.NewBudget(BridgeBudget),
		OutboundBudget: service.NewBudget(OutboundBudget),
		Buffer:         service.NewBudget(OutboundBudget),
	}
}

// testChannel is a public connection with the given budget.
func testChannel(limit uint64) *service.ChannelHandle {
	return &service.ChannelHandle{
		Budget:   service.NewBudget(limit),
		BytesOut: &atomic.Uint64{},
	}
}

func TestHoldOutboundReleasesBudget(t *testing.T) {
	bridge := testBridge()
	held, ok := HoldOutbound(context.Background(), bridge, 8)
	if !ok {
		t.Fatal("holding outbound budget failed")
	}
	if available := bridge.OutboundBudget.Available(); available != OutboundBudget-8 {
		t.Fatalf("available %d want %d", available, OutboundBudget-8)
	}
	if available := bridge.Buffer.Available(); available != OutboundBudget-8 {
		t.Fatalf("buffer available %d want %d", available, OutboundBudget-8)
	}
	held.Release()
	if available := bridge.OutboundBudget.Available(); available != OutboundBudget {
		t.Fatalf("available after release %d want %d", available, OutboundBudget)
	}
	if available := bridge.Buffer.Available(); available != OutboundBudget {
		t.Fatalf("buffer available after release %d want %d", available, OutboundBudget)
	}
}

func TestHoldInboundWithinBudget(t *testing.T) {
	bridge := testBridge()
	channel := testChannel(16)
	held, ok := holdInbound(context.Background(), bridge, 1, channel, 4)
	if !ok {
		t.Fatal("holding inbound budget failed")
	}
	if channel.Budget.Available() != 12 {
		t.Fatalf("channel available %d want 12", channel.Budget.Available())
	}
	if bridge.InboundBudget.Available() != BridgeBudget-4 {
		t.Fatalf("bridge available %d want %d", bridge.InboundBudget.Available(), BridgeBudget-4)
	}
	if bridge.Buffer.Available() != OutboundBudget-4 {
		t.Fatalf("buffer available %d want %d", bridge.Buffer.Available(), OutboundBudget-4)
	}
	if drained := channel.DrainedAt.Load(); drained > Ticks() {
		t.Fatalf("drained_at %d is in the future", drained)
	}
	held.Release()
	if drained := channel.DrainedAt.Load(); drained > Ticks() {
		t.Fatalf("drained_at after release %d is in the future", drained)
	}
	if channel.Budget.Available() != 16 {
		t.Fatalf("channel available after release %d want 16", channel.Budget.Available())
	}
}

// When over budget the read side waits and continues as soon as the visitor takes
// data, without waiting for Stall.
func TestHoldInboundWaitsForVisitors(t *testing.T) {
	bridge := testBridge()
	channel := testChannel(4)
	first, ok := holdInbound(context.Background(), bridge, 1, channel, 4)
	if !ok {
		t.Fatal("holding the whole channel budget failed")
	}
	done := make(chan *service.Held)
	go func() {
		held, ok := holdInbound(context.Background(), bridge, 1, channel, 1)
		if !ok {
			close(done)
			return
		}
		done <- held
	}()
	time.Sleep(50 * time.Millisecond)
	first.Release()
	select {
	case held := <-done:
		if held == nil {
			t.Fatal("waiting hold failed after the visitor took the data")
		}
		if channel.Budget.Available() != 3 {
			t.Fatalf("channel available %d want 3", channel.Budget.Available())
		}
		held.Release()
	case <-time.After(Stall):
		t.Fatal("waiting hold did not resume after the budget was freed")
	}
}
