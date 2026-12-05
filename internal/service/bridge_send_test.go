package service

import (
	"testing"
	"time"
)

// TestSendReleasesHeldWhenBridgeCloses covers the Go equivalent of Tokio's
// send error + Held drop: a blocked sender must stop when the bridge closes,
// and both the blocked message and queued messages must return their budgets.
func TestSendReleasesHeldWhenBridgeCloses(t *testing.T) {
	channelBudget := NewBudget(4)
	bridgeBudget := NewBudget(4)
	globalBudget := NewBudget(4)
	bridge := &Bridge{
		Tx:       make(chan Outbound, 1),
		txOpen:   true,
		sendDone: make(chan struct{}),
		Done:     make(chan struct{}),
	}

	first, ok := NewHeld(channelBudget, bridgeBudget, globalBudget, 1, nil)
	if !ok {
		t.Fatal("reserving the first budget")
	}
	if !bridge.Send(Outbound{Kind: OutboundData, Held: first}) {
		t.Fatal("the first send was rejected")
	}

	second, ok := NewHeld(channelBudget, bridgeBudget, globalBudget, 1, nil)
	if !ok {
		t.Fatal("reserving the second budget")
	}
	sent := make(chan bool, 1)
	go func() { sent <- bridge.Send(Outbound{Kind: OutboundData, Held: second}) }()

	time.Sleep(10 * time.Millisecond)
	bridge.CloseTx()

	select {
	case accepted := <-sent:
		if accepted {
			t.Fatal("a send blocked on a closing bridge reported success")
		}
	case <-time.After(time.Second):
		t.Fatal("Send did not return after CloseTx")
	}
	if used := globalBudget.Used(); used != 0 {
		t.Fatalf("global budget used = %d after CloseTx, want 0", used)
	}
	if used := channelBudget.Used(); used != 0 {
		t.Fatalf("channel budget used = %d after CloseTx, want 0", used)
	}
	if used := bridgeBudget.Used(); used != 0 {
		t.Fatalf("bridge budget used = %d after CloseTx, want 0", used)
	}
}
