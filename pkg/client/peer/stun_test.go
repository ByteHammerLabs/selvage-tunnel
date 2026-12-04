package peer

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

// TestParsedSTUNURIGathersSRFLX proves that a STUN URI produced by parseSTUN
// is usable by the production ICE agent. The real-kernel lab exposed a missing
// srflx candidate; this test isolates the URI/agent wiring from Docker NAT.
func TestParsedSTUNURIGathersSRFLX(t *testing.T) {
	testParsedSTUNURIGathersSRFLX(t, "127.0.0.1")
}

func TestParsedSTUNHostnameURIGathersSRFLX(t *testing.T) {
	testParsedSTUNURIGathersSRFLX(t, "localhost")
}

func testParsedSTUNURIGathersSRFLX(t *testing.T, host string) {
	packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("stun socket: %v", err)
	}
	port := packetConn.LocalAddr().(*net.UDPAddr).Port
	server, err := turn.NewServer(turn.ServerConfig{
		AuthHandler: func(attributes *turn.RequestAttributes) (string, []byte, bool) {
			if attributes.Username == "user" {
				return attributes.Username, turn.GenerateAuthKey(attributes.Username, attributes.Realm, "pass"), true
			}
			return "", nil, false
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: packetConn,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
				Address:      "0.0.0.0",
			},
		}},
		Realm:         "pion.ly",
		LoggerFactory: logging.NewDefaultLoggerFactory(),
	})
	if err != nil {
		_ = packetConn.Close()
		t.Fatalf("stun server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })

	urls, err := parseSTUN([]string{fmt.Sprintf("stun:%s:%d", host, port)})
	if err != nil {
		t.Fatalf("parseSTUN: %v", err)
	}
	if len(urls) != 1 || urls[0].Host != host || urls[0].Port != port {
		t.Fatalf("parsed URI = %+v", urls)
	}

	agent, err := ice.NewAgentWithOptions(
		ice.WithUrls(urls),
		ice.WithNetworkTypes([]ice.NetworkType{ice.NetworkTypeUDP4}),
		ice.WithMulticastDNSMode(ice.MulticastDNSModeDisabled),
	)
	if err != nil {
		t.Fatalf("ice agent: %v", err)
	}
	t.Cleanup(func() { _ = agent.Close() })

	var mu sync.Mutex
	srflx := false
	if err := agent.OnCandidate(func(candidate ice.Candidate) {
		if candidate == nil {
			return
		}
		if candidate.Type() == ice.CandidateTypeServerReflexive {
			mu.Lock()
			srflx = true
			mu.Unlock()
		}
	}); err != nil {
		t.Fatalf("on candidate: %v", err)
	}
	if err := agent.GatherCandidates(); err != nil {
		t.Fatalf("gather: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		state, err := agent.GetGatheringState()
		if err != nil {
			t.Fatalf("gathering state: %v", err)
		}
		if state == ice.GatheringStateComplete {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("gathering did not complete")
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if !srflx {
		t.Fatal("parsed STUN URI produced no server-reflexive candidate")
	}
}
