package peer

import (
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/p2p"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

func TestSubprotocolDowngradeIsRejected(t *testing.T) {
	wire := protocol.DefaultBrand().Protocol
	if !allowedSignalSubprotocol(wire.P2PSubprotocolV2, p2p.VersionV2, wire) {
		t.Fatal("v2 signaling subprotocol was rejected")
	}
	if allowedSignalSubprotocol(wire.P2PSubprotocolV3, p2p.VersionV2, wire) {
		t.Fatal("v2 accepted the v3 signaling subprotocol")
	}
	if !allowedSignalSubprotocol(wire.P2PSubprotocolV3, p2p.VersionV3, wire) {
		t.Fatal("v3 signaling subprotocol was rejected")
	}
	if allowedSignalSubprotocol(wire.P2PSubprotocolV2, p2p.VersionV3, wire) {
		t.Fatal("v3 accepted the v2 signaling subprotocol")
	}
	if !allowedRelaySubprotocol(wire.P2PRelaySubprotocolV2, p2p.VersionV2, wire) {
		t.Fatal("v2 relay subprotocol was rejected")
	}
	if allowedRelaySubprotocol(wire.P2PRelaySubprotocolV3, p2p.VersionV2, wire) {
		t.Fatal("v2 accepted the v3 relay subprotocol")
	}
	if !allowedRelaySubprotocol(wire.P2PRelaySubprotocolV3, p2p.VersionV3, wire) {
		t.Fatal("v3 relay subprotocol was rejected")
	}
	if allowedRelaySubprotocol(wire.P2PRelaySubprotocolV2, p2p.VersionV3, wire) {
		t.Fatal("v3 accepted the v2 relay subprotocol")
	}
}
