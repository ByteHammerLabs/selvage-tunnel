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
	if allowedSignalSubprotocol(wire.P2PSubprotocol, p2p.VersionV2, wire) {
		t.Fatal("v2 accepted the v1 signaling subprotocol")
	}
	if !allowedSignalSubprotocol(wire.P2PSubprotocolV3, p2p.VersionV3, wire) {
		t.Fatal("v3 signaling subprotocol was rejected")
	}
	if allowedSignalSubprotocol(wire.P2PSubprotocolV2, p2p.VersionV3, wire) {
		t.Fatal("v3 accepted the v2 signaling subprotocol")
	}
	if allowedSignalSubprotocol(wire.P2PLegacySubprotocol, p2p.VersionV2, wire) {
		t.Fatal("v2 accepted the legacy signaling subprotocol")
	}
	if !allowedSignalSubprotocol(wire.P2PSubprotocol, p2p.VersionV1, wire) {
		t.Fatal("v1 rejected its own signaling subprotocol")
	}
	if !allowedSignalSubprotocol(wire.P2PLegacySubprotocol, p2p.VersionV1, wire) {
		t.Fatal("v1 rejected the legacy signaling subprotocol")
	}
	if !allowedRelaySubprotocol(wire.P2PRelaySubprotocolV2, p2p.VersionV2, wire) {
		t.Fatal("v2 relay subprotocol was rejected")
	}
	if allowedRelaySubprotocol(wire.P2PRelaySubprotocol, p2p.VersionV2, wire) {
		t.Fatal("v2 accepted the v1 relay subprotocol")
	}
	if !allowedRelaySubprotocol(wire.P2PRelaySubprotocol, p2p.VersionV1, wire) {
		t.Fatal("v1 rejected its own relay subprotocol")
	}
	if !allowedRelaySubprotocol(wire.P2PRelaySubprotocolV3, p2p.VersionV3, wire) {
		t.Fatal("v3 relay subprotocol was rejected")
	}
	if allowedRelaySubprotocol(wire.P2PRelaySubprotocolV2, p2p.VersionV3, wire) {
		t.Fatal("v3 accepted the v2 relay subprotocol")
	}
}
