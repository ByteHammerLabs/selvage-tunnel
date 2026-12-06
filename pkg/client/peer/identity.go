package peer

import (
	"path/filepath"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

// IdentityDir returns the per-client peer identity/trust directory.
func IdentityDir(apiClient *client.Client) string {
	return filepath.Join(apiClient.Storage().Root(), "p2p")
}

// LoadIdentity loads or creates the local persistent peer identity.
func LoadIdentity(apiClient *client.Client) (*peerproto.Identity, error) {
	return peerproto.LoadOrCreateIdentity(IdentityDir(apiClient))
}

// LoadTrust loads the local TOFU trust store.
func LoadTrust(apiClient *client.Client) (*peerproto.TrustStore, error) {
	return peerproto.LoadTrustStore(filepath.Join(IdentityDir(apiClient), "trust.json"))
}
