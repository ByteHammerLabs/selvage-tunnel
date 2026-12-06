package record

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// StoredTunnel is the record shape stored in the Durable Object. Field order is the JSON key order.
type StoredTunnel struct {
	Version                uint32                    `json:"version"`
	ID                     string                    `json:"id"`
	Hostname               string                    `json:"hostname"`
	State                  protocol.TunnelState      `json:"state"`
	CertificateID          *string                   `json:"certificateID,omitempty"`
	TokenHash              string                    `json:"tokenHash"`
	CreatedAt              string                    `json:"createdAt"`
	DeletedAt              *string                   `json:"deletedAt,omitempty"`
	Certificate            *protocol.CertificateInfo `json:"certificate,omitempty"`
	CertificateCSR         *string                   `json:"certificateCsr,omitempty"`
	CertificateIdentifiers *[]string                 `json:"certificateIdentifiers,omitempty"`
	CertificateStartedAt   *string                   `json:"certificateStartedAt,omitempty"`
	LastConnectedAt        *string                   `json:"lastConnectedAt,omitempty"`
	Renewal                *Renewal                  `json:"renewal,omitempty"`
}

// UnmarshalJSON requires version, id, hostname, state, tokenHash, and createdAt;
// missing or null values are errors, while optional fields keep null/absent semantics.
func (t *StoredTunnel) UnmarshalJSON(data []byte) error {
	var wire struct {
		Version                *uint32                   `json:"version"`
		ID                     *string                   `json:"id"`
		Hostname               *string                   `json:"hostname"`
		State                  *protocol.TunnelState     `json:"state"`
		CertificateID          *string                   `json:"certificateID"`
		TokenHash              *string                   `json:"tokenHash"`
		CreatedAt              *string                   `json:"createdAt"`
		DeletedAt              *string                   `json:"deletedAt"`
		Certificate            *protocol.CertificateInfo `json:"certificate"`
		CertificateCSR         *string                   `json:"certificateCsr"`
		CertificateIdentifiers *[]string                 `json:"certificateIdentifiers"`
		CertificateStartedAt   *string                   `json:"certificateStartedAt"`
		LastConnectedAt        *string                   `json:"lastConnectedAt"`
		Renewal                *Renewal                  `json:"renewal"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if wire.Version == nil {
		return fmt.Errorf("missing field %q", "version")
	}
	if wire.ID == nil {
		return fmt.Errorf("missing field %q", "id")
	}
	if wire.Hostname == nil {
		return fmt.Errorf("missing field %q", "hostname")
	}
	if wire.State == nil {
		return fmt.Errorf("missing field %q", "state")
	}
	if wire.TokenHash == nil {
		return fmt.Errorf("missing field %q", "tokenHash")
	}
	if wire.CreatedAt == nil {
		return fmt.Errorf("missing field %q", "createdAt")
	}
	t.Version = *wire.Version
	t.ID = *wire.ID
	t.Hostname = *wire.Hostname
	t.State = *wire.State
	t.CertificateID = wire.CertificateID
	t.TokenHash = *wire.TokenHash
	t.CreatedAt = *wire.CreatedAt
	t.DeletedAt = wire.DeletedAt
	t.Certificate = wire.Certificate
	t.CertificateCSR = wire.CertificateCSR
	t.CertificateIdentifiers = wire.CertificateIdentifiers
	t.CertificateStartedAt = wire.CertificateStartedAt
	t.LastConnectedAt = wire.LastConnectedAt
	t.Renewal = wire.Renewal
	return nil
}

// Renewal is a renewal record for parallel issuance.
type Renewal struct {
	CertificateID string `json:"certificateID"`
	StartedAt     string `json:"startedAt"`
}

// UnmarshalJSON treats both fields as required: missing or null values are
// errors; unknown fields are ignored.
func (r *Renewal) UnmarshalJSON(data []byte) error {
	var raw struct {
		CertificateID *string `json:"certificateID"`
		StartedAt     *string `json:"startedAt"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw.CertificateID == nil {
		return fmt.Errorf("missing field %q", "certificateID")
	}
	if raw.StartedAt == nil {
		return fmt.Errorf("missing field %q", "startedAt")
	}
	r.CertificateID = *raw.CertificateID
	r.StartedAt = *raw.StartedAt
	return nil
}

// TunnelView is the tunnel summary returned by the API.
type TunnelView struct {
	ID            string               `json:"id"`
	Hostname      string               `json:"hostname"`
	State         protocol.TunnelState `json:"state"`
	CertificateID *string              `json:"certificateID,omitempty"`
}

// IsDeleted reports whether the record carries a deletion marker.
func (t *StoredTunnel) IsDeleted() bool {
	return t.DeletedAt != nil
}

// ReadyExpiry returns the expiry of the ready certificate.
func (t *StoredTunnel) ReadyExpiry() (string, bool) {
	if t.Certificate == nil || t.Certificate.State.Type != protocol.CertificateReady {
		return "", false
	}
	return t.Certificate.State.Expiry, true
}

// CertificateReady reports whether the current certificate is issued and unexpired.
func (t *StoredTunnel) CertificateReady() bool {
	return t.CertificateReadyAt(uint64(time.Now().UnixMilli()))
}

// CertificateReadyAt is CertificateReady with an injectable clock for tests.
func (t *StoredTunnel) CertificateReadyAt(now uint64) bool {
	expiryText, ready := t.ReadyExpiry()
	if !ready {
		return false
	}
	expiry, ok := clock.ParseISO(expiryText)
	if !ok {
		return false
	}
	return expiry > now
}

// Identifiers returns the names covered by the certificate, falling back to hostname when absent.
func (t *StoredTunnel) Identifiers() []string {
	if t.CertificateIdentifiers == nil {
		return []string{t.Hostname}
	}
	return append([]string{}, (*t.CertificateIdentifiers)...)
}

type storedTunnelJSON StoredTunnel

type tunnelViewJSON TunnelView

// MarshalJSON disables HTML escaping to match the serialized byte shape.
func (t StoredTunnel) MarshalJSON() ([]byte, error) {
	return marshalNoHTML(storedTunnelJSON(t))
}

// MarshalJSON disables HTML escaping to match the serialized byte shape.
func (v TunnelView) MarshalJSON() ([]byte, error) {
	return marshalNoHTML(tunnelViewJSON(v))
}

func marshalNoHTML(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}
