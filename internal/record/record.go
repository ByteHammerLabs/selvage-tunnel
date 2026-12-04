package record

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// StoredTunnel 是 Durable Object 的记录形状。字段顺序即 JSON 键序，与上游 serde 声明序逐字对齐。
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

// UnmarshalJSON 对齐上游 serde：version / id / hostname / state / tokenHash /
// createdAt 都是必填字段，缺失或 null 报错；可选字段保留 null/缺省语义。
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

// Renewal 是并行签发中的续期记录。
type Renewal struct {
	CertificateID string `json:"certificateID"`
	StartedAt     string `json:"startedAt"`
}

// UnmarshalJSON 对齐上游 `Renewal`：两个字段都不是 Option / default，
// 缺失或 null 都必须报错；未知字段仍按 serde 默认忽略。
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

// TunnelView 是 API 返回的 tunnel 摘要。
type TunnelView struct {
	ID            string               `json:"id"`
	Hostname      string               `json:"hostname"`
	State         protocol.TunnelState `json:"state"`
	CertificateID *string              `json:"certificateID,omitempty"`
}

// IsDeleted 报告记录是否带删除标记。
func (t *StoredTunnel) IsDeleted() bool {
	return t.DeletedAt != nil
}

// ReadyExpiry 返回就绪证书的到期时间。
func (t *StoredTunnel) ReadyExpiry() (string, bool) {
	if t.Certificate == nil || t.Certificate.State.Type != protocol.CertificateReady {
		return "", false
	}
	return t.Certificate.State.Expiry, true
}

// CertificateReady 报告当前证书是否已签发就绪。
func (t *StoredTunnel) CertificateReady() bool {
	_, ready := t.ReadyExpiry()
	return ready
}

// Identifiers 返回证书覆盖的名称；缺省时回落到 hostname。
func (t *StoredTunnel) Identifiers() []string {
	if t.CertificateIdentifiers == nil {
		return []string{t.Hostname}
	}
	return append([]string{}, (*t.CertificateIdentifiers)...)
}

type storedTunnelJSON StoredTunnel

type tunnelViewJSON TunnelView

// MarshalJSON 关闭 HTML 转义，对齐 serde_json 的字节形状。
func (t StoredTunnel) MarshalJSON() ([]byte, error) {
	return marshalNoHTML(storedTunnelJSON(t))
}

// MarshalJSON 关闭 HTML 转义，对齐 serde_json 的字节形状。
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
