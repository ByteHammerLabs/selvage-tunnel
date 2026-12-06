package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Retry constants for API requests.
const (
	RetryBaseMS   = 250
	RetryMaxMS    = 8_000
	Retries       = 6
	RetryMaxShift = 16
)

// Repeat describes how safely a failed request can be resent.
type Repeat uint8

const (
	// RepeatIdempotent: sending twice has the same effect as sending once (reads and binding the same CSR).
	RepeatIdempotent Repeat = iota
	// RepeatOnce: resend only when the request cannot have reached the API (creating or deleting a tunnel).
	RepeatOnce
)

// TunnelState is a tunnel's online state.
type TunnelState string

const (
	TunnelOffline TunnelState = "offline"
	TunnelOnline  TunnelState = "online"
)

// UnmarshalJSON accepts only offline and online; unknown values and non-string inputs are errors.
func (s *TunnelState) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	switch TunnelState(value) {
	case TunnelOffline:
		*s = TunnelOffline
	case TunnelOnline:
		*s = TunnelOnline
	default:
		return fmt.Errorf("unknown tunnel state %q", value)
	}
	return nil
}

// UnmarshalJSON enforces required fields: id, hostname, and state must be present
// and non-null; certificateID (Go server / worker contract) or certificateId
// (upstream v1) may be omitted or null. certificateID wins when both exist.
func (t *TunnelInfo) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var id, hostname string
	if err := requireField(raw, "id", &id); err != nil {
		return err
	}
	if err := requireField(raw, "hostname", &hostname); err != nil {
		return err
	}
	var state TunnelState
	if err := requireField(raw, "state", &state); err != nil {
		return err
	}
	var certificateID *string
	for _, key := range []string{"certificateID", "certificateId"} {
		value, ok := raw[key]
		if !ok {
			continue
		}
		if !bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			var decoded string
			if err := json.Unmarshal(value, &decoded); err != nil {
				return fmt.Errorf("invalid field %q: %w", key, err)
			}
			certificateID = &decoded
		}
		break
	}
	t.ID, t.Hostname, t.State, t.CertificateID = id, hostname, state, certificateID
	return nil
}

// TunnelInfo is the tunnel summary returned by the API.
type TunnelInfo struct {
	ID            string      `json:"id"`
	Hostname      string      `json:"hostname"`
	State         TunnelState `json:"state"`
	CertificateID *string     `json:"certificateId,omitempty"`
}

// UnmarshalJSON requires both tunnel and token.
func (c *CreateTunnelResponse) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var tunnel TunnelInfo
	if err := requireField(raw, "tunnel", &tunnel); err != nil {
		return err
	}
	var token string
	if err := requireField(raw, "token", &token); err != nil {
		return err
	}
	c.Tunnel, c.Token = tunnel, token
	return nil
}

// CreateTunnelResponse is the response to creating a tunnel.
type CreateTunnelResponse struct {
	Tunnel TunnelInfo `json:"tunnel"`
	Token  string     `json:"token"`
}

// UnmarshalJSON requires csr to be present and a string.
func (b *BindCertificateRequest) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if err := requireField(raw, "csr", &b.CSR); err != nil {
		return err
	}
	return nil
}

// BindCertificateRequest is a request to bind a certificate.
type BindCertificateRequest struct {
	CSR string `json:"csr"`
}

// Internal tag values for certificate issuance states.
const (
	CertificateChallenge = "challenge"
	CertificateIssuing   = "issuing"
	CertificateReady     = "ready"
	CertificateFailed    = "failed"
)

// CertificateState is a certificate issuance state.
// Each variant carries different fields, so string constants alone cannot represent it without changing the wire shape.
type CertificateState struct {
	Type        string
	Token       string
	Key         string
	Certificate string
	Chain       string
	Expiry      string
	Reason      string
}

// MarshalJSON emits the exact field set for each variant, with the tag before the payload in wire order.
func (s CertificateState) MarshalJSON() ([]byte, error) {
	switch s.Type {
	case CertificateChallenge:
		return marshalOrdered(struct {
			Type  string `json:"type"`
			Token string `json:"token"`
			Key   string `json:"key"`
		}{s.Type, s.Token, s.Key})
	case CertificateIssuing:
		return marshalOrdered(struct {
			Type string `json:"type"`
		}{s.Type})
	case CertificateReady:
		return marshalOrdered(struct {
			Type        string `json:"type"`
			Certificate string `json:"certificate"`
			Chain       string `json:"chain"`
			Expiry      string `json:"expiry"`
		}{s.Type, s.Certificate, s.Chain, s.Expiry})
	case CertificateFailed:
		return marshalOrdered(struct {
			Type   string `json:"type"`
			Reason string `json:"reason"`
		}{s.Type, s.Reason})
	default:
		return nil, fmt.Errorf("unknown certificate state %q", s.Type)
	}
}

// MarshalNoHTML encodes like encoding/json but disables the default HTML escaping;
// <, >, and & must appear literally in wire text.
func MarshalNoHTML(value any) ([]byte, error) {
	return marshalOrdered(value)
}

// marshalOrdered emits struct fields in declaration order and disables encoding/json's
// default HTML escaping so the bytes match the wire format.
func marshalOrdered(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	encoded := bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
	// encoding/json also escapes U+2028/U+2029; the wire format keeps them literal.
	encoded = bytes.ReplaceAll(encoded, []byte(`\u2028`), []byte("\u2028"))
	return bytes.ReplaceAll(encoded, []byte(`\u2029`), []byte("\u2029")), nil
}

// UnmarshalJSON reads fields for the variant.
func (s *CertificateState) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	typ, err := decodeType(raw)
	if err != nil {
		return err
	}
	s.Type = typ
	switch typ {
	case CertificateChallenge:
		if err := requireField(raw, "token", &s.Token); err != nil {
			return err
		}
		if err := requireField(raw, "key", &s.Key); err != nil {
			return err
		}
	case CertificateIssuing:
	case CertificateReady:
		if err := requireField(raw, "certificate", &s.Certificate); err != nil {
			return err
		}
		if err := requireField(raw, "chain", &s.Chain); err != nil {
			return err
		}
		if err := requireField(raw, "expiry", &s.Expiry); err != nil {
			return err
		}
	case CertificateFailed:
		if err := requireField(raw, "reason", &s.Reason); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown certificate state %q", typ)
	}
	return nil
}

// UnmarshalJSON requires id and state.
func (c *CertificateInfo) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if err := requireField(raw, "id", &c.ID); err != nil {
		return err
	}
	if err := requireField(raw, "state", &c.State); err != nil {
		return err
	}
	return nil
}

// CertificateInfo is the certificate status returned by the API.
type CertificateInfo struct {
	ID    string           `json:"id"`
	State CertificateState `json:"state"`
}

// UnmarshalJSON requires _tag; message may be omitted (defaulting to empty), but an explicit null is an error.
func (e *APIError) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if err := requireField(raw, "_tag", &e.Tag); err != nil {
		return err
	}
	if value, ok := raw["message"]; ok {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("invalid field %q: null", "message")
		}
		if err := json.Unmarshal(value, &e.Message); err != nil {
			return fmt.Errorf("invalid field %q: %w", "message", err)
		}
	}
	return nil
}

// APIError is an HTTP API error body.
type APIError struct {
	Tag     string `json:"_tag"`
	Message string `json:"message"`
}

// RetryableStatus reports whether a status code is worth retrying.
func RetryableStatus(status uint16, repeat Repeat) bool {
	switch repeat {
	case RepeatIdempotent:
		return status == 429 || (status >= 500 && status <= 599)
	case RepeatOnce:
		switch status {
		case 429, 503, 521, 522, 523, 525:
			return true
		default:
			return false
		}
	default:
		return false
	}
}

// RetryDelayMS returns the wait range before a retry, in milliseconds.
// Retry-After (seconds) takes priority, capped at RetryMaxMS; otherwise exponential backoff yields a random range of [delay/2, delay].
func RetryDelayMS(attempt uint32, retryAfter string) (uint64, uint64) {
	if retryAfter != "" {
		// The parser accepts one leading '+'; strconv.ParseUint does not.
		seconds, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(retryAfter), "+"), 10, 64)
		if err == nil {
			var delay uint64
			if seconds > ^uint64(0)/1000 {
				delay = RetryMaxMS
			} else {
				delay = seconds * 1000
				if delay > RetryMaxMS {
					delay = RetryMaxMS
				}
			}
			return delay, delay
		}
	}
	shift := attempt
	if shift > RetryMaxShift {
		shift = RetryMaxShift
	}
	delay := uint64(RetryBaseMS) << shift
	if delay > RetryMaxMS {
		delay = RetryMaxMS
	}
	return delay / 2, delay
}

// CloudflareReason returns the meaning of a Cloudflare 52x status code.
func CloudflareReason(status uint16) (string, bool) {
	switch status {
	case 520:
		return "the server returned an unknown error", true
	case 521:
		return "the server refused the connection", true
	case 522:
		return "the connection to the server timed out", true
	case 523:
		return "the server is unreachable", true
	case 524:
		return "the server did not answer in time", true
	case 525:
		return "the SSL handshake with the server failed", true
	case 526:
		return "the server's certificate is invalid", true
	case 527:
		return "the connection to the server failed", true
	default:
		return "", false
	}
}

// StatusMessage builds an error message for responses without an API error body.
// Non-ASCII text is truncated to 200 characters, not bytes.
func StatusMessage(status uint16, body string) string {
	if reason, ok := CloudflareReason(status); ok {
		return fmt.Sprintf("Cloudflare %d: %s", status, reason)
	}
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return fmt.Sprintf("HTTP %d", status)
	}
	runes := []rune(trimmed)
	if len(runes) > 200 {
		runes = runes[:200]
	}
	return string(runes)
}
