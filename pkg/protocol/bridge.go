package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
)

// Wire constants for the bridge protocol.
// The bridge subprotocol name comes from Brand.Protocol.BridgeSubprotocol.
const (
	HeartbeatMS           = 15_000
	IdleTimeoutMS         = 45_000
	ConnectTimeoutMS      = 10_000
	ReconnectBackoffMinMS = 250
	ReconnectBackoffMaxMS = 30_000
	MaxPayloadSize        = 32 * 1024
	ConnIDSize            = 4
)

// ConnID identifies one multiplexed connection on the bridge (big-endian u32).
type ConnID = uint32

// Transport is the transport declared in attach; v1 supports only ws.
type Transport string

// TransportWS is the only valid transport value in v1.
const TransportWS Transport = "ws"

// ClientInfo declares client capabilities in an attach message.
type ClientInfo struct {
	Version  string `json:"version"`
	MaxConns uint32 `json:"max_conns"`
}

// UnmarshalJSON requires version and max_conns to be present.
func (c *ClientInfo) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if err := requireField(raw, "version", &c.Version); err != nil {
		return err
	}
	if err := requireField(raw, "max_conns", &c.MaxConns); err != nil {
		return err
	}
	return nil
}

// Control-plane error codes.
const (
	CodeBadToken              = "bad_token"
	CodeCertNotReady          = "cert_not_ready"
	CodeUnknownRoute          = "unknown_route"
	CodeTooManyConnections    = "too_many_connections"
	CodeUpstreamConnectFailed = "upstream_connect_failed"
	CodeUpstreamIOError       = "upstream_io_error"
)

// IsFatalAttachError reports whether an attach error cannot be retried.
func IsFatalAttachError(code string) bool {
	return code == CodeBadToken || code == CodeCertNotReady
}

// ClientMessage is a client-to-server control message (internally tagged by type).
type ClientMessage struct {
	Type      string
	Token     string
	Transport Transport
	Routes    []string
	Client    ClientInfo
	TimeSent  uint64
	Conn      ConnID
	Code      string
}

// MarshalJSON emits the exact field set and wire field order for each message type.
func (m ClientMessage) MarshalJSON() ([]byte, error) {
	switch m.Type {
	case "attach":
		return marshalOrdered(struct {
			Type      string     `json:"type"`
			Token     string     `json:"token"`
			Transport Transport  `json:"transport"`
			Routes    []string   `json:"routes"`
			Client    ClientInfo `json:"client"`
		}{m.Type, m.Token, m.Transport, m.Routes, m.Client})
	case "ping", "pong":
		return marshalOrdered(struct {
			Type     string `json:"type"`
			TimeSent uint64 `json:"time_sent"`
		}{m.Type, m.TimeSent})
	case "end":
		return marshalOrdered(struct {
			Type string `json:"type"`
			Conn ConnID `json:"conn"`
		}{m.Type, m.Conn})
	case "reset":
		return marshalOrdered(struct {
			Type string `json:"type"`
			Conn ConnID `json:"conn"`
			Code string `json:"code"`
		}{m.Type, m.Conn, m.Code})
	default:
		return nil, fmt.Errorf("unknown client message type %q", m.Type)
	}
}

// UnmarshalJSON strictly validates the required fields for each variant and rejects unknown types.
func (m *ClientMessage) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	typ, err := decodeType(raw)
	if err != nil {
		return err
	}
	m.Type = typ
	switch typ {
	case "attach":
		if err := requireField(raw, "token", &m.Token); err != nil {
			return err
		}
		if err := requireField(raw, "transport", &m.Transport); err != nil {
			return err
		}
		if m.Transport != TransportWS {
			return fmt.Errorf("unknown transport %q", m.Transport)
		}
		if err := requireField(raw, "routes", &m.Routes); err != nil {
			return err
		}
		if err := requireField(raw, "client", &m.Client); err != nil {
			return err
		}
	case "ping", "pong":
		if err := requireField(raw, "time_sent", &m.TimeSent); err != nil {
			return err
		}
	case "end":
		if err := requireField(raw, "conn", &m.Conn); err != nil {
			return err
		}
	case "reset":
		if err := requireField(raw, "conn", &m.Conn); err != nil {
			return err
		}
		if err := requireField(raw, "code", &m.Code); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown client message type %q", typ)
	}
	return nil
}

// ServerMessage is a server-to-client control message.
type ServerMessage struct {
	Type          string
	Session       string
	Routes        []string
	HeartbeatMS   uint64
	IdleTimeoutMS uint64
	Code          string
	Conn          ConnID
	Peer          string
	SNI           string
	ALPN          string
	TimeSent      uint64
	Reason        string
}

// serverTypes lists the server message types this version understands; other types are ignored as required by the protocol.
var serverTypes = map[string]struct{}{
	"attached":     {},
	"attach_error": {},
	"open":         {},
	"ping":         {},
	"pong":         {},
	"drain":        {},
	"end":          {},
	"reset":        {},
}

// MarshalJSON emits the exact field set and wire field order for each message type.
func (m ServerMessage) MarshalJSON() ([]byte, error) {
	switch m.Type {
	case "attached":
		return marshalOrdered(struct {
			Type          string   `json:"type"`
			Session       string   `json:"session"`
			Routes        []string `json:"routes"`
			HeartbeatMS   uint64   `json:"heartbeat_ms"`
			IdleTimeoutMS uint64   `json:"idle_timeout_ms"`
		}{m.Type, m.Session, m.Routes, m.HeartbeatMS, m.IdleTimeoutMS})
	case "attach_error":
		return marshalOrdered(struct {
			Type string `json:"type"`
			Code string `json:"code"`
		}{m.Type, m.Code})
	case "open":
		return marshalOrdered(struct {
			Type string `json:"type"`
			Conn ConnID `json:"conn"`
			Peer string `json:"peer"`
			SNI  string `json:"sni"`
			ALPN string `json:"alpn"`
		}{m.Type, m.Conn, m.Peer, m.SNI, m.ALPN})
	case "ping", "pong":
		return marshalOrdered(struct {
			Type     string `json:"type"`
			TimeSent uint64 `json:"time_sent"`
		}{m.Type, m.TimeSent})
	case "drain":
		return marshalOrdered(struct {
			Type   string `json:"type"`
			Reason string `json:"reason"`
		}{m.Type, m.Reason})
	case "end":
		return marshalOrdered(struct {
			Type string `json:"type"`
			Conn ConnID `json:"conn"`
		}{m.Type, m.Conn})
	case "reset":
		return marshalOrdered(struct {
			Type string `json:"type"`
			Conn ConnID `json:"conn"`
			Code string `json:"code"`
		}{m.Type, m.Conn, m.Code})
	default:
		return nil, fmt.Errorf("unknown server message type %q", m.Type)
	}
}

// DecodeServerMessage decodes a server control message:
//   - an unknown but valid type (string) returns (nil, nil) for the caller to ignore;
//   - missing fields, wrong field types, or out-of-range numbers return an error.
func DecodeServerMessage(text string) (*ServerMessage, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &raw); err != nil {
		return nil, err
	}
	typ, err := decodeType(raw)
	if err != nil {
		return nil, err
	}
	if _, known := serverTypes[typ]; !known {
		return nil, nil
	}
	m := &ServerMessage{Type: typ}
	switch typ {
	case "attached":
		if err := requireField(raw, "session", &m.Session); err != nil {
			return nil, err
		}
		if err := requireField(raw, "routes", &m.Routes); err != nil {
			return nil, err
		}
		if err := requireField(raw, "heartbeat_ms", &m.HeartbeatMS); err != nil {
			return nil, err
		}
		if err := requireField(raw, "idle_timeout_ms", &m.IdleTimeoutMS); err != nil {
			return nil, err
		}
	case "attach_error":
		if err := requireField(raw, "code", &m.Code); err != nil {
			return nil, err
		}
	case "open":
		if err := requireField(raw, "conn", &m.Conn); err != nil {
			return nil, err
		}
		if err := requireField(raw, "peer", &m.Peer); err != nil {
			return nil, err
		}
		if err := requireField(raw, "sni", &m.SNI); err != nil {
			return nil, err
		}
		if err := requireField(raw, "alpn", &m.ALPN); err != nil {
			return nil, err
		}
	case "ping", "pong":
		if err := requireField(raw, "time_sent", &m.TimeSent); err != nil {
			return nil, err
		}
	case "drain":
		if err := requireField(raw, "reason", &m.Reason); err != nil {
			return nil, err
		}
	case "end":
		if err := requireField(raw, "conn", &m.Conn); err != nil {
			return nil, err
		}
	case "reset":
		if err := requireField(raw, "conn", &m.Conn); err != nil {
			return nil, err
		}
		if err := requireField(raw, "code", &m.Code); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// EncodeDataFrame builds a data frame with a 4-byte big-endian connID followed by the payload.
func EncodeDataFrame(conn ConnID, payload []byte) []byte {
	frame := make([]byte, ConnIDSize+len(payload))
	binary.BigEndian.PutUint32(frame[:ConnIDSize], conn)
	copy(frame[ConnIDSize:], payload)
	return frame
}

// DecodeDataFrame parses a data frame; frames shorter than 4 bytes return ok=false.
func DecodeDataFrame(frame []byte) (ConnID, []byte, bool) {
	if len(frame) < ConnIDSize {
		return 0, nil, false
	}
	return binary.BigEndian.Uint32(frame[:ConnIDSize]), frame[ConnIDSize:], true
}

func decodeType(raw map[string]json.RawMessage) (string, error) {
	value, ok := raw["type"]
	if !ok {
		return "", fmt.Errorf("missing field %q", "type")
	}
	var typ string
	if err := json.Unmarshal(value, &typ); err != nil {
		return "", fmt.Errorf("invalid field %q: %w", "type", err)
	}
	return typ, nil
}

func requireField(raw map[string]json.RawMessage, key string, dst any) error {
	value, ok := raw[key]
	if !ok {
		return fmt.Errorf("missing field %q", key)
	}
	// A required field set to null is a type error; encoding/json silently leaves
	// zero values for types such as string and slices, so reject null explicitly.
	if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		return fmt.Errorf("invalid field %q: null", key)
	}
	if err := json.Unmarshal(value, dst); err != nil {
		return fmt.Errorf("invalid field %q: %w", key, err)
	}
	return nil
}
