package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
)

// Wire 常量，逐项对齐上游 protocol bridge.rs。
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

// ConnID 是 bridge 上一条多路复用连接的标识（大端 u32）。
type ConnID = uint32

// Transport 是 attach 时声明的传输方式，v1 只有 ws。
type Transport string

// TransportWS 是 v1 唯一合法的 transport 值。
const TransportWS Transport = "ws"

// ClientInfo 是 attach 消息里携带的客户端能力声明。
type ClientInfo struct {
	Version  string `json:"version"`
	MaxConns uint32 `json:"max_conns"`
}

// UnmarshalJSON 要求 version 与 max_conns 都存在；对齐 serde 的必填字段。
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

// 控制面错误码，对齐上游 protocol::bridge::codes。
const (
	CodeBadToken              = "bad_token"
	CodeCertNotReady          = "cert_not_ready"
	CodeUnknownRoute          = "unknown_route"
	CodeTooManyConnections    = "too_many_connections"
	CodeUpstreamConnectFailed = "upstream_connect_failed"
	CodeUpstreamIOError       = "upstream_io_error"
)

// IsFatalAttachError 判断 attach 错误是否不可重试。
func IsFatalAttachError(code string) bool {
	return code == CodeBadToken || code == CodeCertNotReady
}

// ClientMessage 是 client -> server 的控制消息（Rust 侧内部标签 enum）。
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

// MarshalJSON 按消息类型输出精确的字段集合与 serde 字段序。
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

// UnmarshalJSON 严格校验每个变体的必需字段，未知类型直接报错。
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

// ServerMessage 是 server -> client 的控制消息。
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

// serverTypes 是本版本认识的服务端消息类型；其余类型按协议要求忽略。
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

// MarshalJSON 按消息类型输出精确的字段集合与 serde 字段序。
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

// DecodeServerMessage 对齐上游 ServerMessage::decode：
//   - 未知但合法的 type（字符串）返回 (nil, nil)，由调用方忽略；
//   - 缺字段 / 字段类型错误 / 数值越界返回 error。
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

// EncodeDataFrame 生成 4 字节大端 connID + payload 的数据帧。
func EncodeDataFrame(conn ConnID, payload []byte) []byte {
	frame := make([]byte, ConnIDSize+len(payload))
	binary.BigEndian.PutUint32(frame[:ConnIDSize], conn)
	copy(frame[ConnIDSize:], payload)
	return frame
}

// DecodeDataFrame 解析数据帧；短于 4 字节返回 ok=false。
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
	// serde 对必填字段收到 null 会报类型错误；encoding/json 对 string/slice
	// 等类型的 null 会静默留零值，因此显式拒绝。
	if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		return fmt.Errorf("invalid field %q: null", key)
	}
	if err := json.Unmarshal(value, dst); err != nil {
		return fmt.Errorf("invalid field %q: %w", key, err)
	}
	return nil
}
