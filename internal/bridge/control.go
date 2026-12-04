// Package bridge implements a bridge WebSocket session: attach, heartbeat, and
// connection data.
//
// Boundaries: the session state machine and backpressure live in this package; the
// registry, budgets, and accounting live in internal/service; frame encoding lives in
// internal/websocket; wire constants and the data-frame format live in pkg/protocol.
package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// ServerControlKind is the variant tag for ServerControl.
type ServerControlKind uint8

// Variant tags for the seven ServerControl variants; the server does not use Drain.
const (
	// ControlAttached marks a successful attach.
	ControlAttached ServerControlKind = iota
	// ControlAttachError marks a rejected attach.
	ControlAttachError
	// ControlOpen marks a new visitor connection.
	ControlOpen
	// ControlPing is a server heartbeat.
	ControlPing
	// ControlPong answers a client ping.
	ControlPong
	// ControlEnd marks a visitor half-close.
	ControlEnd
	// ControlReset marks a reset visitor connection.
	ControlReset
)

// kindName returns the wire value of the type field using snake_case names.
func (kind ServerControlKind) kindName() (string, bool) {
	switch kind {
	case ControlAttached:
		return "attached", true
	case ControlAttachError:
		return "attach_error", true
	case ControlOpen:
		return "open", true
	case ControlPing:
		return "ping", true
	case ControlPong:
		return "pong", true
	case ControlEnd:
		return "end", true
	case ControlReset:
		return "reset", true
	}
	return "", false
}

// ServerControl is a server-to-client control message. Each variant writes only its
// own fields; Kind selects the field set and fields follow declaration order.
type ServerControl struct {
	Kind          ServerControlKind
	Session       string
	Routes        []string
	HeartbeatMS   uint64
	IdleTimeoutMS uint64
	Code          string
	Conn          uint32
	Peer          string
	SNI           string
	ALPN          string
	// TimeSent carries ping milliseconds and the client's original value echoed by pong.
	TimeSent json.RawMessage
}

// PingTime encodes milliseconds as the ping time_sent number.
func PingTime(ms uint64) json.RawMessage {
	return json.RawMessage(strconv.FormatUint(ms, 10))
}

// MarshalJSON writes exactly the field set for the variant, with type as the tag.
func (control ServerControl) MarshalJSON() ([]byte, error) {
	name, ok := control.Kind.kindName()
	if !ok {
		return nil, &UnknownControlError{Kind: control.Kind}
	}
	var out bytes.Buffer
	out.WriteString(`{"type":`)
	write := func(key string, value any) error {
		data, err := protocol.MarshalNoHTML(value)
		if err != nil {
			return err
		}
		out.WriteString(`,"`)
		out.WriteString(key)
		out.WriteString(`":`)
		out.Write(data)
		return nil
	}
	typeData, err := json.Marshal(name)
	if err != nil {
		return nil, err
	}
	out.Write(typeData)
	switch control.Kind {
	case ControlAttached:
		for _, field := range []struct {
			key   string
			value any
		}{
			{"session", control.Session},
			{"routes", control.Routes},
			{"heartbeat_ms", control.HeartbeatMS},
			{"idle_timeout_ms", control.IdleTimeoutMS},
		} {
			if err := write(field.key, field.value); err != nil {
				return nil, err
			}
		}
	case ControlAttachError:
		if err := write("code", control.Code); err != nil {
			return nil, err
		}
	case ControlOpen:
		for _, field := range []struct {
			key   string
			value any
		}{
			{"conn", control.Conn},
			{"peer", control.Peer},
			{"sni", control.SNI},
			{"alpn", control.ALPN},
		} {
			if err := write(field.key, field.value); err != nil {
				return nil, err
			}
		}
	case ControlPing, ControlPong:
		if err := write("time_sent", control.TimeSent); err != nil {
			return nil, err
		}
	case ControlEnd:
		if err := write("conn", control.Conn); err != nil {
			return nil, err
		}
	case ControlReset:
		for _, field := range []struct {
			key   string
			value any
		}{
			{"conn", control.Conn},
			{"code", control.Code},
		} {
			if err := write(field.key, field.value); err != nil {
				return nil, err
			}
		}
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}

// UnknownControlError reports an undefined ServerControlKind.
type UnknownControlError struct {
	Kind ServerControlKind
}

// Error implements error.
func (e *UnknownControlError) Error() string {
	return "unknown server control kind " + strconv.Itoa(int(e.Kind))
}

// ControlMessage wraps a control message in a text frame.
func (control ServerControl) ControlMessage() service.Outbound {
	data, _ := protocol.MarshalNoHTML(control)
	return service.Outbound{Kind: service.OutboundText, Text: string(data)}
}

// DataFrame wraps visitor data in a binary frame (4-byte big-endian connection ID
// plus payload).
func DataFrame(conn uint32, payload []byte) service.Outbound {
	return service.Outbound{Kind: service.OutboundBinary, Binary: protocol.EncodeDataFrame(conn, payload)}
}

// DataMessage is like DataFrame but holds the visitor's budget until the frame is written.
func DataMessage(conn uint32, payload []byte, held *service.Held) service.Outbound {
	return service.Outbound{
		Kind:   service.OutboundData,
		Binary: protocol.EncodeDataFrame(conn, payload),
		Held:   held,
	}
}

// decodeControl parses a text frame into a control message. Numbers use json.Number
// so integer-only checks reject values such as `1.0`, and time_sent can be echoed
// verbatim.
func decodeControl(text string) (map[string]any, bool) {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, false
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, false
	}
	if _, ok := object["type"].(string); !ok {
		return nil, false
	}
	return object, true
}

// asUint32 accepts only integer literals and checks the u32 range.
func asUint32(value any) (uint32, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	parsed, err := strconv.ParseUint(number.String(), 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(parsed), true
}

// asUint64 accepts only integer literals.
func asUint64(value any) (uint64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	parsed, err := strconv.ParseUint(number.String(), 10, 64)
	if err != nil {
		return 0, false
	}
	return parsed, true
}

// handleControl processes control messages after attachment.
func handleControl(svc *service.Service, id string, bridge *service.Bridge, control map[string]any) {
	kind, _ := control["type"].(string)
	switch kind {
	case "ping":
		number, ok := control["time_sent"].(json.Number)
		if !ok {
			return
		}
		send(bridge, ServerControl{Kind: ControlPong, TimeSent: json.RawMessage(number.String())}.ControlMessage())
		svc.ReportActive(id, bridge)
	case "end", "reset":
		conn, ok := asUint32(control["conn"])
		if !ok {
			return
		}
		channel := bridge.TakeChannel(conn)
		if channel == nil {
			return
		}
		if kind == "reset" {
			channel.Finish.Finish(service.OutcomeReset, true)
			return
		}
		channel.Finish.Finish(service.OutcomeClosed, false)
		channel.Inbound.Send(service.Inbound{Kind: service.InboundEnd})
	}
}
