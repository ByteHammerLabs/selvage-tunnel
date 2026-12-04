// 实现一条桥接 WebSocket 会话：attach、心跳与连接数据。
//
// 边界：会话状态机与背压在本包；注册表、预算与记账在 internal/service；
// 帧编解码在 internal/websocket；wire 常量与数据帧格式在 pkg/protocol。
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

// ServerControlKind 是 ServerControl 的变体标签，对齐上游 ServerControl 枚举（D95）。
type ServerControlKind uint8

// 变体标签，对齐上游 ServerControl 的 7 个变体（服务端不用 Drain，见 §5.2）。
const (
	// ControlAttached 是 attach 成功。
	ControlAttached ServerControlKind = iota
	// ControlAttachError 是 attach 被拒。
	ControlAttachError
	// ControlOpen 是访客连接建立。
	ControlOpen
	// ControlPing 是服务端心跳。
	ControlPing
	// ControlPong 是对客户端 ping 的应答。
	ControlPong
	// ControlEnd 是访客半关闭。
	ControlEnd
	// ControlReset 是访客连接被重置。
	ControlReset
)

// kindName 返回线上 type 字段的取值，对齐 serde 的 rename_all = "snake_case"。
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

// ServerControl 是 server -> client 的控制消息，对齐上游 ServerControl。
// 上游按变体只写自己的字段，这里用 Kind 选择字段集合，字段顺序与上游声明顺序一致。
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
	// TimeSent 承载 ping 的毫秒数与 pong 回显的客户端原值。
	TimeSent json.RawMessage
}

// PingTime 把毫秒数编码成 ping 的 time_sent 数字。
func PingTime(ms uint64) json.RawMessage {
	return json.RawMessage(strconv.FormatUint(ms, 10))
}

// MarshalJSON 按变体输出精确的字段集合，对齐 serde 的 tag = "type"。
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

// UnknownControlError 报告一个未定义的 ServerControlKind。
type UnknownControlError struct {
	Kind ServerControlKind
}

// Error 实现 error。
func (e *UnknownControlError) Error() string {
	return "unknown server control kind " + strconv.Itoa(int(e.Kind))
}

// ControlMessage 把控制消息包成文本帧，对齐上游 ServerControl::message。
func (control ServerControl) ControlMessage() service.Outbound {
	data, _ := protocol.MarshalNoHTML(control)
	return service.Outbound{Kind: service.OutboundText, Text: string(data)}
}

// DataFrame 把访客数据包成二进制帧（4 字节 BE conn + payload），对齐上游 data_frame。
func DataFrame(conn uint32, payload []byte) service.Outbound {
	return service.Outbound{Kind: service.OutboundBinary, Binary: protocol.EncodeDataFrame(conn, payload)}
}

// DataMessage 同上，但占着访客的预算直到写完，对齐上游 data_message。
func DataMessage(conn uint32, payload []byte, held *service.Held) service.Outbound {
	return service.Outbound{
		Kind:   service.OutboundData,
		Binary: protocol.EncodeDataFrame(conn, payload),
		Held:   held,
	}
}

// decodeControl 把文本帧解析成控制消息，对齐上游的 serde_json::Value 检查：
// 数字用 json.Number 承载，才能像 serde 的 as_u64 一样拒绝 `1.0`，也才能原样回显 time_sent。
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

// asUint32 复刻 Value::as_u64().and_then(u32::try_from)：只认整数字面量。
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

// asUint64 复刻 Value::as_u64。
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

// handleControl 处理附着之后的控制消息，对齐上游 handle_control。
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
