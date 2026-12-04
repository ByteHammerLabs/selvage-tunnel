package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// API 常量，逐项对齐上游 protocol api.rs。
const (
	RetryBaseMS   = 250
	RetryMaxMS    = 8_000
	Retries       = 6
	RetryMaxShift = 16
)

// Repeat 描述失败请求可以安全重发的程度。
type Repeat uint8

const (
	// RepeatIdempotent：重发一次与发两次效果相同（读、绑定同一 CSR）。
	RepeatIdempotent Repeat = iota
	// RepeatOnce：仅在请求不可能已到达 API 时才重发（创建、删除 tunnel）。
	RepeatOnce
)

// TunnelState 是 tunnel 的在线状态。
type TunnelState string

const (
	TunnelOffline TunnelState = "offline"
	TunnelOnline  TunnelState = "online"
)

// UnmarshalJSON 对齐上游 `#[serde(rename_all = "lowercase")] enum TunnelState`：
// 只接受 offline / online，未知值或非字符串报错。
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

// UnmarshalJSON 对齐 serde 的必填字段规则：id / hostname / state 缺失或为 null
// 必须报错；certificateId 可省略或为 null。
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
	if value, ok := raw["certificateId"]; ok && !bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		var decoded string
		if err := json.Unmarshal(value, &decoded); err != nil {
			return fmt.Errorf("invalid field %q: %w", "certificateId", err)
		}
		certificateID = &decoded
	}
	t.ID, t.Hostname, t.State, t.CertificateID = id, hostname, state, certificateID
	return nil
}

// TunnelInfo 是 API 返回的 tunnel 摘要。
type TunnelInfo struct {
	ID            string      `json:"id"`
	Hostname      string      `json:"hostname"`
	State         TunnelState `json:"state"`
	CertificateID *string     `json:"certificateId,omitempty"`
}

// UnmarshalJSON 要求 tunnel 与 token 都存在。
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

// CreateTunnelResponse 是创建 tunnel 的响应。
type CreateTunnelResponse struct {
	Tunnel TunnelInfo `json:"tunnel"`
	Token  string     `json:"token"`
}

// UnmarshalJSON 要求 csr 存在且为字符串。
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

// BindCertificateRequest 是绑定证书的请求。
type BindCertificateRequest struct {
	CSR string `json:"csr"`
}

// 证书签发状态的内部标签值。
const (
	CertificateChallenge = "challenge"
	CertificateIssuing   = "issuing"
	CertificateReady     = "ready"
	CertificateFailed    = "failed"
)

// CertificateState 是证书签发状态（上游 #[serde(tag = "type")] enum）。
// 不同变体携带不同字段，不能用字符串常量代替，否则 wire 形状不一致。
type CertificateState struct {
	Type        string
	Token       string
	Key         string
	Certificate string
	Chain       string
	Expiry      string
	Reason      string
}

// MarshalJSON 按变体输出精确字段集合，键序与上游 serde 的声明序一致（tag 先于 payload）。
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

// MarshalNoHTML 按 encoding/json 的语义编码，但关闭默认的 HTML 转义；
// serde_json 不会把 <、>、& 改写成 \u003c 等，wire 文本必须用它。
func MarshalNoHTML(value any) ([]byte, error) {
	return marshalOrdered(value)
}

// marshalOrdered 按结构体字段序输出，并关闭 encoding/json 默认的 HTML 转义，
// 以对齐 serde_json 的字节形状。
func marshalOrdered(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	encoded := bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
	// encoding/json 还会把 U+2028/U+2029 转义；serde_json 原样输出。
	encoded = bytes.ReplaceAll(encoded, []byte(`\u2028`), []byte("\u2028"))
	return bytes.ReplaceAll(encoded, []byte(`\u2029`), []byte("\u2029")), nil
}

// UnmarshalJSON 按变体读取字段。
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

// UnmarshalJSON 要求 id 与 state 都存在。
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

// CertificateInfo 是 API 返回的证书状态。
type CertificateInfo struct {
	ID    string           `json:"id"`
	State CertificateState `json:"state"`
}

// UnmarshalJSON 要求 _tag 存在；message 可省略（默认为空），但显式 null 报错。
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

// APIError 是 HTTP API 的错误体。
type APIError struct {
	Tag     string `json:"_tag"`
	Message string `json:"message"`
}

// RetryableStatus 判断某个状态码是否值得重试。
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

// RetryDelayMS 返回重试前的等待区间（毫秒），对齐上游 retry_delay_ms。
// Retry-After（秒）优先，上限 RetryMaxMS；否则指数退避，随机区间为 [delay/2, delay]。
func RetryDelayMS(attempt uint32, retryAfter string) (uint64, uint64) {
	if retryAfter != "" {
		// Rust 的 u64::from_str 接受一个前导 '+'；strconv.ParseUint 不接受。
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

// CloudflareReason 返回 Cloudflare 52x 状态码的含义。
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

// StatusMessage 为没有 API error body 的响应生成错误信息。
// 非 ASCII 文本按字符（而非字节）截断到 200。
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
