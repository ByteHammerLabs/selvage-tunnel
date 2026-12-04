package protocol

import (
	"encoding/json"
	"testing"
)

// TestParseTargetAcceptsRustPlusPort 对齐 upstream names.rs 的 u16::from_str：
// Rust 接受 "+1"（以及 "+01"），Go 的 strconv.ParseUint 不接受。
func TestParseTargetAcceptsRustPlusPort(t *testing.T) {
	for _, testCase := range []struct {
		target string
		host   string
		port   uint16
		ok     bool
	}{
		{"127.0.0.1:+3000", "127.0.0.1", 3000, true},
		{"127.0.0.1:+03000", "127.0.0.1", 3000, true},
		{"[::1]:+4000", "::1", 4000, true},
		{"127.0.0.1:0", "", 0, false},
		{"127.0.0.1:+", "", 0, false},
		{"127.0.0.1:++1", "", 0, false},
		{"127.0.0.1:+65536", "", 0, false},
	} {
		host, port, ok := ParseTarget(testCase.target)
		if ok != testCase.ok || host != testCase.host || port != testCase.port {
			t.Errorf("ParseTarget(%q) = (%q, %d, %v), want (%q, %d, %v)",
				testCase.target, host, port, ok, testCase.host, testCase.port, testCase.ok)
		}
	}
}

// TestRetryDelayAcceptsRustPlusRetryAfter 对齐 upstream api.rs 的 u64::from_str。
func TestRetryDelayAcceptsRustPlusRetryAfter(t *testing.T) {
	minimum, maximum := RetryDelayMS(0, "+2")
	if minimum != 2000 || maximum != 2000 {
		t.Fatalf("RetryDelayMS(+2) = (%d, %d), want (2000, 2000)", minimum, maximum)
	}
	minimum, maximum = RetryDelayMS(0, "+")
	if minimum != RetryBaseMS/2 || maximum != RetryBaseMS {
		t.Fatalf("RetryDelayMS(+) = (%d, %d), want (%d, %d)", minimum, maximum, RetryBaseMS/2, RetryBaseMS)
	}
}

// TestAPIRequiredFieldsMatchSerde 锁定 API 类型的 serde 必填字段行为。
func TestAPIRequiredFieldsMatchSerde(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		json  string
		parse func([]byte) error
	}{
		{"tunnel missing id", `{"hostname":"h","state":"online"}`, func(data []byte) error {
			var value TunnelInfo
			return json.Unmarshal(data, &value)
		}},
		{"tunnel missing state", `{"id":"t","hostname":"h"}`, func(data []byte) error {
			var value TunnelInfo
			return json.Unmarshal(data, &value)
		}},
		{"tunnel null state", `{"id":"t","hostname":"h","state":null}`, func(data []byte) error {
			var value TunnelInfo
			return json.Unmarshal(data, &value)
		}},
		{"create missing token", `{"tunnel":{"id":"t","hostname":"h","state":"online"}}`, func(data []byte) error {
			var value CreateTunnelResponse
			return json.Unmarshal(data, &value)
		}},
		{"certificate missing state", `{"id":"c"}`, func(data []byte) error {
			var value CertificateInfo
			return json.Unmarshal(data, &value)
		}},
		{"bind missing csr", `{}`, func(data []byte) error {
			var value BindCertificateRequest
			return json.Unmarshal(data, &value)
		}},
		{"api error missing tag", `{"message":"x"}`, func(data []byte) error {
			var value APIError
			return json.Unmarshal(data, &value)
		}},
		{"api error null message", `{"_tag":"X","message":null}`, func(data []byte) error {
			var value APIError
			return json.Unmarshal(data, &value)
		}},
	} {
		if err := testCase.parse([]byte(testCase.json)); err == nil {
			t.Errorf("%s: accepted invalid JSON %s", testCase.name, testCase.json)
		}
	}

	var tunnel TunnelInfo
	if err := json.Unmarshal([]byte(`{"id":"t","hostname":"h","state":"online","certificateId":null,"extra":1}`), &tunnel); err != nil {
		t.Fatalf("valid tunnel rejected: %v", err)
	}
	if tunnel.ID != "t" || tunnel.State != TunnelOnline || tunnel.CertificateID != nil {
		t.Fatalf("tunnel = %+v", tunnel)
	}
	var apiError APIError
	if err := json.Unmarshal([]byte(`{"_tag":"NotFound"}`), &apiError); err != nil {
		t.Fatalf("API error without message rejected: %v", err)
	}
	if apiError.Tag != "NotFound" || apiError.Message != "" {
		t.Fatalf("api error = %+v", apiError)
	}
}

// TestBridgeRequiredFieldsMatchSerde 锁定 attach/client 与 server 控制消息的 null 行为。
func TestBridgeRequiredFieldsMatchSerde(t *testing.T) {
	for _, input := range []string{
		`{"type":"attach","token":"t","transport":"ws","routes":[],"client":{"version":"v"}}`,
		`{"type":"attach","token":"t","transport":"ws","routes":[],"client":{"version":"v","max_conns":null}}`,
		`{"type":"attach","token":"t","transport":"ws","routes":[],"client":null}`,
		`{"type":"attach","token":null,"transport":"ws","routes":[],"client":{"version":"v","max_conns":1}}`,
	} {
		var message ClientMessage
		if err := json.Unmarshal([]byte(input), &message); err == nil {
			t.Errorf("ClientMessage accepted invalid JSON %s", input)
		}
	}
	for _, input := range []string{
		`{"type":"attached","session":"s","routes":null,"heartbeat_ms":1,"idle_timeout_ms":2}`,
		`{"type":"attached","session":"s","routes":[],"heartbeat_ms":null,"idle_timeout_ms":2}`,
		`{"type":"open","conn":1,"peer":null,"sni":"s","alpn":""}`,
	} {
		if _, err := DecodeServerMessage(input); err == nil {
			t.Errorf("DecodeServerMessage accepted invalid JSON %s", input)
		}
	}
}

// TestMarshalNoHTMLKeepsHTMLAndLineSeparators 锁定 marshalOrdered 的 serde 字节形状：
// `<>&` 与 U+2028/U+2029 都不转义。
func TestMarshalNoHTMLKeepsHTMLAndLineSeparators(t *testing.T) {
	encoded, err := MarshalNoHTML(map[string]string{"value": "<>&\u2028\u2029"})
	if err != nil {
		t.Fatalf("MarshalNoHTML: %v", err)
	}
	want := "{\"value\":\"<>&\u2028\u2029\"}"
	if string(encoded) != want {
		t.Fatalf("MarshalNoHTML = %q, want %q", encoded, want)
	}
}

// TestControlEncodeMatchesSerdeFieldOrder 锁定控制消息的字段序：type 在前，其后按
// 上游 enum 变体声明顺序，而不是 Go map 的字典序。
func TestControlEncodeMatchesSerdeFieldOrder(t *testing.T) {
	attach := ClientMessage{
		Type: "attach", Token: "t", Transport: TransportWS,
		Routes: []string{"api"}, Client: ClientInfo{Version: "v", MaxConns: 2},
	}
	encoded, err := attach.MarshalJSON()
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	want := `{"type":"attach","token":"t","transport":"ws","routes":["api"],"client":{"version":"v","max_conns":2}}`
	if string(encoded) != want {
		t.Fatalf("attach = %s, want %s", encoded, want)
	}
	reset := ServerMessage{Type: "reset", Conn: 7, Code: "client_io_error"}
	encoded, err = reset.MarshalJSON()
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	want = `{"type":"reset","conn":7,"code":"client_io_error"}`
	if string(encoded) != want {
		t.Fatalf("reset = %s, want %s", encoded, want)
	}
}
