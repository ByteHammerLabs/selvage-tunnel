package protocol

import (
	"encoding/json"
	"testing"
)

// Verifies that a port accepts one leading '+'.
// Values such as "+1" and "+01" are valid; strconv.ParseUint does not accept them by default.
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

// Verifies that Retry-After accepts one leading '+'.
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

// TestAPIRequiredFieldsMatchSerde verifies the required-field behavior of API types.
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

// TestBridgeRequiredFieldsMatchSerde verifies null handling for attach/client and server control messages.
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

// TestMarshalNoHTMLKeepsHTMLAndLineSeparators verifies the wire byte shape:
// <>& and U+2028/U+2029 are not escaped.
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

// TestControlEncodeMatchesSerdeFieldOrder verifies control message field order: type first, then fields in
// variant declaration order rather than Go map order.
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

func TestTunnelInfoAcceptsCertificateIDSpellings(t *testing.T) {
	cases := []struct {
		name string
		body string
		want *string
	}{
		{"server spelling", `{"id":"t","hostname":"h","state":"online","certificateID":"new"}`, ptr("new")},
		{"upstream spelling", `{"id":"t","hostname":"h","state":"online","certificateId":"old"}`, ptr("old")},
		{"server wins", `{"id":"t","hostname":"h","state":"online","certificateId":"old","certificateID":"new"}`, ptr("new")},
		{"server null wins", `{"id":"t","hostname":"h","state":"online","certificateId":"old","certificateID":null}`, nil},
		{"omitted", `{"id":"t","hostname":"h","state":"online"}`, nil},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var info TunnelInfo
			if err := json.Unmarshal([]byte(testCase.body), &info); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			switch {
			case testCase.want == nil && info.CertificateID != nil:
				t.Fatalf("certificate ID = %q, want nil", *info.CertificateID)
			case testCase.want != nil && (info.CertificateID == nil || *info.CertificateID != *testCase.want):
				t.Fatalf("certificate ID = %v, want %q", info.CertificateID, *testCase.want)
			}
		})
	}
}

func ptr(value string) *string { return &value }
