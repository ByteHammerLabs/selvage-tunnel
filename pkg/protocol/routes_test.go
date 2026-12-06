package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestRouteRejectsDuplicateKeys verifies that a duplicate target or proxy_protocol key
// is an error rather than last-value-wins.
func TestRouteRejectsDuplicateKeys(t *testing.T) {
	for _, input := range []string{
		`{"target":"a.example:443","target":"b.example:443"}`,
		`{"target":"a.example:443","proxy_protocol":"v1","proxy_protocol":"v2"}`,
	} {
		var route Route
		err := json.Unmarshal([]byte(input), &route)
		if err == nil || !strings.Contains(err.Error(), "duplicate field") {
			t.Errorf("Unmarshal(%s) = %v, want a duplicate-field error", input, err)
		}
	}
	var route Route
	if err := json.Unmarshal([]byte(`{"target":"a.example:443","proxy_protocol":"v2"}`), &route); err != nil {
		t.Fatalf("valid route rejected: %v", err)
	}
	if route.Target != "a.example:443" || route.ProxyProtocol == nil || *route.ProxyProtocol != ProxyV2 {
		t.Fatalf("route = %+v", route)
	}
}

// Verifies the single-quoted wording of validation errors.
func TestValidateMessagesMatchUpstream(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		route  Route
		expect string
	}{
		{"route name", Route{Target: "host:443"}, "invalid route name 'A'"},
		{"target", Route{Target: "not-a-target"}, "invalid target 'not-a-target' for route 'api': use host:port"},
		{"proxy protocol", Route{Target: "host:443", ProxyProtocol: &[]ProxyProtocol{"v3"}[0]}, "invalid proxy protocol 'v3' for route 'api': use v1 or v2"},
	} {
		err := testCase.route.Validate(map[bool]string{true: "A", false: "api"}[testCase.name == "route name"])
		if err == nil || err.Error() != testCase.expect {
			t.Errorf("%s: Validate = %v, want %q", testCase.name, err, testCase.expect)
		}
	}
}

// TestRouteMarshalDoesNotEscapeHTML verifies that a route target containing
// <, >, or & is emitted literally rather than HTML-escaped.
func TestRouteMarshalDoesNotEscapeHTML(t *testing.T) {
	for _, route := range []Route{
		{Target: "host<>&:443"},
		{Target: "host<>&:443", ProxyProtocol: &[]ProxyProtocol{ProxyV2}[0]},
	} {
		encoded, err := route.MarshalJSON()
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		if !strings.Contains(string(encoded), "<>&") || strings.Contains(string(encoded), "\\u003") {
			t.Fatalf("Marshal(%+v) = %s, want unescaped <>&", route, encoded)
		}
	}
}
