package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestRouteRejectsDuplicateKeys 对齐上游 `routes.rs:112-133` 的 `duplicate_field`：
// 同一个 `target` / `proxy_protocol` 键出现两次必须报错，而不是后值覆盖。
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

// TestValidateMessagesMatchUpstream 对齐上游 `routes.rs:42-53` 的单引号文案。
func TestValidateMessagesMatchUpstream(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		route  Route
		expect string
	}{
		{"route name", Route{Target: "host:443"}, "invalid route name 'A'"},
		{"target", Route{Target: "not-a-target"}, "invalid target 'not-a-target' for route 'api': use host:port"},
	} {
		err := testCase.route.Validate(map[bool]string{true: "A", false: "api"}[testCase.name == "route name"])
		if err == nil || err.Error() != testCase.expect {
			t.Errorf("%s: Validate = %v, want %q", testCase.name, err, testCase.expect)
		}
	}
}

// TestRouteMarshalDoesNotEscapeHTML 对齐 serde_json：Route 的 target 即使含有
// `<` / `>` / `&` 也原样输出，不能被 encoding/json 的默认 HTML 转义改写。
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
