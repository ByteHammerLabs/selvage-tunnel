package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// ProxyProtocol 是写入 route target 之前的 PROXY protocol 版本。
type ProxyProtocol string

const (
	// ProxyV1 / ProxyV2 是仅有的两个合法值。
	ProxyV1 ProxyProtocol = "v1"
	ProxyV2 ProxyProtocol = "v2"
)

// ParseProxyProtocol 解析版本字符串（大小写敏感，对齐上游 ProxyProtocol::parse）。
func ParseProxyProtocol(value string) (ProxyProtocol, bool) {
	switch value {
	case "v1":
		return ProxyV1, true
	case "v2":
		return ProxyV2, true
	default:
		return "", false
	}
}

// String 返回 "v1" / "v2"。
func (p ProxyProtocol) String() string {
	return string(p)
}

// Route 描述一条路由的目标与可选项。
// 无选项时序列化为 "host:port" 字符串；有选项时序列化为带 target 的对象。
type Route struct {
	Target        string
	ProxyProtocol *ProxyProtocol
}

// NewRoute 构造一条无选项路由。
func NewRoute(target string) Route {
	return Route{Target: target}
}

// WithProxyProtocol 返回带 PROXY protocol 选项的副本。
func (r Route) WithProxyProtocol(p *ProxyProtocol) Route {
	r.ProxyProtocol = p
	return r
}

// HasOptions 报告是否带有可选项。
func (r Route) HasOptions() bool {
	return r.ProxyProtocol != nil
}

// Validate 校验路由名与目标，返回可直接展示给用户的错误信息。
func (r Route) Validate(name string) error {
	if !IsValidRoute(name) {
		return fmt.Errorf("invalid route name '%s'", name)
	}
	if _, _, ok := ParseTarget(r.Target); !ok {
		return fmt.Errorf("invalid target '%s' for route '%s': use host:port", r.Target, name)
	}
	return nil
}

// String 对齐上游 Display：目标后附带可选项说明。
func (r Route) String() string {
	if r.ProxyProtocol != nil {
		return fmt.Sprintf("%s (proxy protocol %s)", r.Target, r.ProxyProtocol.String())
	}
	return r.Target
}

// MarshalJSON 对齐上游 Serialize：无选项输出字符串，有选项输出对象。
func (r Route) MarshalJSON() ([]byte, error) {
	if !r.HasOptions() {
		return marshalOrdered(r.Target)
	}
	out := struct {
		Target        string `json:"target"`
		ProxyProtocol string `json:"proxy_protocol"`
	}{
		Target:        r.Target,
		ProxyProtocol: r.ProxyProtocol.String(),
	}
	return marshalOrdered(out)
}

// UnmarshalJSON 对齐上游 RouteVisitor：只接受 target 与 proxy_protocol，
// 未知字段、重复字段、缺失 target、非法版本一律报错。
func (r *Route) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("route must be a string or an object")
	}
	if trimmed[0] == '"' {
		var text string
		if err := json.Unmarshal(trimmed, &text); err != nil {
			return fmt.Errorf("route must be a string or an object: %w", err)
		}
		r.Target = text
		r.ProxyProtocol = nil
		return nil
	}
	if trimmed[0] != '{' {
		return fmt.Errorf("route must be a string or an object")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	if _, err := decoder.Token(); err != nil {
		return err
	}
	seen := make(map[string]bool, 2)
	var target string
	hasTarget := false
	var proxy *ProxyProtocol
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		key, ok := token.(string)
		if !ok {
			return fmt.Errorf("route object key must be a string")
		}
		if seen[key] {
			return fmt.Errorf("duplicate field %q", key)
		}
		seen[key] = true
		switch key {
		case "target":
			var value *string
			if err := decoder.Decode(&value); err != nil || value == nil {
				return fmt.Errorf("invalid field %q", key)
			}
			target = *value
			hasTarget = true
		case "proxy_protocol":
			var value *string
			if err := decoder.Decode(&value); err != nil || value == nil {
				return fmt.Errorf("invalid field %q", key)
			}
			parsed, ok := ParseProxyProtocol(*value)
			if !ok {
				return fmt.Errorf("invalid proxy_protocol %q: want \"v1\" or \"v2\"", *value)
			}
			proxy = &parsed
		default:
			return fmt.Errorf("unknown field %q", key)
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("unexpected trailing data")
	}
	if !hasTarget {
		return fmt.Errorf("missing field %q", "target")
	}
	r.Target = target
	r.ProxyProtocol = proxy
	return nil
}
