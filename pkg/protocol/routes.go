package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// ProxyProtocol is the PROXY protocol version written before a route target.
type ProxyProtocol string

const (
	// ProxyV1 and ProxyV2 are the only valid values.
	ProxyV1 ProxyProtocol = "v1"
	ProxyV2 ProxyProtocol = "v2"
)

// ParseProxyProtocol parses a version string; matching is case-sensitive.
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

// String returns "v1" or "v2".
func (p ProxyProtocol) String() string {
	return string(p)
}

// Route describes a route target and its options.
// A route without options serializes as a "host:port" string; a route with options serializes as an object containing target.
type Route struct {
	Target        string
	ProxyProtocol *ProxyProtocol
}

// NewRoute constructs a route without options.
func NewRoute(target string) Route {
	return Route{Target: target}
}

// WithProxyProtocol returns a copy with the PROXY protocol option set.
func (r Route) WithProxyProtocol(p *ProxyProtocol) Route {
	r.ProxyProtocol = p
	return r
}

// HasOptions reports whether the route has options.
func (r Route) HasOptions() bool {
	return r.ProxyProtocol != nil
}

// Validate checks the route name and target and returns user-facing error messages.
func (r Route) Validate(name string) error {
	if !IsValidRoute(name) {
		return fmt.Errorf("invalid route name '%s'", name)
	}
	if _, _, ok := ParseTarget(r.Target); !ok {
		return fmt.Errorf("invalid target '%s' for route '%s': use host:port", r.Target, name)
	}
	if r.ProxyProtocol != nil {
		if _, ok := ParseProxyProtocol(r.ProxyProtocol.String()); !ok {
			return fmt.Errorf("invalid proxy protocol '%s' for route '%s': use v1 or v2", r.ProxyProtocol.String(), name)
		}
	}
	return nil
}

// String renders the target followed by any option description.
func (r Route) String() string {
	if r.ProxyProtocol != nil {
		return fmt.Sprintf("%s (proxy protocol %s)", r.Target, r.ProxyProtocol.String())
	}
	return r.Target
}

// MarshalJSON emits a string when there are no options and an object when options are present.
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

// UnmarshalJSON accepts only target and proxy_protocol; unknown fields,
// duplicate fields, a missing target, and invalid versions are errors.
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
