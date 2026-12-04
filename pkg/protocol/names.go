package protocol

import (
	"strconv"
	"strings"
)

// RootRoute is the route name for the tunnel hostname itself.
const RootRoute = "@"

// asciiLower folds A-Z to lowercase and leaves non-ASCII bytes unchanged.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// isLabel validates a DNS label: lowercase letters or digits, optionally with '-' in the middle, at most 63 bytes.
func isLabel(value string) bool {
	if value == "" || len(value) > 63 {
		return false
	}
	last := len(value) - 1
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' && i > 0 && i < last:
		default:
			return false
		}
	}
	return true
}

// IsValidRoute validates a route name ("@" or a valid label).
func IsValidRoute(value string) bool {
	return value == RootRoute || isLabel(value)
}

// IsValidProfile validates a profile name ("@" is not allowed).
func IsValidProfile(value string) bool {
	return isLabel(value)
}

// RouteForSNI extracts a route name from TLS SNI; a mismatch or invalid name returns ok=false.
func RouteForSNI(sni, hostname string) (string, bool) {
	sni = asciiLower(sni)
	hostname = asciiLower(hostname)
	if sni == hostname {
		return RootRoute, true
	}
	if !strings.HasSuffix(sni, hostname) {
		return "", false
	}
	label := strings.TrimSuffix(sni, hostname)
	if !strings.HasSuffix(label, ".") {
		return "", false
	}
	label = strings.TrimSuffix(label, ".")
	if !isLabel(label) {
		return "", false
	}
	return label, true
}

// ParseTarget validates a host:port target and returns its parts (the port must be non-zero).
func ParseTarget(value string) (string, uint16, bool) {
	i := strings.LastIndexByte(value, ':')
	if i < 0 {
		return "", 0, false
	}
	host, portText := value[:i], value[i+1:]
	// The parser accepts one leading '+'; strconv.ParseUint does not.
	portText = strings.TrimPrefix(portText, "+")
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return "", 0, false
	}
	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") {
			return "", 0, false
		}
		host = host[1 : len(host)-1]
	}
	if invalidHost(host) {
		return "", 0, false
	}
	return host, uint16(port), true
}

func invalidHost(host string) bool {
	if host == "" {
		return true
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':' || c == '_' {
			continue
		}
		return true
	}
	return false
}
