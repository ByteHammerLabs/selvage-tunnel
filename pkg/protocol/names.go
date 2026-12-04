package protocol

import (
	"strconv"
	"strings"
)

// RootRoute 是 tunnel 主机名本身对应的路由名。
const RootRoute = "@"

// asciiLower 对齐 Rust 的 to_ascii_lowercase：只折叠 A-Z，不处理非 ASCII。
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// isLabel 校验一个 DNS label：小写字母/数字，中部可含 '-'，长度 <= 63。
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

// IsValidRoute 校验路由名（"@" 或一个合法 label）。
func IsValidRoute(value string) bool {
	return value == RootRoute || isLabel(value)
}

// IsValidProfile 校验 profile 名（不允许 "@"）。
func IsValidProfile(value string) bool {
	return isLabel(value)
}

// RouteForSNI 从 TLS SNI 解析路由名；不匹配或非法返回 ok=false。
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

// ParseTarget 校验 host:port 目标并返回拆解结果（port 必须非 0）。
func ParseTarget(value string) (string, uint16, bool) {
	i := strings.LastIndexByte(value, ':')
	if i < 0 {
		return "", 0, false
	}
	host, portText := value[:i], value[i+1:]
	// Rust 的 u16::from_str 接受一个前导 '+'；strconv.ParseUint 不接受。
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
