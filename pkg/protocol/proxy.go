package protocol

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// PublicPort is the public port for visitor connections.
const PublicPort uint16 = 443

// V2Signature is the 12-byte signature of a PROXY protocol v2 header.
var V2Signature = [12]byte{'\r', '\n', '\r', '\n', 0, '\r', '\n', 'Q', 'U', 'I', 'T', '\n'}

const (
	v2Proxy          byte = 0x21
	v2Local          byte = 0x20
	v2TCP4           byte = 0x11
	v2TCP6           byte = 0x21
	v2Unspec         byte = 0x00
	pp2TypeAuthority byte = 0x02
	maxProxyPortLen       = 5
	maxSNILen             = 255
)

// ParsePeer parses the peer from an open frame: "ipv4:port", "[ipv6]:port", or a bare address (port 0).
// IPv4-mapped IPv6 addresses are normalized to IPv4.
func ParsePeer(peer string) (net.IP, uint16, bool) {
	if ip := net.ParseIP(peer); ip != nil {
		return normalizeIP(ip), 0, true
	}
	if strings.HasPrefix(peer, "[") {
		rest := peer[1:]
		idx := strings.Index(rest, "]:")
		if idx < 0 {
			return nil, 0, false
		}
		host := rest[:idx]
		// The host must be a valid IPv6 address (contain a colon); IPv4 literals are invalid here.
		if !strings.Contains(host, ":") {
			return nil, 0, false
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return nil, 0, false
		}
		port, ok := parseProxyPort(rest[idx+2:])
		if !ok {
			return nil, 0, false
		}
		return normalizeIP(ip), port, true
	}
	idx := strings.LastIndexByte(peer, ':')
	if idx < 0 {
		return nil, 0, false
	}
	ip := net.ParseIP(peer[:idx])
	if ip == nil || ip.To4() == nil {
		return nil, 0, false
	}
	port, ok := parseProxyPort(peer[idx+1:])
	if !ok {
		return nil, 0, false
	}
	return ip.To4(), port, true
}

func normalizeIP(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip.To16()
}

func parseProxyPort(value string) (uint16, bool) {
	if value == "" || len(value) > maxProxyPortLen {
		return 0, false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, false
		}
	}
	port, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return 0, false
	}
	return uint16(port), true
}

// ProxyHeader builds the PROXY protocol header written before the route target.
func ProxyHeader(version ProxyProtocol, peer, sni string) ([]byte, error) {
	ip, port, ok := ParsePeer(peer)
	switch version {
	case ProxyV1:
		return proxyV1Header(ip, port, ok), nil
	case ProxyV2:
		return proxyV2Header(ip, port, ok, sni), nil
	default:
		return nil, fmt.Errorf("unknown proxy protocol version %q", version)
	}
}

func proxyV1Header(ip net.IP, port uint16, ok bool) []byte {
	if !ok {
		return []byte("PROXY UNKNOWN\r\n")
	}
	if v4 := ip.To4(); v4 != nil {
		return []byte(fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\n",
			v4.String(), net.IPv4zero.String(), port, PublicPort))
	}
	return []byte(fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n",
		ip.String(), net.IPv6zero.String(), port, PublicPort))
}

func proxyV2Header(ip net.IP, port uint16, ok bool, sni string) []byte {
	var command, family byte
	var body []byte
	switch {
	case !ok:
		command, family = v2Local, v2Unspec
	case ip.To4() != nil:
		command, family = v2Proxy, v2TCP4
		body = make([]byte, 0, 12)
		body = append(body, ip.To4()...)
		body = append(body, net.IPv4zero.To4()...)
		body = binary.BigEndian.AppendUint16(body, port)
		body = binary.BigEndian.AppendUint16(body, PublicPort)
	default:
		command, family = v2Proxy, v2TCP6
		body = make([]byte, 0, 36)
		body = append(body, ip.To16()...)
		body = append(body, net.IPv6zero.To16()...)
		body = binary.BigEndian.AppendUint16(body, port)
		body = binary.BigEndian.AppendUint16(body, PublicPort)
	}
	if sni != "" && len(sni) <= maxSNILen {
		body = append(body, pp2TypeAuthority)
		body = binary.BigEndian.AppendUint16(body, uint16(len(sni)))
		body = append(body, sni...)
	}
	out := make([]byte, 0, 16+len(body))
	out = append(out, V2Signature[:]...)
	out = append(out, command, family)
	out = binary.BigEndian.AppendUint16(out, uint16(len(body)))
	out = append(out, body...)
	return out
}
