package proxy_protocol

import (
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

const v1Max = 107

const (
	HeaderIncomplete = iota
	HeaderInvalid
	HeaderComplete
)

type Header struct {
	Kind   int
	Length int
	Source *net.TCPAddr
}

func Parse(data []byte) Header {
	if len(data) == 0 {
		return Header{Kind: HeaderIncomplete}
	}
	if data[0] == '\r' {
		return parseV2(data)
	}
	if data[0] == 'P' {
		return parseV1(data)
	}
	return Header{Kind: HeaderInvalid}
}

func parseV2(data []byte) Header {
	prefix := len(data)
	if prefix > len(protocol.V2Signature) {
		prefix = len(protocol.V2Signature)
	}
	for index := 0; index < prefix; index++ {
		if data[index] != protocol.V2Signature[index] {
			return Header{Kind: HeaderInvalid}
		}
	}
	if len(data) < 16 {
		return Header{Kind: HeaderIncomplete}
	}
	versionCommand := data[12]
	if versionCommand>>4 != 2 {
		return Header{Kind: HeaderInvalid}
	}
	family := data[13]
	length := int(binary.BigEndian.Uint16(data[14:16]))
	total := 16 + length
	if len(data) < total {
		return Header{Kind: HeaderIncomplete}
	}
	body := data[16:total]
	var source *net.TCPAddr
	switch versionCommand & 0x0f {
	case 0:
	case 1:
		switch family >> 4 {
		case 1:
			if len(body) >= 12 {
				source = &net.TCPAddr{
					IP:   net.IPv4(body[0], body[1], body[2], body[3]),
					Port: int(binary.BigEndian.Uint16(body[8:10])),
				}
			}
		case 2:
			if len(body) >= 36 {
				octets := make(net.IP, 16)
				copy(octets, body[:16])
				source = &net.TCPAddr{
					IP:   octets,
					Port: int(binary.BigEndian.Uint16(body[32:34])),
				}
			}
		}
	default:
		return Header{Kind: HeaderInvalid}
	}
	return Header{Kind: HeaderComplete, Length: total, Source: source}
}

func parseV1(data []byte) Header {
	const marker = "PROXY "
	prefix := len(data)
	if prefix > len(marker) {
		prefix = len(marker)
	}
	for index := 0; index < prefix; index++ {
		if data[index] != marker[index] {
			return Header{Kind: HeaderInvalid}
		}
	}
	end := -1
	for index := 0; index+1 < len(data); index++ {
		if data[index] == '\r' && data[index+1] == '\n' {
			end = index
			break
		}
	}
	if end < 0 {
		if len(data) >= v1Max {
			return Header{Kind: HeaderInvalid}
		}
		return Header{Kind: HeaderIncomplete}
	}
	line := data[:end]
	if !utf8.Valid(line) {
		return Header{Kind: HeaderInvalid}
	}
	parts := strings.Split(string(line), " ")
	var source *net.TCPAddr
	switch {
	case len(parts) >= 2 && parts[0] == "PROXY" && parts[1] == "UNKNOWN":
	case len(parts) == 6 && parts[0] == "PROXY" && (parts[1] == "TCP4" || parts[1] == "TCP6"):
		ip := net.ParseIP(parts[2])
		// u16 parsing accepts one leading '+', which strconv.ParseUint does not.
		port, err := strconv.ParseUint(strings.TrimPrefix(parts[4], "+"), 10, 16)
		if ip == nil || err != nil {
			return Header{Kind: HeaderInvalid}
		}
		source = &net.TCPAddr{IP: ip, Port: int(port)}
	default:
		return Header{Kind: HeaderInvalid}
	}
	return Header{Kind: HeaderComplete, Length: end + 2, Source: source}
}
