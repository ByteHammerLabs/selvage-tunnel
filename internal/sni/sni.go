package sni

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const ClientHelloLimit = 64 * 1024

const (
	HelloIncomplete = iota
	HelloInvalid
	HelloComplete
)

type Hello struct {
	Kind       int
	Reason     string
	ServerName string
	ALPN       string
}

type HelloParser struct {
	recordOffset    int
	handshake       []byte
	handshakeLength int
	hasLength       bool
}

func ParseClientHello(data []byte) Hello {
	var parser HelloParser
	return parser.Parse(data)
}

func (parser *HelloParser) Parse(data []byte) Hello {
	for {
		if parser.hasLength && len(parser.handshake) >= parser.handshakeLength+4 {
			return parseHelloBody(parser.handshake[4 : parser.handshakeLength+4])
		}
		offset := parser.recordOffset
		if len(data)-offset < 5 {
			return Hello{Kind: HelloIncomplete}
		}
		if data[offset] != 0x16 {
			return Hello{Kind: HelloInvalid, Reason: "expected TLS handshake record"}
		}
		recordLength := u16At(data, offset+3)
		if len(data)-offset-5 < recordLength {
			return Hello{Kind: HelloIncomplete}
		}
		start := offset + 5
		parser.handshake = append(parser.handshake, data[start:start+recordLength]...)
		parser.recordOffset = start + recordLength
		if len(parser.handshake) >= 4 {
			if parser.handshake[0] != 0x01 {
				return Hello{Kind: HelloInvalid, Reason: "expected TLS ClientHello"}
			}
			if !parser.hasLength {
				parser.handshakeLength = int(parser.handshake[1])<<16 | int(parser.handshake[2])<<8 | int(parser.handshake[3])
				parser.hasLength = true
			}
		}
	}
}

func parseHelloBody(hello []byte) Hello {
	if len(hello) < 35 {
		return Hello{Kind: HelloInvalid, Reason: "truncated ClientHello"}
	}
	offset := 2 + 32
	sessionLength := int(hello[offset])
	offset += 1 + sessionLength
	if offset+2 > len(hello) {
		return Hello{Kind: HelloInvalid, Reason: "invalid session"}
	}
	cipherLength := u16At(hello, offset)
	offset += 2 + cipherLength
	if offset >= len(hello) {
		return Hello{Kind: HelloInvalid, Reason: "invalid cipher suites"}
	}
	compressionLength := int(hello[offset])
	offset += 1 + compressionLength
	if offset == len(hello) {
		return Hello{Kind: HelloInvalid, Reason: "ClientHello has no SNI"}
	}
	if offset+2 > len(hello) {
		return Hello{Kind: HelloInvalid, Reason: "invalid extensions"}
	}
	extensionsLength := u16At(hello, offset)
	offset += 2
	extensionsEnd := offset + extensionsLength
	if extensionsEnd > len(hello) {
		return Hello{Kind: HelloInvalid, Reason: "truncated extensions"}
	}

	serverName := ""
	alpn := ""
	for offset+4 <= extensionsEnd {
		kind := u16At(hello, offset)
		length := u16At(hello, offset+2)
		offset += 4
		end := offset + length
		if end > extensionsEnd {
			return Hello{Kind: HelloInvalid, Reason: "truncated extension"}
		}
		if kind == 0 && length >= 5 {
			listEnd := minInt(end, offset+2+u16At(hello, offset))
			nameOffset := offset + 2
			for nameOffset+3 <= listEnd {
				nameType := hello[nameOffset]
				nameLength := u16At(hello, nameOffset+1)
				nameOffset += 3
				if nameOffset+nameLength > listEnd {
					break
				}
				if nameType == 0 {
					serverName = lossyUTF8(hello[nameOffset : nameOffset+nameLength])
					break
				}
				nameOffset += nameLength
			}
		} else if kind == 16 && length >= 3 {
			listEnd := minInt(end, offset+2+u16At(hello, offset))
			protocolLength := int(hello[offset+2])
			if offset+3+protocolLength <= listEnd {
				alpn = lossyUTF8(hello[offset+3 : offset+3+protocolLength])
			}
		}
		offset = end
	}

	if serverName == "" {
		return Hello{Kind: HelloInvalid, Reason: "ClientHello has no SNI"}
	}
	return Hello{Kind: HelloComplete, ServerName: lowerFull(serverName), ALPN: alpn}
}

// lossyUTF8 replaces each invalid or truncated UTF-8 sequence with U+FFFD
// instead of preserving the raw bytes. Ranging over a string already does
// this, but ALPN is converted directly from bytes, so convert explicitly.
func lossyUTF8(data []byte) string {
	var builder strings.Builder
	builder.Grow(len(data))
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if r == utf8.RuneError && size == 1 {
			builder.WriteRune(utf8.RuneError)
			data = data[1:]
			continue
		}
		builder.WriteRune(r)
		data = data[size:]
	}
	return builder.String()
}

func u16At(data []byte, offset int) int {
	return int(data[offset])<<8 | int(data[offset+1])
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

// lowerFull applies full lowercase mapping: ordinary characters match
// `unicode.ToLower`, and U+0130 (İ) expands to `i` + U+0307.
func lowerFull(value string) string {
	var builder strings.Builder
	builder.Grow(len(value))
	for _, r := range value {
		if r == '\u0130' {
			builder.WriteString("i\u0307")
			continue
		}
		builder.WriteRune(unicode.ToLower(r))
	}
	return builder.String()
}
