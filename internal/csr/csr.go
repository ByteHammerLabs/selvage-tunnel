package csr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/rustdebug"
)

var oidCommonName = asn1.ObjectIdentifier{2, 5, 4, 3}

type Request struct {
	Hostname    string
	Identifiers []string
}

func Parse(text string) (*Request, bool) {
	der, ok := pemDER(text)
	if !ok {
		return nil, false
	}
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, false
	}
	if !signatureAllowed(request) {
		return nil, false
	}
	if err := request.CheckSignature(); err != nil {
		return nil, false
	}
	commonNames, ok := extractCommonNames(request.RawSubject)
	if !ok {
		return nil, false
	}
	identifiers := make([]string, 0, len(request.DNSNames))
	for _, name := range request.DNSNames {
		duplicate := false
		for _, existing := range identifiers {
			if existing == name {
				duplicate = true
				break
			}
		}
		if !duplicate {
			identifiers = append(identifiers, name)
		}
	}
	hostname := strings.Join(commonNames, ",")
	if len(identifiers) == 0 {
		identifiers = append(identifiers, hostname)
	}
	return &Request{Hostname: hostname, Identifiers: identifiers}, true
}

// extractCommonNames mirrors `iter_common_name().filter_map(as_str)`:
// keep only NumericString(18), PrintableString(19), UTF8String(12), and IA5String(22);
// discard tags such as T61String/BMPString for which `as_str()` returns an error.
func extractCommonNames(rawSubject []byte) ([]string, bool) {
	var sequence asn1.RawValue
	rest, err := asn1.Unmarshal(rawSubject, &sequence)
	if err != nil || len(rest) != 0 || sequence.Tag != asn1.TagSequence {
		return nil, false
	}
	names := make([]string, 0, 1)
	entries := sequence.Bytes
	for len(entries) > 0 {
		var set asn1.RawValue
		entries, err = asn1.Unmarshal(entries, &set)
		if err != nil || set.Tag != asn1.TagSet {
			return nil, false
		}
		values := set.Bytes
		for len(values) > 0 {
			var attribute asn1.RawValue
			values, err = asn1.Unmarshal(values, &attribute)
			if err != nil || attribute.Tag != asn1.TagSequence {
				return nil, false
			}
			var oid asn1.ObjectIdentifier
			remainder, err := asn1.Unmarshal(attribute.Bytes, &oid)
			if err != nil {
				return nil, false
			}
			var value asn1.RawValue
			if _, err := asn1.Unmarshal(remainder, &value); err != nil {
				return nil, false
			}
			if !oid.Equal(oidCommonName) {
				continue
			}
			switch value.Tag {
			case asn1.TagNumericString, asn1.TagPrintableString, asn1.TagUTF8String, asn1.TagIA5String:
				var text string
				if _, err := asn1.Unmarshal(value.FullBytes, &text); err != nil {
					return nil, false
				}
				names = append(names, text)
			}
		}
	}
	return names, true
}

// signatureAllowed enforces the verification algorithm matrix:
// RSA PKCS1 SHA1 allows 1024-8192 bits, other RSA (including PSS) allows 2048-8192;
// ECDSA SHA256/384 only allows P-256/P-384; Ed25519 is allowed.
func signatureAllowed(request *x509.CertificateRequest) bool {
	switch request.SignatureAlgorithm {
	case x509.SHA1WithRSA:
		key, ok := request.PublicKey.(*rsa.PublicKey)
		return ok && rsaBitsAllowed(key, 1024)
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		key, ok := request.PublicKey.(*rsa.PublicKey)
		return ok && rsaBitsAllowed(key, 2048)
	case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384:
		key, ok := request.PublicKey.(*ecdsa.PublicKey)
		return ok && (key.Curve == elliptic.P256() || key.Curve == elliptic.P384())
	case x509.PureEd25519:
		return true
	default:
		return false
	}
}

func rsaBitsAllowed(key *rsa.PublicKey, minimum int) bool {
	bits := key.N.BitLen()
	return bits >= minimum && bits <= 8192
}

func ValidTunnelID(id string) bool {
	if len(id) == 0 || len(id) > 63 {
		return false
	}
	for index := 0; index < len(id); index++ {
		byteValue := id[index]
		if byteValue >= 'a' && byteValue <= 'z' {
			continue
		}
		if byteValue >= '0' && byteValue <= '9' {
			continue
		}
		if byteValue == '-' {
			continue
		}
		return false
	}
	return id[0] != '-' && id[len(id)-1] != '-'
}

func CheckTunnelNames(id string, domain string, identifiers []string) error {
	if !ValidTunnelID(id) {
		return fmt.Errorf("%s is not a tunnel ID", rustdebug.Quote(id))
	}
	hostname := id + "." + domain
	wildcard := "*." + hostname
	if len(identifiers) == 0 || len(identifiers) > 2 {
		return fmt.Errorf("%d names requested", len(identifiers))
	}
	for index, identifier := range identifiers {
		if !asciiEqualFold(identifier, hostname) && !asciiEqualFold(identifier, wildcard) {
			return fmt.Errorf("%s is not a name of tunnel %s", rustdebug.Quote(identifier), id)
		}
		for _, earlier := range identifiers[:index] {
			if asciiEqualFold(earlier, identifier) {
				return fmt.Errorf("%s requested twice", rustdebug.Quote(identifier))
			}
		}
	}
	requested := false
	for _, identifier := range identifiers {
		if asciiEqualFold(identifier, hostname) {
			requested = true
			break
		}
	}
	if !requested {
		return fmt.Errorf("%s is not requested", hostname)
	}
	return nil
}

func CheckTunnelRequest(id string, domain string, identifiers []string, text string) error {
	if err := CheckTunnelNames(id, domain, identifiers); err != nil {
		return err
	}
	request, ok := Parse(text)
	if !ok {
		return errors.New("the CSR does not parse or verify")
	}
	if !asciiEqualFold(request.Hostname, id+"."+domain) {
		return fmt.Errorf("the CSR is for %s, not tunnel %s", rustdebug.Quote(request.Hostname), id)
	}
	same := len(request.Identifiers) == len(identifiers)
	if same {
		for _, name := range request.Identifiers {
			found := false
			for _, identifier := range identifiers {
				if asciiEqualFold(identifier, name) {
					found = true
					break
				}
			}
			if !found {
				same = false
				break
			}
		}
	}
	if !same {
		return fmt.Errorf("the CSR asks for %s, not %s", rustdebug.List(request.Identifiers), rustdebug.List(identifiers))
	}
	return nil
}

func pemDER(text string) ([]byte, bool) {
	rest := []byte(text)
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE REQUEST" || block.Type == "NEW CERTIFICATE REQUEST" {
			return block.Bytes, true
		}
		rest = next
	}
	var body strings.Builder
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "-----") {
			continue
		}
		body.WriteString(line)
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body.String()), ""))
	if err != nil {
		return nil, false
	}
	return der, true
}

func asciiEqualFold(left string, right string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := 0; index < len(left); index++ {
		leftByte := left[index]
		if leftByte >= 'A' && leftByte <= 'Z' {
			leftByte += 'a' - 'A'
		}
		rightByte := right[index]
		if rightByte >= 'A' && rightByte <= 'Z' {
			rightByte += 'a' - 'A'
		}
		if leftByte != rightByte {
			return false
		}
	}
	return true
}
