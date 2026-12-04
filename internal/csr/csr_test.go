package csr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

func tunnelCSR(t *testing.T, hostname string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: hostname},
		DNSNames: []string{hostname, "*." + hostname},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatalf("create certificate request: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func names(list ...string) []string {
	return append([]string{}, list...)
}

func TestOnlyATunnelsOwnNamesPass(t *testing.T) {
	domain := "selvage-tunnel.test"
	if err := CheckTunnelNames("abc", domain, names("abc.selvage-tunnel.test")); err != nil {
		t.Fatalf("hostname alone should pass: %v", err)
	}
	if err := CheckTunnelNames("abc", domain, names("abc.selvage-tunnel.test", "*.abc.selvage-tunnel.test")); err != nil {
		t.Fatalf("hostname with wildcard should pass: %v", err)
	}
	for _, bad := range [][]string{
		names("selvage-tunnel.test", "*.selvage-tunnel.test"),
		names("selvage-tunnel.test"),
		names("*.selvage-tunnel.test"),
		names("xyz.selvage-tunnel.test"),
		names("abc.selvage-tunnel.test", "xyz.selvage-tunnel.test"),
		names("*.abc.selvage-tunnel.test"),
		names("abc.selvage-tunnel.test", "abc.selvage-tunnel.test"),
		names("a.abc.selvage-tunnel.test", "abc.selvage-tunnel.test"),
		names("abc.selvage-tunnel.test.evil.com"),
		names(),
	} {
		if err := CheckTunnelNames("abc", domain, bad); err == nil {
			t.Errorf("names %v should be rejected", bad)
		}
	}
	for _, id := range []string{"", "ABC", "a.b", "-a", "a-", "*", strings.Repeat("a", 64)} {
		if err := CheckTunnelNames(id, domain, names(id+"."+domain)); err == nil {
			t.Errorf("id %q should be rejected", id)
		}
	}

	request := tunnelCSR(t, "abc.selvage-tunnel.test")
	both := names("abc.selvage-tunnel.test", "*.abc.selvage-tunnel.test")
	if err := CheckTunnelRequest("abc", domain, both, request); err != nil {
		t.Fatalf("matching request should pass: %v", err)
	}
	if err := CheckTunnelRequest("abc", domain, both[:1], request); err == nil {
		t.Errorf("request for both names should not satisfy one name")
	}
	if err := CheckTunnelRequest("xyz", domain, names("xyz.selvage-tunnel.test"), request); err == nil {
		t.Errorf("request for another tunnel should be rejected")
	}
	apex := tunnelCSR(t, "selvage-tunnel.test")
	if err := CheckTunnelRequest("abc", domain, both, apex); err == nil {
		t.Errorf("request for the apex should be rejected")
	}
	if err := CheckTunnelRequest("abc", domain, both, "garbage"); err == nil {
		t.Errorf("garbage should be rejected")
	}
}

func TestReadsTunnelRequests(t *testing.T) {
	request, ok := Parse(tunnelCSR(t, "abc.selvage-tunnel.test"))
	expected := &Request{
		Hostname:    "abc.selvage-tunnel.test",
		Identifiers: []string{"abc.selvage-tunnel.test", "*.abc.selvage-tunnel.test"},
	}
	if !ok || !reflect.DeepEqual(request, expected) {
		t.Fatalf("Parse = %+v, %v; want %+v, true", request, ok, expected)
	}
}

func TestRejectsGarbageAndBadSignatures(t *testing.T) {
	if request, ok := Parse("garbage"); ok || request != nil {
		t.Errorf("garbage parsed: %+v, %v", request, ok)
	}
	block, _ := pem.Decode([]byte(tunnelCSR(t, "abc.selvage-tunnel.test")))
	if block == nil {
		t.Fatal("generated request is not PEM")
	}
	der := append([]byte{}, block.Bytes...)
	der[len(der)-1] ^= 1
	tampered := base64.StdEncoding.EncodeToString(der)
	if request, ok := Parse(tampered); ok || request != nil {
		t.Errorf("tampered request parsed: %+v, %v", request, ok)
	}
}

func TestErrorMessages(t *testing.T) {
	domain := "selvage-tunnel.test"
	for _, test := range []struct {
		run  func() error
		want string
	}{
		{func() error { return CheckTunnelNames("", domain, names(".selvage-tunnel.test")) }, `"" is not a tunnel ID`},
		{func() error { return CheckTunnelNames("abc", domain, names()) }, `0 names requested`},
		{func() error {
			return CheckTunnelNames("abc", domain, names("xyz.selvage-tunnel.test"))
		}, `"xyz.selvage-tunnel.test" is not a name of tunnel abc`},
		{func() error {
			return CheckTunnelNames("abc", domain, names("abc.selvage-tunnel.test", "abc.selvage-tunnel.test"))
		}, `"abc.selvage-tunnel.test" requested twice`},
		{func() error {
			return CheckTunnelNames("abc", domain, names("*.abc.selvage-tunnel.test"))
		}, `abc.selvage-tunnel.test is not requested`},
		{func() error {
			return CheckTunnelRequest("abc", domain, names("abc.selvage-tunnel.test", "*.abc.selvage-tunnel.test"), tunnelCSR(t, "selvage-tunnel.test"))
		}, `the CSR is for "selvage-tunnel.test", not tunnel abc`},
		{func() error {
			return CheckTunnelRequest("abc", domain, names("abc.selvage-tunnel.test"), tunnelCSR(t, "abc.selvage-tunnel.test"))
		}, `the CSR asks for ["abc.selvage-tunnel.test", "*.abc.selvage-tunnel.test"], not ["abc.selvage-tunnel.test"]`},
	} {
		err := test.run()
		if err == nil || err.Error() != test.want {
			t.Errorf("error = %v, want %q", err, test.want)
		}
	}
}

func TestIdentifiersDedupAndFallback(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	withoutNames, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "abc.selvage-tunnel.test"},
	}, key)
	if err != nil {
		t.Fatalf("create certificate request: %v", err)
	}
	request, ok := Parse(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: withoutNames})))
	if !ok || !reflect.DeepEqual(request, &Request{Hostname: "abc.selvage-tunnel.test", Identifiers: []string{"abc.selvage-tunnel.test"}}) {
		t.Fatalf("fallback = %+v, %v", request, ok)
	}

	duplicated, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "abc.selvage-tunnel.test"},
		DNSNames: []string{"abc.selvage-tunnel.test", "abc.selvage-tunnel.test"},
	}, key)
	if err != nil {
		t.Fatalf("create certificate request: %v", err)
	}
	request, ok = Parse(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: duplicated})))
	if !ok || !reflect.DeepEqual(request, &Request{Hostname: "abc.selvage-tunnel.test", Identifiers: []string{"abc.selvage-tunnel.test"}}) {
		t.Fatalf("dedupe = %+v, %v", request, ok)
	}
}

// TestDropsCommonNamesWithUnsupportedStringTags 对齐上游 `csr.rs:21-27`：
// `as_str()` 只接受 Numeric/Printable/UTF8/IA5，BMPString 的 CN 必须被丢弃。
func TestDropsCommonNamesWithUnsupportedStringTags(t *testing.T) {
	request, ok := Parse(bmpCommonNameCSR(t, "abc.selvage-tunnel.test"))
	if !ok {
		t.Fatal("BMPString CSR was rejected before the CN filter")
	}
	if request.Hostname != "" {
		t.Fatalf("Hostname = %q, want empty for an unsupported CN tag", request.Hostname)
	}
}

func bmpCommonNameCSR(t *testing.T, hostname string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	units := utf16.Encode([]rune(hostname))
	raw := make([]byte, len(units)*2)
	for index, unit := range units {
		raw[index*2] = byte(unit >> 8)
		raw[index*2+1] = byte(unit)
	}
	subject, err := asn1.Marshal(pkix.RDNSequence{
		pkix.RelativeDistinguishedNameSET{
			{Type: oidCommonName, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagBMPString, Bytes: raw}},
		},
	})
	if err != nil {
		t.Fatalf("marshal subject: %v", err)
	}
	template := &x509.CertificateRequest{RawSubject: subject, DNSNames: []string{hostname}}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatalf("create certificate request: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// TestRejectsSignaturesOutsideUpstreamMatrix 对齐 x509-parser 0.18.1 `verify.rs:37-94`：
// RSA SHA1 1024-8192、其余 RSA 2048-8192、ECDSA 只允许 P-256/P-384、Ed25519 允许。
func TestRejectsSignaturesOutsideUpstreamMatrix(t *testing.T) {
	cases := []struct {
		name string
		csr  string
		ok   bool
	}{
		{"RSA-1024 SHA1", rsaRequest(t, 1024, x509.SHA1WithRSA), true},
		{"RSA-1024 SHA256", rsaRequest(t, 1024, x509.SHA256WithRSA), false},
		{"RSA-2048 SHA256", rsaRequest(t, 2048, x509.SHA256WithRSA), true},
		{"P-256 SHA384", ecdsaRequest(t, elliptic.P256(), x509.ECDSAWithSHA384), true},
		{"P-521 SHA256", ecdsaRequest(t, elliptic.P521(), x509.ECDSAWithSHA256), false},
		{"P-256 SHA1", ecdsaRequest(t, elliptic.P256(), x509.ECDSAWithSHA1), false},
	}
	for _, testCase := range cases {
		_, ok := Parse(testCase.csr)
		if ok != testCase.ok {
			t.Errorf("%s: Parse ok = %v, want %v", testCase.name, ok, testCase.ok)
		}
	}
}

func rsaRequest(t *testing.T, bits int, algorithm x509.SignatureAlgorithm) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA-%d key: %v", bits, err)
	}
	return encodeRequest(t, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: "abc.selvage-tunnel.test"},
		DNSNames:           []string{"abc.selvage-tunnel.test"},
		SignatureAlgorithm: algorithm,
	}, key)
}

func ecdsaRequest(t *testing.T, curve elliptic.Curve, algorithm x509.SignatureAlgorithm) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	return encodeRequest(t, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: "abc.selvage-tunnel.test"},
		DNSNames:           []string{"abc.selvage-tunnel.test"},
		SignatureAlgorithm: algorithm,
	}, key)
}

func encodeRequest(t *testing.T, template *x509.CertificateRequest, key any) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatalf("create certificate request: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// TestErrorMessagesUseRustDebugEscaping 对齐 Rust `{:?}`：NBSP 写 `\u{a0}` 而不是原样。
func TestErrorMessagesUseRustDebugEscaping(t *testing.T) {
	err := CheckTunnelNames("abc", "selvage-tunnel.test", names("a\u00a0b.selvage-tunnel.test"))
	if err == nil || !strings.Contains(err.Error(), `\u{a0}`) {
		t.Fatalf("error = %v, want Rust debug escaping", err)
	}
}
