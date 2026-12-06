package client

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"testing"
)

func TestTLSVerificationErrorsAreNotTransient(t *testing.T) {
	authority := newTestAuthority(t)
	leaf, err := x509.ParseCertificate(authority.certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		err  error
	}{
		{"unknown authority", x509.UnknownAuthorityError{Cert: leaf}},
		{"hostname", x509.HostnameError{Certificate: leaf, Host: "wrong.invalid"}},
		{"certificate invalid", x509.CertificateInvalidError{Cert: leaf, Reason: x509.Expired}},
		{"wrapped", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{Cert: leaf}}},
		{"url wrapped", &url.Error{Op: "Get", URL: "https://example.invalid", Err: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{Cert: leaf}}}},
		{"bridge wrapped", &BridgeError{Message: "dial", cause: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{Cert: leaf}}}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if IsTransient(testCase.err) {
				t.Fatalf("IsTransient(%v) = true, want false", testCase.err)
			}
		})
	}
	if !IsTransient(&url.Error{Op: "Get", URL: "https://example.invalid", Err: timeoutFailure{}}) {
		t.Fatal("a timeout must remain transient")
	}
	if !IsTransient(&url.Error{Op: "Get", URL: "https://example.invalid", Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}}) {
		t.Fatal("a dial failure must remain transient")
	}
}
