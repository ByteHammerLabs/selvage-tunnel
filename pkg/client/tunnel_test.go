package client

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestRenewalDue(t *testing.T) {
	if renewalDue("2099-01-04T23:59:59.000Z") {
		t.Fatal("a certificate valid until 2099 is not due for renewal")
	}
	if !renewalDue("2020-01-04T23:59:59.000Z") {
		t.Fatal("an expired certificate is due for renewal")
	}
	if !renewalDue("not a date") {
		t.Fatal("an unreadable expiry is due for renewal")
	}
}

// TestConnectErrorsNameTheStatus verifies that a bridge handshake returning 525
// reports the Cloudflare message and status code.
func TestConnectErrorsNameTheStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(525)
		_, _ = writer.Write([]byte("<html>error code: 525</html>"))
	}))
	t.Cleanup(server.Close)
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := &Tunnel{
		api:      NewAPI(base, server.Client()),
		trust:    NewTrust(x509.NewCertPool()),
		proxies:  &ProxyConfig{},
		identity: &Identity{ID: "demo", Token: "token"},
	}
	_, _, err = tunnel.attach(context.Background(), nil)
	want := "bridge error: Cloudflare 525: the SSL handshake with the server failed (HTTP 525)"
	if err == nil || err.Error() != want {
		t.Fatalf("error = %v, want %q", err, want)
	}
}
