package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
	"github.com/coder/websocket"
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

// TestEndUsesOrderedDataQueue locks the PR-001 invariant: end is queued behind
// this connection's data frames, never on the bypass control queue.
func TestEndUsesOrderedDataQueue(t *testing.T) {
	data := make(chan outboundFrame, 2)
	control := make(chan []byte, 1)
	data <- outboundFrame{kind: websocket.MessageBinary, payload: []byte("data")}
	queueEnd(context.Background(), data, 9)

	first := <-data
	if first.kind != websocket.MessageBinary || string(first.payload) != "data" {
		t.Fatalf("first frame = kind %v payload %q, want binary data", first.kind, first.payload)
	}
	second := <-data
	if second.kind != websocket.MessageText {
		t.Fatalf("end frame kind = %v, want text", second.kind)
	}
	var message protocol.ClientMessage
	if err := json.Unmarshal(second.payload, &message); err != nil {
		t.Fatalf("decoding the end message: %v", err)
	}
	if message.Type != "end" || message.Conn != 9 {
		t.Fatalf("end message = %+v, want type=end conn=9", message)
	}
	select {
	case message := <-control:
		t.Fatalf("end used the bypass control queue: %s", message)
	default:
	}
}

func TestBridgeAttachTLSErrorsAreFatal(t *testing.T) {
	authority := newTestAuthority(t)
	server := authority.serveWebSocket(t)
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		trust *Trust
	}{
		{name: "untrusted CA", trust: NewTrust(x509.NewCertPool())},
		{name: "hostname mismatch", trust: NewTrust(authority.roots)},
	}
	cases[1].trust.WebSocket.ServerName = "wrong.invalid"
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			tunnel := &Tunnel{
				api:      NewAPI(base, server.Client()),
				trust:    testCase.trust,
				proxies:  &ProxyConfig{},
				identity: &Identity{ID: "demo", Token: "token"},
			}
			_, _, err := tunnel.attach(context.Background(), nil)
			if err == nil {
				t.Fatal("attach succeeded with a bad TLS configuration")
			}
			if !isTLSVerificationError(err) {
				t.Fatalf("error = %v, want a TLS verification error", err)
			}
			if !fatalAttachError(err) {
				t.Fatalf("TLS attach error is not fatal: %v", err)
			}
		})
	}
}

func TestCloneRoutesCopiesProxyProtocol(t *testing.T) {
	proxy := protocol.ProxyV2
	routes := Routes{"api": protocol.NewRoute("host:443").WithProxyProtocol(&proxy)}
	clone := cloneRoutes(routes)
	proxy = protocol.ProxyV1
	if got := *routes["api"].ProxyProtocol; got != protocol.ProxyV1 {
		t.Fatalf("source proxy = %q, want v1", got)
	}
	if got := *clone["api"].ProxyProtocol; got != protocol.ProxyV2 {
		t.Fatalf("clone proxy = %q, want v2", got)
	}
}

func TestRoutePreambleRejectsUnknownProxyProtocol(t *testing.T) {
	bad := protocol.ProxyProtocol("v3")
	if header, ok := routePreamble(protocol.NewRoute("host:443").WithProxyProtocol(&bad), "203.0.113.9:5000", "api.example"); ok || header != nil {
		t.Fatalf("routePreamble(invalid) = %q, %v; want nil, false", header, ok)
	}
	good := protocol.ProxyV1
	header, ok := routePreamble(protocol.NewRoute("host:443").WithProxyProtocol(&good), "203.0.113.9:5000", "api.example")
	if !ok || len(header) == 0 {
		t.Fatalf("routePreamble(v1) = %q, %v", header, ok)
	}
}

func TestLocalTLSConfigUsesOpenALPN(t *testing.T) {
	base := &tls.Config{MinVersion: tls.VersionTLS12}
	config := localTLSConfig(base, "h2")
	if len(config.NextProtos) != 1 || config.NextProtos[0] != "h2" {
		t.Fatalf("NextProtos = %q, want [h2]", config.NextProtos)
	}
	if base.NextProtos != nil {
		t.Fatalf("shared acceptor was mutated: %q", base.NextProtos)
	}
	empty := localTLSConfig(base, "")
	if empty.NextProtos != nil {
		t.Fatalf("empty ALPN NextProtos = %q", empty.NextProtos)
	}
}
