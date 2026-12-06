package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// apiServer returns the given status codes in order, then 200 with a tunnel JSON body.
func apiServer(t *testing.T, statuses []int) (*API, *atomic.Int64) {
	t.Helper()
	var count atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		index := int(count.Add(1) - 1)
		status := http.StatusOK
		if index < len(statuses) {
			status = statuses[index]
		}
		writer.Header().Set("Content-Type", "text/html")
		writer.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = writer.Write([]byte(`{"id":"abc","hostname":"abc.selvage-tunnel.example","state":"offline"}`))
			return
		}
		_, _ = writer.Write([]byte("<html><body>error code: 525</body></html>"))
	}))
	t.Cleanup(server.Close)
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	api := NewAPI(base, server.Client())
	api.SetRetryScale(1000)
	return api, &count
}

func TestAPIRetriesTransientFailures(t *testing.T) {
	api, count := apiServer(t, []int{525, 502, 429})
	info, err := api.Get(context.Background(), "token", "abc")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if info.ID != "abc" {
		t.Fatalf("id = %q, want abc", info.ID)
	}
	if got := count.Load(); got != 4 {
		t.Fatalf("requests = %d, want 4", got)
	}
}

func TestAPIGivesUpWithTheStatus(t *testing.T) {
	statuses := make([]int, 10)
	for index := range statuses {
		statuses[index] = 525
	}
	api, count := apiServer(t, statuses)
	_, err := api.Certificate(context.Background(), "token", "abc")
	if err == nil {
		t.Fatal("Certificate succeeded, want an error")
	}
	var apiError *APIError
	if !errors.As(err, &apiError) || apiError.Status != 525 {
		t.Fatalf("error = %v, want APIError 525", err)
	}
	if got, want := err.Error(), "HttpError: Cloudflare 525: the SSL handshake with the server failed (HTTP 525)"; got != want {
		t.Fatalf("error = %q, want %q", got, want)
	}
	if got := count.Load(); got != int64(protocol.Retries)+1 {
		t.Fatalf("requests = %d, want %d", got, int64(protocol.Retries)+1)
	}
}

func TestAPIRetriesCreationOnlyWhenItCannotHaveArrived(t *testing.T) {
	api, count := apiServer(t, []int{525, 520})
	_, err := api.Create(context.Background())
	if err == nil {
		t.Fatal("Create succeeded, want an error")
	}
	var apiError *APIError
	if !errors.As(err, &apiError) || apiError.Status != 520 {
		t.Fatalf("error = %v, want APIError 520", err)
	}
	if got := count.Load(); got != 2 {
		t.Fatalf("requests = %d, want 2", got)
	}
}

func TestAPIDoesNotRetryClientErrors(t *testing.T) {
	api, count := apiServer(t, []int{404})
	_, err := api.Get(context.Background(), "token", "abc")
	var apiError *APIError
	if !errors.As(err, &apiError) || apiError.Status != 404 {
		t.Fatalf("error = %v, want APIError 404", err)
	}
	if got := count.Load(); got != 1 {
		t.Fatalf("requests = %d, want 1", got)
	}
}

// countingTransport simulates a failure before the connection is established.
type countingTransport struct{ count atomic.Int64 }

func (transport *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	transport.count.Add(1)
	return nil, &url.Error{Op: "Post", URL: "http://example.invalid", Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}}
}

func TestAPIRetriesConnectionFailures(t *testing.T) {
	transport := &countingTransport{}
	base, _ := url.Parse("http://example.invalid")
	api := NewAPI(base, &http.Client{Transport: transport})
	api.SetRetryScale(1000)
	if _, err := api.Create(context.Background()); err == nil {
		t.Fatal("Create succeeded, want an error")
	}
	if got := transport.count.Load(); got != int64(protocol.Retries)+1 {
		t.Fatalf("attempts = %d, want %d", got, int64(protocol.Retries)+1)
	}
}

// timeoutFailure simulates a read timeout after the request has been sent (response phase), not a failure before connection establishment.
type timeoutFailure struct{}

func (timeoutFailure) Error() string   { return "i/o timeout" }
func (timeoutFailure) Timeout() bool   { return true }
func (timeoutFailure) Temporary() bool { return true }

// timeoutTransport counts attempts and returns a read timeout; http.Client wraps it in *url.Error.
type timeoutTransport struct{ count atomic.Int64 }

func (transport *timeoutTransport) RoundTrip(*http.Request) (*http.Response, error) {
	transport.count.Add(1)
	return nil, &net.OpError{Op: "read", Net: "tcp", Err: timeoutFailure{}}
}

// TestAPIDoesNotRetryCreationAfterAReadTimeout verifies that a one-shot request
// retries only failures before the connection is established; a response timeout must not resend POST /api/tunnel.
func TestAPIDoesNotRetryCreationAfterAReadTimeout(t *testing.T) {
	transport := &timeoutTransport{}
	base, _ := url.Parse("http://example.invalid")
	api := NewAPI(base, &http.Client{Transport: transport})
	api.SetRetryScale(1000)
	if _, err := api.Create(context.Background()); err == nil {
		t.Fatal("Create succeeded, want a timeout error")
	}
	if got := transport.count.Load(); got != 1 {
		t.Fatalf("Create attempts = %d, want 1", got)
	}
}

// TestAPIRetriesIdempotentReadTimeout verifies that idempotent GET requests still retry timeouts.
func TestAPIRetriesIdempotentReadTimeout(t *testing.T) {
	transport := &timeoutTransport{}
	base, _ := url.Parse("http://example.invalid")
	api := NewAPI(base, &http.Client{Transport: transport})
	api.SetRetryScale(1000)
	if _, err := api.Get(context.Background(), "token", "abc"); err == nil {
		t.Fatal("Get succeeded, want a timeout error")
	}
	if got := transport.count.Load(); got != int64(protocol.Retries)+1 {
		t.Fatalf("Get attempts = %d, want %d", got, int64(protocol.Retries)+1)
	}
}

// countingTLSAPI starts an HTTPS API with the supplied client TLS config and
// counts accepted TCP connections, including failed handshakes.
func countingTLSAPI(t *testing.T, authority *testAuthority, clientConfig *tls.Config) (*API, *atomic.Int64) {
	t.Helper()
	var connections atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"id":"abc","hostname":"abc.example","state":"offline"}`))
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.TLS = &tls.Config{Certificates: []tls.Certificate{authority.certificate}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	api := NewAPI(base, &http.Client{Transport: &http.Transport{TLSClientConfig: clientConfig}})
	api.SetRetryScale(1000)
	return api, &connections
}

func TestAPIDoesNotRetryAnUntrustedCA(t *testing.T) {
	authority := newTestAuthority(t)
	api, connections := countingTLSAPI(t, authority, &tls.Config{
		RootCAs:    x509.NewCertPool(),
		MinVersion: tls.VersionTLS12,
	})
	_, err := api.Get(context.Background(), "token", "abc")
	if err == nil {
		t.Fatal("Get succeeded with an untrusted CA")
	}
	if !isTLSVerificationError(err) {
		t.Fatalf("error = %v, want a TLS verification error", err)
	}
	if IsTransient(err) {
		t.Fatalf("untrusted CA classified as transient: %v", err)
	}
	if got := connections.Load(); got != 1 {
		t.Fatalf("connections = %d, want 1 (no retry)", got)
	}
}

func TestAPIDoesNotRetryAHostnameMismatch(t *testing.T) {
	authority := newTestAuthority(t)
	trust := NewTrust(authority.roots)
	trust.HTTP.ServerName = "wrong.invalid"
	api, connections := countingTLSAPI(t, authority, trust.HTTP)
	_, err := api.Get(context.Background(), "token", "abc")
	if err == nil {
		t.Fatal("Get succeeded with a hostname mismatch")
	}
	if !isTLSVerificationError(err) {
		t.Fatalf("error = %v, want a TLS verification error", err)
	}
	if IsTransient(err) {
		t.Fatalf("hostname mismatch classified as transient: %v", err)
	}
	if got := connections.Load(); got != 1 {
		t.Fatalf("connections = %d, want 1 (no retry)", got)
	}
}

func TestAPIRedirectsSameOriginOnly(t *testing.T) {
	t.Run("same origin", func(t *testing.T) {
		var hits atomic.Int64
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			hits.Add(1)
			if request.URL.Path != "/redirected" {
				http.Redirect(writer, request, "/redirected", http.StatusFound)
				return
			}
			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte(`{"id":"abc","hostname":"abc.example","state":"offline"}`))
		}))
		t.Cleanup(server.Close)
		base, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		api := NewAPI(base, server.Client())
		info, err := api.Get(context.Background(), "token", "abc")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if info.ID != "abc" {
			t.Fatalf("id = %q, want abc", info.ID)
		}
		if got := hits.Load(); got != 2 {
			t.Fatalf("requests = %d, want 2", got)
		}
	})

	t.Run("cross origin", func(t *testing.T) {
		var foreignHits atomic.Int64
		foreign := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			foreignHits.Add(1)
			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte(`{"id":"stolen","hostname":"foreign.example","state":"offline"}`))
		}))
		t.Cleanup(foreign.Close)
		var mainHits atomic.Int64
		main := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			mainHits.Add(1)
			http.Redirect(writer, request, foreign.URL+"/api/tunnel/abc", http.StatusFound)
		}))
		t.Cleanup(main.Close)
		base, err := url.Parse(main.URL)
		if err != nil {
			t.Fatal(err)
		}
		api := NewAPI(base, main.Client())
		_, err = api.Get(context.Background(), "token", "abc")
		if err == nil {
			t.Fatal("Get followed a cross-origin redirect")
		}
		if !errors.Is(err, errCrossOriginRedirect) {
			t.Fatalf("error = %v, want cross-origin refusal", err)
		}
		if IsTransient(err) {
			t.Fatalf("cross-origin redirect classified as transient: %v", err)
		}
		if got := mainHits.Load(); got != 1 {
			t.Fatalf("origin requests = %d, want 1 (no retry)", got)
		}
		if got := foreignHits.Load(); got != 0 {
			t.Fatalf("foreign requests = %d, want 0", got)
		}
	})
}

func TestAPIResponseBodyLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(strings.Repeat("a", int(maxAPIResponseBody)+1)))
	}))
	t.Cleanup(server.Close)
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	api := NewAPI(base, server.Client())
	_, err = api.Get(context.Background(), "token", "abc")
	var invalid *InvalidError
	if !errors.As(err, &invalid) || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("error = %v, want a body-size error", err)
	}
}

func TestAPIHTTPClientHasDefensiveTimeouts(t *testing.T) {
	transport := apiTransport(NewTrust(x509.NewCertPool()), nil)
	if transport.DialContext == nil || transport.TLSHandshakeTimeout == 0 || transport.ResponseHeaderTimeout == 0 {
		t.Fatalf("transport lacks defensive timeouts: %+v", transport)
	}
	base, err := url.Parse("https://example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	api := NewAPI(base, &http.Client{Transport: transport})
	if api.http.Timeout != apiRequestTimeout {
		t.Fatalf("client timeout = %v, want %v", api.http.Timeout, apiRequestTimeout)
	}
	if api.http.CheckRedirect == nil {
		t.Fatal("client has no redirect policy")
	}
}

func TestAPIKeepsBasePathAndEscapesTunnelID(t *testing.T) {
	base, err := url.Parse("https://api.example.test/prefix")
	if err != nil {
		t.Fatal(err)
	}
	api := NewAPI(base, nil)
	request, err := api.request(http.MethodGet, tunnelPath("a/b", ""), "token", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if got, want := request.URL.EscapedPath(), "/prefix/api/tunnel/a%2Fb"; got != want {
		t.Fatalf("request path = %q, want %q", got, want)
	}
	connect := api.ConnectURL("a/b")
	if got, want := connect.EscapedPath(), "/prefix/api/tunnel/a%2Fb/connect"; got != want {
		t.Fatalf("connect path = %q, want %q", got, want)
	}
	if connect.Scheme != "wss" || connect.Host != "api.example.test" {
		t.Fatalf("connect URL = %s", connect.String())
	}
}
