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
	"sync/atomic"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// apiServer 对齐上游 `server(statuses)`：依次返回状态码，用完后 200 + tunnel JSON。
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
			_, _ = writer.Write([]byte(`{"id":"abc","hostname":"abc.strandtunnel.example","state":"offline"}`))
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

// countingTransport 模拟连接建立前的失败。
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

// timeoutFailure 模拟请求已发出后读超时（响应阶段），不是连接建立前失败。
type timeoutFailure struct{}

func (timeoutFailure) Error() string   { return "i/o timeout" }
func (timeoutFailure) Timeout() bool   { return true }
func (timeoutFailure) Temporary() bool { return true }

// timeoutTransport 统计尝试次数并返回读超时；http.Client 会把它包进 *url.Error。
type timeoutTransport struct{ count atomic.Int64 }

func (transport *timeoutTransport) RoundTrip(*http.Request) (*http.Response, error) {
	transport.count.Add(1)
	return nil, &net.OpError{Op: "read", Net: "tcp", Err: timeoutFailure{}}
}

// TestAPIDoesNotRetryCreationAfterAReadTimeout 对齐上游 `api.rs:179-184`：
// `Repeat::Once` 只重试连接建立前的失败，响应超时不得重发 POST /api/tunnel。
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

// TestAPIRetriesIdempotentReadTimeout 对齐同一分支：幂等 GET 仍可重试超时。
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
