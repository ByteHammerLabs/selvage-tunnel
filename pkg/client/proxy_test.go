package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
	"github.com/coder/websocket"
)

// proxyObservation records a proxy's request line and Proxy-Authorization header.
type proxyObservation struct {
	line          string
	authorization string
}

// startTestProxy records CONNECT requests; a 200 response opens a tunnel to
// 127.0.0.1:<target port>, and any other status is rejected.
func startTestProxy(t *testing.T, tlsConfig *tls.Config, status int) (string, <-chan proxyObservation) {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := raw
	if tlsConfig != nil {
		listener = tls.NewListener(raw, tlsConfig)
	}
	t.Cleanup(func() { _ = listener.Close() })
	observations := make(chan proxyObservation, 8)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go serveProxyConnection(connection, status, observations)
		}
	}()
	return raw.Addr().String(), observations
}

func serveProxyConnection(connection net.Conn, status int, observations chan<- proxyObservation) {
	defer func() { _ = connection.Close() }()
	reader := bufio.NewReader(connection)
	var head strings.Builder
	for !strings.HasSuffix(head.String(), "\r\n\r\n") {
		line, err := reader.ReadString('\n')
		head.WriteString(line)
		if err != nil || head.Len() > maxProxyResponseHead {
			return
		}
	}
	lines := strings.Split(strings.TrimSuffix(head.String(), "\r\n\r\n"), "\r\n")
	line := lines[0]
	authorization := ""
	for _, header := range lines[1:] {
		name, value, ok := strings.Cut(header, ":")
		if ok && strings.EqualFold(name, "Proxy-Authorization") {
			authorization = strings.TrimSpace(value)
		}
	}
	observations <- proxyObservation{line: line, authorization: authorization}
	if status != 200 {
		_, _ = fmt.Fprintf(connection, "HTTP/1.1 %d No\r\ncontent-length: 0\r\n\r\n", status)
		return
	}
	fields := strings.Fields(line)
	if len(fields) != 3 || fields[0] != "CONNECT" {
		return
	}
	_, port, err := net.SplitHostPort(fields[1])
	if err != nil {
		return
	}
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
	if err != nil {
		return
	}
	defer func() { _ = upstream.Close() }()
	if _, err := io.WriteString(connection, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	var copied sync.WaitGroup
	copied.Add(2)
	go func() { defer copied.Done(); _, _ = io.Copy(upstream, reader) }()
	go func() { defer copied.Done(); _, _ = io.Copy(connection, upstream) }()
	copied.Wait()
}

func mustURL(t *testing.T, text string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func dialWebSocket(t *testing.T, target string, trust *Trust, proxies *ProxyConfig) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	socket, _, err := websocket.Dial(ctx, target, &websocket.DialOptions{
		HTTPClient:   bridgeHTTPClient(trust, proxies, strings.HasPrefix(target, "wss://")),
		Subprotocols: []string{protocol.DefaultBrand().Protocol.BridgeSubprotocol},
	})
	if err != nil {
		t.Fatalf("dial %s: %v", target, err)
	}
	_ = socket.Close(websocket.StatusNormalClosure, "")
}

func TestProxyWSSGoesThroughAnHTTPProxyWithCredentials(t *testing.T) {
	authority := newTestAuthority(t)
	origin := authority.serveWebSocket(t)
	proxyAddress, observations := startTestProxy(t, nil, 200)
	proxies := &ProxyConfig{
		httpsProxy: mustURL(t, "http://user:p%40ss@"+proxyAddress),
		httpProxy:  mustURL(t, "http://127.0.0.1:1"),
	}
	dialWebSocket(t, websocketURL(origin), NewTrust(authority.roots), proxies)
	observation := <-observations
	if want := "CONNECT " + strings.TrimPrefix(origin.URL, "https://") + " HTTP/1.1"; observation.line != want {
		t.Fatalf("CONNECT line = %q, want %q", observation.line, want)
	}
	// base64("user:p@ss")
	if want := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:p@ss")); observation.authorization != want {
		t.Fatalf("Proxy-Authorization = %q, want %q", observation.authorization, want)
	}
}

func TestProxyWSSGoesThroughAnHTTPSProxy(t *testing.T) {
	authority := newTestAuthority(t)
	origin := authority.serveWebSocket(t)
	proxyAddress, observations := startTestProxy(t, &tls.Config{
		Certificates: []tls.Certificate{authority.certificate},
		MinVersion:   tls.VersionTLS12,
	}, 200)
	proxies := &ProxyConfig{allProxy: mustURL(t, "https://"+proxyAddress)}
	dialWebSocket(t, websocketURL(origin), NewTrust(authority.roots), proxies)
	if observation := <-observations; !strings.HasPrefix(observation.line, "CONNECT ") {
		t.Fatalf("CONNECT line = %q", observation.line)
	}
}

func TestProxyNoProxyConnectsDirectly(t *testing.T) {
	authority := newTestAuthority(t)
	origin := authority.serveWebSocket(t)
	proxyAddress, observations := startTestProxy(t, nil, 200)
	proxies := &ProxyConfig{
		httpsProxy: mustURL(t, "http://"+proxyAddress),
		noProxy:    []string{"example.com", "127.0.0.1"},
	}
	dialWebSocket(t, websocketURL(origin), NewTrust(authority.roots), proxies)
	select {
	case observation := <-observations:
		t.Fatalf("proxy was used despite NO_PROXY: %+v", observation)
	default:
	}
}

func TestProxySelectsForTheScheme(t *testing.T) {
	plain := mustURL(t, "http://plain:1")
	secure := mustURL(t, "http://secure:1")
	config := &ProxyConfig{httpProxy: plain, httpsProxy: secure, noProxy: []string{"internal"}}
	for _, testCase := range []struct {
		host   string
		port   uint16
		secure bool
		want   *url.URL
	}{
		{"relay.test", 443, true, secure},
		{"relay.test", 80, false, plain},
		{"relay.internal", 443, true, nil},
		{"::1", 443, true, secure},
	} {
		got, err := config.proxyFor(testCase.host, testCase.port, testCase.secure)
		if err != nil {
			t.Fatal(err)
		}
		if (got == nil) != (testCase.want == nil) || (got != nil && got.String() != testCase.want.String()) {
			t.Fatalf("proxyFor(%q, %d, %v) = %v, want %v", testCase.host, testCase.port, testCase.secure, got, testCase.want)
		}
	}
	all := mustURL(t, "http://all:1")
	onlyAll := &ProxyConfig{allProxy: all}
	for _, secure := range []bool{true, false} {
		if got, _ := onlyAll.proxyFor("relay.test", 443, secure); got == nil || got.String() != all.String() {
			t.Fatalf("ALL_PROXY fallback (secure=%v) = %v", secure, got)
		}
	}
}

func TestProxyRejectsSocks(t *testing.T) {
	proxy := mustURL(t, "socks5://user:secret@127.0.0.1:1080")
	tunnel := &dialer{
		trust:   NewTrust(x509.NewCertPool()),
		proxies: &ProxyConfig{allProxy: proxy},
		secure:  true,
	}
	_, err := tunnel.tunnel(context.Background(), proxy, "localhost", 443)
	var invalidError *InvalidError
	if !errors.As(err, &invalidError) {
		t.Fatalf("error = %v, want InvalidError", err)
	}
	if message := err.Error(); !strings.Contains(message, "unsupported proxy scheme 'socks5'") || strings.Contains(message, "secret") {
		t.Fatalf("error = %q", message)
	}
}

func TestProxyReportsRefusals(t *testing.T) {
	for _, testCase := range []struct {
		status int
		want   string
	}{
		{407, "requires authentication (HTTP 407)"},
		{403, "refused to connect to 127.0.0.1:1 (HTTP 403)"},
	} {
		proxyAddress, _ := startTestProxy(t, nil, testCase.status)
		proxies := &ProxyConfig{httpsProxy: mustURL(t, "http://"+proxyAddress)}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _, err := websocket.Dial(ctx, "wss://127.0.0.1:1/api/tunnel/demo/connect", &websocket.DialOptions{
			HTTPClient: bridgeHTTPClient(NewTrust(x509.NewCertPool()), proxies, true),
		})
		cancel()
		if err == nil || !strings.Contains(err.Error(), testCase.want) {
			t.Fatalf("status %d error = %v, want %q", testCase.status, err, testCase.want)
		}
	}
}

func TestProxyConnectHonorsContextDeadline(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan struct{})
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		close(accepted)
		defer func() { _ = connection.Close() }()
		_, _ = io.Copy(io.Discard, connection)
	}()
	proxyURL, err := url.Parse("http://" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	dialer := &dialer{trust: NewTrust(x509.NewCertPool())}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := dialer.tunnel(ctx, proxyURL, "example.com", 443); err == nil {
		t.Fatal("CONNECT succeeded against a stalled proxy")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("CONNECT took %v, want ctx deadline", elapsed)
	}
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not accept the connection")
	}
}

func TestProxyFromEnvironmentRejectsMalformedURL(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://[::1")
	t.Setenv("http_proxy", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	t.Setenv("ALL_PROXY", "")
	t.Setenv("all_proxy", "")
	config := ProxyFromEnvironment()
	_, err := config.proxyFor("example.test", 80, false)
	if err == nil || !strings.Contains(err.Error(), "HTTP_PROXY") {
		t.Fatalf("proxyFor error = %v, want an HTTP_PROXY error", err)
	}
	if strings.Contains(err.Error(), "::1") {
		t.Fatalf("error leaked the proxy URL: %v", err)
	}
}

func TestNoProxyBypassesMalformedProxyEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://[::1")
	t.Setenv("http_proxy", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	t.Setenv("ALL_PROXY", "")
	t.Setenv("all_proxy", "")
	t.Setenv("NO_PROXY", "example.test")
	t.Setenv("no_proxy", "")
	config := ProxyFromEnvironment()
	proxy, err := config.proxyFor("example.test", 80, false)
	if err != nil || proxy != nil {
		t.Fatalf("proxyFor = %v, %v; want nil, nil", proxy, err)
	}
}
