package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// maxProxyResponseHead is the maximum proxy response header size.
const maxProxyResponseHead = 16 * 1024

const (
	proxyConnectTimeout         = 10 * time.Second
	apiDialTimeout              = 30 * time.Second
	apiTLSHandshakeTimeout      = 10 * time.Second
	apiResponseHeaderTimeout    = 30 * time.Second
	bridgeResponseHeaderTimeout = 10 * time.Second
	idleConnTimeout             = 90 * time.Second
)

// ProxyConfig holds this process's proxy settings, read once from the environment at startup.
type ProxyConfig struct {
	httpProxy  *url.URL
	httpsProxy *url.URL
	allProxy   *url.URL
	noProxy    []string
	httpErr    error
	httpsErr   error
	allErr     error
}

// ProxyFromEnvironment reads HTTPS_PROXY, HTTP_PROXY,
// ALL_PROXY, and NO_PROXY (in any case) for both API and bridge traffic.
func ProxyFromEnvironment() *ProxyConfig {
	get := func(upper, lower string) (*url.URL, error) {
		value := os.Getenv(upper)
		if value == "" {
			value = os.Getenv(lower)
		}
		if value == "" {
			return nil, nil
		}
		if !strings.Contains(value, "://") {
			value = "http://" + value
		}
		parsed, err := url.Parse(value)
		if err != nil {
			return nil, fmt.Errorf("invalid %s proxy URL", upper)
		}
		return parsed, nil
	}
	noProxy := os.Getenv("NO_PROXY")
	if noProxy == "" {
		noProxy = os.Getenv("no_proxy")
	}
	entries := make([]string, 0, 4)
	for _, entry := range strings.Split(noProxy, ",") {
		if trimmed := strings.TrimSpace(entry); trimmed != "" {
			entries = append(entries, trimmed)
		}
	}
	httpProxy, httpErr := get("HTTP_PROXY", "http_proxy")
	httpsProxy, httpsErr := get("HTTPS_PROXY", "https_proxy")
	allProxy, allErr := get("ALL_PROXY", "all_proxy")
	return &ProxyConfig{
		httpProxy:  httpProxy,
		httpsProxy: httpsProxy,
		allProxy:   allProxy,
		noProxy:    entries,
		httpErr:    httpErr,
		httpsErr:   httpsErr,
		allErr:     allErr,
	}
}

// proxyFor returns the proxy for a ws/wss target; secure=true means wss.
func (c *ProxyConfig) proxyFor(host string, port uint16, secure bool) (*url.URL, error) {
	if c.bypass(host, port) {
		return nil, nil
	}
	environment := c.httpProxy
	environmentErr := c.httpErr
	if secure {
		environment = c.httpsProxy
		environmentErr = c.httpsErr
	}
	if environment == nil && environmentErr != nil {
		return nil, environmentErr
	}
	if environment == nil {
		environment = c.allProxy
		environmentErr = c.allErr
	}
	if environment == nil {
		if environmentErr != nil {
			return nil, environmentErr
		}
		return nil, nil
	}
	return environment, nil
}

// bypass reports whether NO_PROXY excludes host:port. It supports
// `*`, exact hostnames, domain suffixes, IPs, CIDRs, and an optional port. localhost is not bypassed by default.
func (c *ProxyConfig) bypass(host string, port uint16) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	ip := net.ParseIP(host)
	for _, entry := range c.noProxy {
		entry = strings.ToLower(entry)
		if entry == "*" {
			return true
		}
		entryHost, entryPort, ok := splitNoProxy(entry)
		if !ok {
			continue
		}
		if entryPort != 0 && entryPort != port {
			continue
		}
		if _, network, err := net.ParseCIDR(entryHost); err == nil {
			if ip != nil && network.Contains(ip) {
				return true
			}
			continue
		}
		if parsed := net.ParseIP(entryHost); parsed != nil {
			if ip != nil && parsed.Equal(ip) {
				return true
			}
			continue
		}
		entryHost = strings.TrimPrefix(entryHost, "*")
		entryHost = strings.TrimPrefix(entryHost, ".")
		if entryHost == "" {
			continue
		}
		if host == entryHost || strings.HasSuffix(host, "."+entryHost) {
			return true
		}
	}
	return false
}

// splitNoProxy splits host[:port]; bare IPv6 and [IPv6]:port are both supported.
func splitNoProxy(entry string) (string, uint16, bool) {
	if strings.HasPrefix(entry, "[") {
		if host, port, err := net.SplitHostPort(entry); err == nil {
			parsed, err := strconv.ParseUint(port, 10, 16)
			return host, uint16(parsed), err == nil
		}
		return strings.Trim(entry, "[]"), 0, true
	}
	if strings.Count(entry, ":") == 1 {
		host, port, err := net.SplitHostPort(entry)
		if err == nil {
			parsed, parseErr := strconv.ParseUint(port, 10, 16)
			return host, uint16(parsed), parseErr == nil
		}
	}
	return entry, 0, true
}

// authority formats host:port, adding brackets around IPv6 addresses.
func authority(host string, port uint16) string {
	if strings.Contains(host, ":") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// dialer dials bridge connections directly or through an HTTP/HTTPS CONNECT proxy.
type dialer struct {
	trust   *Trust
	proxies *ProxyConfig
	secure  bool
}

// DialContext implements http.Transport.DialContext. It returns a raw TCP
// connection to the target (with CONNECT completed when using a proxy); TLS is handled by the WebSocket library or HTTP transport.
func (d *dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort("tcp", portText)
	if err != nil {
		return nil, err
	}
	proxy, err := d.proxies.proxyFor(host, uint16(port), d.secure)
	if err != nil {
		return nil, err
	}
	if proxy == nil {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	return d.tunnel(ctx, proxy, host, uint16(port))
}

// tunnel connects to the proxy (TLS first for HTTPS proxies), sends CONNECT, and reads the response header.
func (d *dialer) tunnel(ctx context.Context, proxy *url.URL, host string, port uint16) (net.Conn, error) {
	scheme := strings.ToLower(proxy.Scheme)
	secure := false
	switch scheme {
	case "http":
	case "https":
		secure = true
	default:
		return nil, invalid("unsupported proxy scheme '%s' for the bridge: %s connects through http:// and https:// proxies", proxy.Scheme, protocol.MustLoadBrand(os.LookupEnv).DisplayName)
	}
	proxyHost := proxy.Hostname()
	if proxyHost == "" {
		return nil, invalid("the proxy URL has no host")
	}
	proxyPort := proxy.Port()
	if proxyPort == "" {
		if secure {
			proxyPort = "443"
		} else {
			proxyPort = "80"
		}
	}
	proxyAddress := authority(proxyHost, mustPort(proxyPort))
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(proxyHost, proxyPort))
	if err != nil {
		return nil, &BridgeError{Message: fmt.Sprintf("proxy %s: %v", proxyAddress, err), cause: err}
	}
	stream := raw
	if secure {
		tlsConn := tls.Client(raw, &tls.Config{
			ServerName: proxyHost,
			RootCAs:    d.trust.WebSocket.RootCAs,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, &BridgeError{Message: fmt.Sprintf("proxy %s: %v", proxyAddress, err), cause: err}
		}
		stream = tlsConn
	}
	target := authority(host, port)
	var request strings.Builder
	fmt.Fprintf(&request, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if proxy.User != nil {
		password, _ := proxy.User.Password()
		credentials := base64.StdEncoding.EncodeToString([]byte(proxy.User.Username() + ":" + password))
		fmt.Fprintf(&request, "Proxy-Authorization: Basic %s\r\n", credentials)
	}
	request.WriteString("\r\n")
	deadline := time.Now().Add(proxyConnectTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = stream.SetDeadline(deadline)
	if _, err := io.WriteString(stream, request.String()); err != nil {
		_ = stream.Close()
		return nil, &BridgeError{Message: fmt.Sprintf("proxy %s: %v", proxyAddress, err), cause: err}
	}
	status, err := readProxyStatus(stream)
	if err != nil {
		_ = stream.Close()
		return nil, &BridgeError{Message: fmt.Sprintf("proxy %s: %v", proxyAddress, err), cause: err}
	}
	switch {
	case status >= 200 && status <= 299:
		_ = stream.SetDeadline(time.Time{})
		return stream, nil
	case status == 407:
		_ = stream.Close()
		return nil, &BridgeError{Message: fmt.Sprintf("proxy %s requires authentication (HTTP 407)", proxyAddress)}
	default:
		_ = stream.Close()
		return nil, &BridgeError{Message: fmt.Sprintf("proxy %s refused to connect to %s (HTTP %d)", proxyAddress, target, status)}
	}
}

func mustPort(text string) uint16 {
	port, err := net.LookupPort("tcp", text)
	if err != nil {
		return 0
	}
	return uint16(port)
}

// readProxyStatus reads the response header byte by byte without consuming later data.
func readProxyStatus(stream net.Conn) (int, error) {
	reader := bufio.NewReaderSize(stream, 1)
	head := make([]byte, 0, 128)
	for !strings.HasSuffix(string(head), "\r\n\r\n") {
		if len(head) >= maxProxyResponseHead {
			return 0, fmt.Errorf("response head too long")
		}
		byteValue, err := reader.ReadByte()
		if err != nil {
			return 0, err
		}
		head = append(head, byteValue)
	}
	line := strings.SplitN(string(head), "\n", 2)[0]
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.HasPrefix(line, "HTTP/1.") {
		return 0, fmt.Errorf("invalid response")
	}
	var status int
	if _, err := fmt.Sscanf(fields[1], "%d", &status); err != nil {
		return 0, fmt.Errorf("invalid response")
	}
	return status, nil
}

// apiTransport returns the API transport: HTTP/2, proxy, and trust roots.
func apiTransport(trust *Trust, proxies *ProxyConfig) *http.Transport {
	transport := &http.Transport{
		TLSClientConfig:       trust.HTTP,
		ForceAttemptHTTP2:     true,
		DialContext:           (&net.Dialer{Timeout: apiDialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   apiTLSHandshakeTimeout,
		ResponseHeaderTimeout: apiResponseHeaderTimeout,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       idleConnTimeout,
	}
	if proxies != nil {
		transport.Proxy = func(request *http.Request) (*url.URL, error) {
			secure := request.URL.Scheme == "https"
			return proxies.proxyFor(request.URL.Hostname(), requestPort(request.URL, secure), secure)
		}
	}
	return transport
}

func requestPort(target *url.URL, secure bool) uint16 {
	if port := target.Port(); port != "" {
		return mustPort(port)
	}
	if secure {
		return 443
	}
	return 80
}

// bridgeHTTPClient returns the HTTP client for bridge WebSockets; its custom DialContext handles CONNECT.
func bridgeHTTPClient(trust *Trust, proxies *ProxyConfig, secure bool) *http.Client {
	transport := &http.Transport{
		TLSClientConfig:       trust.WebSocket,
		TLSHandshakeTimeout:   apiTLSHandshakeTimeout,
		ResponseHeaderTimeout: bridgeResponseHeaderTimeout,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       idleConnTimeout,
		DialContext: (&dialer{
			trust:   trust,
			proxies: proxies,
			secure:  secure,
		}).DialContext,
	}
	return &http.Client{Transport: transport, CheckRedirect: sameOriginRedirect}
}
