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

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// maxProxyResponseHead 对齐上游 `MAX_RESPONSE_HEAD`。
const maxProxyResponseHead = 16 * 1024

// ProxyConfig 是本进程的代理设置（启动时从环境变量读取一次）。
type ProxyConfig struct {
	httpProxy  *url.URL
	httpsProxy *url.URL
	allProxy   *url.URL
	noProxy    []string
}

// ProxyFromEnvironment 对齐上游 `Proxies::from_env`：读取 HTTPS_PROXY / HTTP_PROXY /
// ALL_PROXY / NO_PROXY（大小写都读），API 与 bridge 共用。
func ProxyFromEnvironment() *ProxyConfig {
	get := func(upper, lower string) *url.URL {
		value := os.Getenv(upper)
		if value == "" {
			value = os.Getenv(lower)
		}
		if value == "" {
			return nil
		}
		if !strings.Contains(value, "://") {
			value = "http://" + value
		}
		parsed, err := url.Parse(value)
		if err != nil {
			return nil
		}
		return parsed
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
	return &ProxyConfig{
		httpProxy:  get("HTTP_PROXY", "http_proxy"),
		httpsProxy: get("HTTPS_PROXY", "https_proxy"),
		allProxy:   get("ALL_PROXY", "all_proxy"),
		noProxy:    entries,
	}
}

// proxyFor 返回某个 ws/wss 目标应使用的代理；secure=true 表示 wss。
func (c *ProxyConfig) proxyFor(host string, port uint16, secure bool) (*url.URL, error) {
	environment := c.httpProxy
	if secure {
		environment = c.httpsProxy
	}
	if environment == nil {
		environment = c.allProxy
	}
	if environment == nil {
		return nil, nil
	}
	if c.bypass(host, port) {
		return nil, nil
	}
	return environment, nil
}

// bypass 判断 NO_PROXY 是否排除 host:port。与上游 matcher 的测试域一致：
// `*`、精确主机名、domain 后缀、IP、CIDR、可选的 port。localhost 不会被默认绕过。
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

// splitNoProxy 拆分 host[:port]；裸 IPv6 与 [IPv6]:port 都支持。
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

// authority 对齐上游 `authority(host, port)`：IPv6 加方括号。
func authority(host string, port uint16) string {
	if strings.Contains(host, ":") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// dialer 是 bridge 的拨号器：直连或经 http/https 代理 CONNECT。
type dialer struct {
	trust   *Trust
	proxies *ProxyConfig
	secure  bool
}

// DialContext 实现 `http.Transport.DialContext`。它返回**到目标**的原始 TCP
// （经代理时已完成 CONNECT）；TLS 由 WebSocket 库/HTTP transport 负责。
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

// tunnel 对齐上游 `tunnel()`：连接代理（https 代理先 TLS），发 CONNECT，读响应头。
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
		return nil, &BridgeError{Message: fmt.Sprintf("proxy %s: %v", proxyAddress, err)}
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
	if _, err := io.WriteString(stream, request.String()); err != nil {
		_ = stream.Close()
		return nil, &BridgeError{Message: fmt.Sprintf("proxy %s: %v", proxyAddress, err)}
	}
	status, err := readProxyStatus(stream)
	if err != nil {
		_ = stream.Close()
		return nil, &BridgeError{Message: fmt.Sprintf("proxy %s: %v", proxyAddress, err)}
	}
	switch {
	case status >= 200 && status <= 299:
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

// readProxyStatus 对齐上游 `read_status`：逐字节读响应头，避免吞掉后续数据。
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

// apiTransport 返回 API 使用的 transport：HTTP/2 + 代理 + 信任根。
func apiTransport(trust *Trust, proxies *ProxyConfig) *http.Transport {
	transport := &http.Transport{
		TLSClientConfig:   trust.HTTP,
		ForceAttemptHTTP2: true,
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

// bridgeHTTPClient 返回 bridge WebSocket 的 HTTP client：自写 DialContext 负责 CONNECT。
func bridgeHTTPClient(trust *Trust, proxies *ProxyConfig, secure bool) *http.Client {
	transport := &http.Transport{
		TLSClientConfig: trust.WebSocket,
		DialContext: (&dialer{
			trust:   trust,
			proxies: proxies,
			secure:  secure,
		}).DialContext,
	}
	return &http.Client{Transport: transport}
}
