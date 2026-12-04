// 把上游 60 个 `--long` flag / 环境变量（Fly secrets 与 `[env]`）再加品牌与指标前缀扩展收敛成一个值对象，
// 并提供三条派生视图：`Mesh()` / `BridgeLimits()` / `Timeouts()`。
package config

import (
	"errors"
	"net/netip"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/logging"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/mesh"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// HTTPMode 对齐上游 `HttpMode`：明文 HTTP 监听的行为。
type HTTPMode int

const (
	// HTTPModeRedirect 只做健康检查与到 HTTPS 的跳转（上游默认）。
	HTTPModeRedirect HTTPMode = iota
	// HTTPModeServe 整个应用（API 与网站）也跑在明文 HTTP 上。
	HTTPModeServe
)

// ParseHTTPMode 对齐 clap 的 `ValueEnum` 取值：只认 `redirect` 与 `serve`。
func ParseHTTPMode(value string) (HTTPMode, bool) {
	switch value {
	case "redirect":
		return HTTPModeRedirect, true
	case "serve":
		return HTTPModeServe, true
	}
	return HTTPModeRedirect, false
}

// String 返回 `HTTP_MODE` 里的写法。
func (mode HTTPMode) String() string {
	if mode == HTTPModeServe {
		return "serve"
	}
	return "redirect"
}

// IssuerKind 对齐上游 `IssuerKind`：证书由谁签。
type IssuerKind int

const (
	// IssuerACME 走 ACME（ZeroSSL）签发（上游默认）。
	IssuerACME IssuerKind = iota
	// IssuerLocal 用内置的本地测试 CA（不安全，仅供开发与测试）。
	IssuerLocal
)

// ParseIssuerKind 对齐 clap 的 `ValueEnum` 取值：只认 `acme` 与 `local`。
func ParseIssuerKind(value string) (IssuerKind, bool) {
	switch value {
	case "acme":
		return IssuerACME, true
	case "local":
		return IssuerLocal, true
	}
	return IssuerACME, false
}

// String 返回 `ISSUER` 里的写法。
func (kind IssuerKind) String() string {
	if kind == IssuerLocal {
		return "local"
	}
	return "acme"
}

// DNSKind 对齐上游 `DnsKind`：DNS-01 挑战由谁改写记录。
type DNSKind int

const (
	// DNSCloudflare 走 Cloudflare API（上游默认）。
	DNSCloudflare DNSKind = iota
	// DNSExec 跑 `DNS_HOOK` 可执行文件。
	DNSExec
	// DNSChalltestsrv 走 pebble-challtestsrv 的管理 API。
	DNSChalltestsrv
)

// ParseDNSKind 对齐 clap 的 `ValueEnum` 取值：只认 `cloudflare` / `exec` / `challtestsrv`。
func ParseDNSKind(value string) (DNSKind, bool) {
	switch value {
	case "cloudflare":
		return DNSCloudflare, true
	case "exec":
		return DNSExec, true
	case "challtestsrv":
		return DNSChalltestsrv, true
	}
	return DNSCloudflare, false
}

// String 返回 `DNS_PROVIDER` 里的写法。
func (kind DNSKind) String() string {
	switch kind {
	case DNSExec:
		return "exec"
	case DNSChalltestsrv:
		return "challtestsrv"
	}
	return "cloudflare"
}

// Config 对齐上游 `Config` 的 60 个字段与值语义（`Option<T>` 用指针表达，`nil` = 未设），
// 另加品牌 `Brand` 与指标前缀 `MetricsPrefix` 两个产品扩展。
type Config struct {
	// Brand is the product identity selected at startup.
	Brand                       protocol.Brand
	Domain                      string
	TLSListen                   netip.AddrPort
	HTTPListen                  string
	HTTPMode                    HTTPMode
	ProxyProtocol               bool
	DatabaseURL                 *string
	DatabasePoolSize            uint32
	StartupDBTimeoutMS          uint64
	WebsiteDir                  string
	TLSCertFile                 *string
	TLSKeyFile                  *string
	Issuer                      IssuerKind
	LocalCAFile                 *string
	LocalCAValidityDays         uint32
	ACMEURL                     string
	ACMEEmail                   string
	ACMEEABKID                  *string
	ACMEEABHMACKey              *string
	ACMEAccountKeyJWK           *string
	ACMECABundle                *string
	ACMEDNSPropagationTimeoutMS uint64
	ACMEPollIntervalMS          uint64
	DNSProvider                 DNSKind
	DNSHook                     *string
	CloudflareZoneID            string
	CloudflareAPIToken          *string
	CloudflareAPIURL            string
	ChalltestsrvURL             string
	IssuanceConcurrency         int
	IssuanceRetryDelayMS        uint64
	AnalyticsURL                *string
	AnalyticsToken              *string
	AdminToken                  *string
	InternalListen              string
	InternalAddress             *string
	InternalToken               *string
	MachineID                   *string
	Region                      string
	PrivateIP                   *netip.Addr
	FlyAppName                  *string
	MeshDNS                     *string
	MeshPeers                   []string
	MeshDiscoveryMS             uint64
	MeshPingMS                  uint64
	MeshDeadMS                  uint64
	MeshVerifyAddress           bool
	ConnectionIdleTimeoutMS     uint64
	HalfCloseTimeoutMS          uint64
	CreateRatePerHour           uint32
	CreateRateBurst             uint32
	IssuanceRatePerDay          uint32
	IssuanceRateBurst           uint32
	IssuanceBacklogLimit        uint64
	TrustedProxyRanges          []string
	MaxConnsPerBridge           int
	MaxConnsPerTunnel           int
	BufferedBytesLimit          int
	MetricsListen               string
	MetricsPrefix               string
	MetricsRuntimeName          string
	MetricsRuntimeHelp          string
	ShutdownDrainMS             uint64
	LogFormat                   logging.Format
}

// Default 返回产品默认配置（品牌层面的默认值见 pkg/protocol.Brand）。
func Default() Config { return defaultForBrand(protocol.DefaultBrand()) }

func defaultForBrand(brand protocol.Brand) Config {
	return Config{
		Brand:                       brand,
		Domain:                      brand.Domain,
		TLSListen:                   netip.AddrPortFrom(netip.IPv4Unspecified(), 8443),
		HTTPListen:                  "0.0.0.0:8080",
		HTTPMode:                    HTTPModeRedirect,
		ProxyProtocol:               false,
		DatabaseURL:                 nil,
		DatabasePoolSize:            50,
		StartupDBTimeoutMS:          120_000,
		WebsiteDir:                  "/app/website",
		TLSCertFile:                 nil,
		TLSKeyFile:                  nil,
		Issuer:                      IssuerACME,
		LocalCAFile:                 nil,
		LocalCAValidityDays:         90,
		ACMEURL:                     "https://acme.zerossl.com/v2/DV90",
		ACMEEmail:                   brand.ACMEEmail,
		ACMEEABKID:                  nil,
		ACMEEABHMACKey:              nil,
		ACMEAccountKeyJWK:           nil,
		ACMECABundle:                nil,
		ACMEDNSPropagationTimeoutMS: 10_000,
		ACMEPollIntervalMS:          5_000,
		DNSProvider:                 DNSCloudflare,
		DNSHook:                     nil,
		CloudflareZoneID:            brand.CloudflareZoneID,
		CloudflareAPIToken:          nil,
		CloudflareAPIURL:            "https://api.cloudflare.com/client/v4",
		ChalltestsrvURL:             "http://127.0.0.1:8055",
		IssuanceConcurrency:         4,
		IssuanceRetryDelayMS:        15_000,
		AnalyticsURL:                nil,
		AnalyticsToken:              nil,
		AdminToken:                  nil,
		InternalListen:              "off",
		InternalAddress:             nil,
		InternalToken:               nil,
		MachineID:                   nil,
		Region:                      "local",
		PrivateIP:                   nil,
		FlyAppName:                  nil,
		MeshDNS:                     nil,
		MeshPeers:                   nil,
		MeshDiscoveryMS:             5_000,
		MeshPingMS:                  1_000,
		MeshDeadMS:                  5_000,
		MeshVerifyAddress:           true,
		ConnectionIdleTimeoutMS:     900_000,
		HalfCloseTimeoutMS:          60_000,
		CreateRatePerHour:           30,
		CreateRateBurst:             10,
		IssuanceRatePerDay:          5,
		IssuanceRateBurst:           5,
		IssuanceBacklogLimit:        200,
		TrustedProxyRanges:          nil,
		MaxConnsPerBridge:           256,
		MaxConnsPerTunnel:           1024,
		BufferedBytesLimit:          256 * 1024 * 1024,
		MetricsListen:               "off",
		MetricsPrefix:               brand.MetricsPrefix,
		MetricsRuntimeName:          brand.MetricsRuntimeName,
		MetricsRuntimeHelp:          brand.MetricsRuntimeHelp,
		ShutdownDrainMS:             10_000,
		LogFormat:                   logging.FormatText,
	}
}

// milliseconds 对齐上游派生方法里的 `|value| Duration::from_millis(value.max(1))`。
func milliseconds(value uint64) time.Duration {
	return time.Duration(max(value, 1)) * time.Millisecond
}

// Mesh 对齐上游 `Config::mesh()`：DNS 名、静态对端、三个周期、机器名模板与地址校验。
func (c *Config) Mesh() mesh.Config {
	config := mesh.DefaultConfig()
	config.DNS = c.meshDNS()
	config.Peers = filterEmpty(c.MeshPeers)
	config.Discovery = milliseconds(c.MeshDiscoveryMS)
	config.Ping = milliseconds(c.MeshPingMS)
	config.Dead = milliseconds(c.MeshDeadMS)
	config.MachineDNS = c.machineDNS()
	config.VerifyAddress = c.MeshVerifyAddress
	config.Magic = c.Brand.Protocol.MeshMagic
	config.AcceptLabel = c.Brand.Protocol.MeshAcceptLabel
	config.DialLabel = c.Brand.Protocol.MeshDialLabel
	return config
}

// meshDNS 对齐上游 `mesh()` 里 `dns` 的三分支：
// 显式空串或 `off` 关掉；显式名字原样；未设时回退 `<FLY_APP_NAME>.internal`（应用名为空则关掉）。
func (c *Config) meshDNS() *string {
	if c.MeshDNS != nil {
		switch *c.MeshDNS {
		case "", "off":
			return nil
		}
		return c.MeshDNS
	}
	if c.FlyAppName != nil && *c.FlyAppName != "" {
		name := *c.FlyAppName + ".internal"
		return &name
	}
	return nil
}

// machineDNS 对齐上游 `machine_dns`：只在 `MESH_DNS` 未设且应用名非空时给出
// `{}.vm.<app>.internal`（Fly 给每台机器的名字）。
func (c *Config) machineDNS() *string {
	if c.MeshDNS != nil || c.FlyAppName == nil || *c.FlyAppName == "" {
		return nil
	}
	name := "{}.vm." + *c.FlyAppName + ".internal"
	return &name
}

// filterEmpty 对齐上游 `peers.iter().filter(|peer| !peer.is_empty())`。
func filterEmpty(values []string) []string {
	var kept []string
	for _, value := range values {
		if value != "" {
			kept = append(kept, value)
		}
	}
	return kept
}

// BridgeLimits 对齐上游 `Config::bridge_limits()`：连接数与缓冲各夹紧到至少 1 / 1 MiB。
func (c *Config) BridgeLimits() service.BridgeLimits {
	return service.BridgeLimits{
		ConnsPerBridge: max(c.MaxConnsPerBridge, 1),
		ConnsPerTunnel: max(c.MaxConnsPerTunnel, 1),
		BufferedBytes:  max(c.BufferedBytesLimit, 1<<20),
	}
}

// Timeouts 对齐上游 `Config::timeouts()`：两个毫秒值各夹紧到至少 1ms。
func (c *Config) Timeouts() net.Timeouts {
	return net.Timeouts{
		Idle:      milliseconds(c.ConnectionIdleTimeoutMS),
		HalfClose: milliseconds(c.HalfCloseTimeoutMS),
	}
}

// RequiredDomain returns the configured public domain. The product has no
// implicit upstream default: an empty DOMAIN is a startup error.
func (c *Config) RequiredDomain() (string, error) {
	if c.Domain == "" {
		return "", errors.New(c.Brand.Render(c.Brand.NoDomainError, ""))
	}
	return c.Domain, nil
}

// RequiredDatabaseURL 对齐上游 `main::database_url()`：未设或空串即视为未配置。
func (c *Config) RequiredDatabaseURL() (string, error) {
	if c.DatabaseURL == nil || *c.DatabaseURL == "" {
		return "", errors.New("DATABASE_URL is not set")
	}
	return *c.DatabaseURL, nil
}
