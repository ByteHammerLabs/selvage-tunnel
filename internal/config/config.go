// Package config collects the service's --long flags and environment variables,
// plus the brand and metrics-prefix extensions, into one value object and provides
// three derived views: Mesh(), BridgeLimits(), and Timeouts().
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

// HTTPMode selects how the plaintext HTTP listener behaves.
type HTTPMode int

const (
	// HTTPModeRedirect serves only health checks and redirects to HTTPS; this is the default.
	HTTPModeRedirect HTTPMode = iota
	// HTTPModeServe runs the whole application (API and website) on plaintext HTTP.
	HTTPModeServe
)

// ParseHTTPMode accepts only redirect and serve.
func ParseHTTPMode(value string) (HTTPMode, bool) {
	switch value {
	case "redirect":
		return HTTPModeRedirect, true
	case "serve":
		return HTTPModeServe, true
	}
	return HTTPModeRedirect, false
}

// String returns the HTTP_MODE spelling.
func (mode HTTPMode) String() string {
	if mode == HTTPModeServe {
		return "serve"
	}
	return "redirect"
}

// IssuerKind selects who signs certificates.
type IssuerKind int

const (
	// IssuerACME issues through ACME (ZeroSSL) and is the default.
	IssuerACME IssuerKind = iota
	// IssuerLocal uses the built-in local test CA; it is insecure and meant only for
	// development and tests.
	IssuerLocal
)

// ParseIssuerKind accepts only acme and local.
func ParseIssuerKind(value string) (IssuerKind, bool) {
	switch value {
	case "acme":
		return IssuerACME, true
	case "local":
		return IssuerLocal, true
	}
	return IssuerACME, false
}

// String returns the ISSUER spelling.
func (kind IssuerKind) String() string {
	if kind == IssuerLocal {
		return "local"
	}
	return "acme"
}

// DNSKind selects who updates DNS records for DNS-01 challenges.
type DNSKind int

const (
	// DNSCloudflare uses the Cloudflare API and is the default.
	DNSCloudflare DNSKind = iota
	// DNSExec runs the DNS_HOOK executable.
	DNSExec
	// DNSChalltestsrv uses the pebble-challtestsrv management API.
	DNSChalltestsrv
)

// ParseDNSKind accepts only cloudflare, exec, and challtestsrv.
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

// String returns the DNS_PROVIDER spelling.
func (kind DNSKind) String() string {
	switch kind {
	case DNSExec:
		return "exec"
	case DNSChalltestsrv:
		return "challtestsrv"
	}
	return "cloudflare"
}

// Config holds the service configuration. It mirrors the 60 flags and environment
// variables (optionals use pointers; nil means unset) and adds the Brand and
// MetricsPrefix product extensions.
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

// Default returns the product defaults; brand defaults come from pkg/protocol.Brand.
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

// milliseconds converts a millisecond value to a Duration, clamping to at least 1ms.
func milliseconds(value uint64) time.Duration {
	return time.Duration(max(value, 1)) * time.Millisecond
}

// Mesh builds the mesh configuration: DNS name, static peers, the three intervals,
// the machine name template, and address verification.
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

// meshDNS resolves the three DNS cases: an explicit empty string or off disables it;
// an explicit name is used as-is; when unset it falls back to <FLY_APP_NAME>.internal
// (disabled when the app name is empty).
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

// machineDNS returns {}.vm.<app>.internal (the per-machine name Fly provides) only
// when MESH_DNS is unset and the app name is non-empty.
func (c *Config) machineDNS() *string {
	if c.MeshDNS != nil || c.FlyAppName == nil || *c.FlyAppName == "" {
		return nil
	}
	name := "{}.vm." + *c.FlyAppName + ".internal"
	return &name
}

// filterEmpty removes empty peer entries.
func filterEmpty(values []string) []string {
	var kept []string
	for _, value := range values {
		if value != "" {
			kept = append(kept, value)
		}
	}
	return kept
}

// BridgeLimits returns connection and buffer limits, clamping to at least one
// connection and 1 MiB.
func (c *Config) BridgeLimits() service.BridgeLimits {
	return service.BridgeLimits{
		ConnsPerBridge: max(c.MaxConnsPerBridge, 1),
		ConnsPerTunnel: max(c.MaxConnsPerTunnel, 1),
		BufferedBytes:  max(c.BufferedBytesLimit, 1<<20),
	}
}

// Timeouts returns the idle and half-close timeouts, clamping each to at least 1ms.
func (c *Config) Timeouts() net.Timeouts {
	return net.Timeouts{
		Idle:      milliseconds(c.ConnectionIdleTimeoutMS),
		HalfClose: milliseconds(c.HalfCloseTimeoutMS),
	}
}

// RequiredDomain returns the configured public domain. There is no implicit
// default: an empty DOMAIN is a startup error.
func (c *Config) RequiredDomain() (string, error) {
	if c.Domain == "" {
		return "", errors.New(c.Brand.Render(c.Brand.NoDomainError, ""))
	}
	return c.Domain, nil
}

// RequiredDatabaseURL reports an error when DATABASE_URL is unset or empty.
func (c *Config) RequiredDatabaseURL() (string, error) {
	if c.DatabaseURL == nil || *c.DatabaseURL == "" {
		return "", errors.New("DATABASE_URL is not set")
	}
	return *c.DatabaseURL, nil
}
