package config

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/logging"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

type Flag struct {
	Long     string
	Env      string
	Default  string
	Required string
	Secret   bool
}

// spec is a flag registry entry: long name, environment variable, textual default,
// sibling flag required by requires, secret marker, and a setter that writes the text
// value into Config.
type spec struct {
	long     string
	env      string
	brandEnv bool
	def      string
	requires string
	secret   bool
	set      func(*Config, string) error
}

// Flags returns read-only flag descriptions with default-brand defaults.
func Flags() []Flag { return FlagsForBrand(protocol.DefaultBrand()) }

// FlagsForBrand returns the flag descriptions with brand-specific defaults and
// environment names.
func FlagsForBrand(brand protocol.Brand) []Flag {
	flags := make([]Flag, len(specs))
	for i := range specs {
		env := specs[i].env
		if specs[i].brandEnv {
			env = brand.Env(env)
		}
		def := specs[i].def
		switch specs[i].long {
		case "domain":
			def = brand.Domain
		case "acme-email":
			def = brand.ACMEEmail
		case "cloudflare-zone-id":
			def = brand.CloudflareZoneID
		case "metrics-prefix":
			def = brand.MetricsPrefix
		}
		flags[i] = Flag{
			Long:     specs[i].long,
			Env:      env,
			Default:  def,
			Required: specs[i].requires,
			Secret:   specs[i].secret,
		}
	}
	return flags
}

// assign returns a setter that parses a text value and writes it to a field.
func assign[T any](field func(*Config) *T, parse func(string) (T, error)) func(*Config, string) error {
	return func(c *Config, value string) error {
		parsed, err := parse(value)
		if err != nil {
			return err
		}
		*field(c) = parsed
		return nil
	}
}

// assignOptional returns a setter that wraps a text value in a pointer; nil means unset.
func assignOptional(field func(*Config) **string) func(*Config, string) error {
	return func(c *Config, value string) error {
		inner := value
		*field(c) = &inner
		return nil
	}
}

// appendList returns a setter that splits on commas and accumulates values, so a
// list flag may be repeated.
func appendList(field func(*Config) *[]string) func(*Config, string) error {
	return func(c *Config, value string) error {
		*field(c) = append(*field(c), strings.Split(value, ",")...)
		return nil
	}
}

func parseString(value string) (string, error) {
	return value, nil
}

func parseUint32(value string) (uint32, error) {
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("expected an unsigned 32-bit integer, got %q", value)
	}
	return uint32(parsed), nil
}

func parseUint64(value string) (uint64, error) {
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("expected an unsigned 64-bit integer, got %q", value)
	}
	return parsed, nil
}

func parseCount(value string) (int, error) {
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 0 {
		return 0, fmt.Errorf("expected a non-negative integer, got %q", value)
	}
	return parsed, nil
}

// parseBoolish accepts ASCII case-insensitive true/false/yes/no/on/off/1/0.
func parseBoolish(value string) (bool, error) {
	switch strings.ToLower(value) {
	case "true", "yes", "on", "1":
		return true, nil
	case "false", "no", "off", "0":
		return false, nil
	}
	return false, fmt.Errorf("expected one of true/false/yes/no/on/off/1/0, got %q", value)
}

func parseHTTPMode(value string) (HTTPMode, error) {
	mode, ok := ParseHTTPMode(value)
	if !ok {
		return HTTPModeRedirect, fmt.Errorf("possible values: redirect, serve")
	}
	return mode, nil
}

func parseIssuerKind(value string) (IssuerKind, error) {
	kind, ok := ParseIssuerKind(value)
	if !ok {
		return IssuerACME, fmt.Errorf("possible values: acme, local")
	}
	return kind, nil
}

func parseDNSKind(value string) (DNSKind, error) {
	kind, ok := ParseDNSKind(value)
	if !ok {
		return DNSCloudflare, fmt.Errorf("possible values: cloudflare, exec, challtestsrv")
	}
	return kind, nil
}

func parseLogFormat(value string) (logging.Format, error) {
	format, ok := logging.ParseFormat(value)
	if !ok {
		return logging.FormatText, fmt.Errorf("possible values: json, text")
	}
	return format, nil
}

func parseAddrPort(value string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(value)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("expected an address like 0.0.0.0:8443, got %q", value)
	}
	return addr, nil
}

func parseAddr(value string) (*netip.Addr, error) {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return nil, fmt.Errorf("expected an IP address, got %q", value)
	}
	return &addr, nil
}

// specs is the flag registry: the 60 configuration flags plus the metrics-prefix
// product extension.
var specs = []spec{
	{long: "domain", env: "DOMAIN", brandEnv: true, def: "",
		set: assign(func(c *Config) *string { return &c.Domain }, parseString)},
	{long: "tls-listen", env: "TLS_LISTEN", def: "0.0.0.0:8443",
		set: assign(func(c *Config) *netip.AddrPort { return &c.TLSListen }, parseAddrPort)},
	{long: "http-listen", env: "HTTP_LISTEN", def: "0.0.0.0:8080",
		set: assign(func(c *Config) *string { return &c.HTTPListen }, parseString)},
	{long: "http-mode", env: "HTTP_MODE", def: "redirect",
		set: assign(func(c *Config) *HTTPMode { return &c.HTTPMode }, parseHTTPMode)},
	{long: "proxy-protocol", env: "PROXY_PROTOCOL", def: "false",
		set: assign(func(c *Config) *bool { return &c.ProxyProtocol }, parseBoolish)},
	{long: "database-url", env: "DATABASE_URL", secret: true,
		set: assignOptional(func(c *Config) **string { return &c.DatabaseURL })},
	{long: "database-pool-size", env: "DATABASE_POOL_SIZE", def: "50",
		set: assign(func(c *Config) *uint32 { return &c.DatabasePoolSize }, parseUint32)},
	{long: "startup-db-timeout-ms", env: "STARTUP_DB_TIMEOUT_MS", def: "120000",
		set: assign(func(c *Config) *uint64 { return &c.StartupDBTimeoutMS }, parseUint64)},
	{long: "website-dir", env: "WEBSITE_DIR", def: "/app/website",
		set: assign(func(c *Config) *string { return &c.WebsiteDir }, parseString)},
	{long: "tls-cert-file", env: "TLS_CERT_FILE", requires: "tls-key-file",
		set: assignOptional(func(c *Config) **string { return &c.TLSCertFile })},
	{long: "tls-key-file", env: "TLS_KEY_FILE", requires: "tls-cert-file",
		set: assignOptional(func(c *Config) **string { return &c.TLSKeyFile })},
	{long: "issuer", env: "ISSUER", def: "acme",
		set: assign(func(c *Config) *IssuerKind { return &c.Issuer }, parseIssuerKind)},
	{long: "local-ca-file", env: "LOCAL_CA_FILE",
		set: assignOptional(func(c *Config) **string { return &c.LocalCAFile })},
	{long: "local-ca-validity-days", env: "LOCAL_CA_VALIDITY_DAYS", def: "90",
		set: assign(func(c *Config) *uint32 { return &c.LocalCAValidityDays }, parseUint32)},
	{long: "acme-url", env: "ACME_URL", def: "https://acme.zerossl.com/v2/DV90",
		set: assign(func(c *Config) *string { return &c.ACMEURL }, parseString)},
	{long: "acme-email", env: "ACME_EMAIL", def: "",
		set: assign(func(c *Config) *string { return &c.ACMEEmail }, parseString)},
	{long: "acme-eab-kid", env: "ACME_EAB_KID", secret: true,
		set: assignOptional(func(c *Config) **string { return &c.ACMEEABKID })},
	{long: "acme-eab-hmac-key", env: "ACME_EAB_HMAC_KEY", secret: true,
		set: assignOptional(func(c *Config) **string { return &c.ACMEEABHMACKey })},
	{long: "acme-account-key-jwk", env: "ACME_ACCOUNT_KEY_JWK", secret: true,
		set: assignOptional(func(c *Config) **string { return &c.ACMEAccountKeyJWK })},
	{long: "acme-ca-bundle", env: "ACME_CA_BUNDLE",
		set: assignOptional(func(c *Config) **string { return &c.ACMECABundle })},
	{long: "acme-dns-propagation-timeout-ms", env: "ACME_DNS_PROPAGATION_TIMEOUT_MS", def: "10000",
		set: assign(func(c *Config) *uint64 { return &c.ACMEDNSPropagationTimeoutMS }, parseUint64)},
	{long: "acme-poll-interval-ms", env: "ACME_POLL_INTERVAL_MS", def: "5000",
		set: assign(func(c *Config) *uint64 { return &c.ACMEPollIntervalMS }, parseUint64)},
	{long: "dns-provider", env: "DNS_PROVIDER", def: "cloudflare",
		set: assign(func(c *Config) *DNSKind { return &c.DNSProvider }, parseDNSKind)},
	{long: "dns-hook", env: "DNS_HOOK",
		set: assignOptional(func(c *Config) **string { return &c.DNSHook })},
	{long: "cloudflare-zone-id", env: "CLOUDFLARE_ZONE_ID", def: "",
		set: assign(func(c *Config) *string { return &c.CloudflareZoneID }, parseString)},
	{long: "cloudflare-api-token", env: "CLOUDFLARE_API_TOKEN", secret: true,
		set: assignOptional(func(c *Config) **string { return &c.CloudflareAPIToken })},
	{long: "cloudflare-api-url", env: "CLOUDFLARE_API_URL", def: "https://api.cloudflare.com/client/v4",
		set: assign(func(c *Config) *string { return &c.CloudflareAPIURL }, parseString)},
	{long: "challtestsrv-url", env: "CHALLTESTSRV_URL", def: "http://127.0.0.1:8055",
		set: assign(func(c *Config) *string { return &c.ChalltestsrvURL }, parseString)},
	{long: "issuance-concurrency", env: "ISSUANCE_CONCURRENCY", def: "4",
		set: assign(func(c *Config) *int { return &c.IssuanceConcurrency }, parseCount)},
	{long: "issuance-retry-delay-ms", env: "ISSUANCE_RETRY_DELAY_MS", def: "15000",
		set: assign(func(c *Config) *uint64 { return &c.IssuanceRetryDelayMS }, parseUint64)},
	{long: "analytics-url", env: "ANALYTICS_URL",
		set: assignOptional(func(c *Config) **string { return &c.AnalyticsURL })},
	{long: "analytics-token", env: "ANALYTICS_TOKEN", secret: true,
		set: assignOptional(func(c *Config) **string { return &c.AnalyticsToken })},
	{long: "admin-token", env: "ADMIN_TOKEN", secret: true,
		set: assignOptional(func(c *Config) **string { return &c.AdminToken })},
	{long: "internal-listen", env: "INTERNAL_LISTEN", def: "off",
		set: assign(func(c *Config) *string { return &c.InternalListen }, parseString)},
	{long: "internal-address", env: "INTERNAL_ADDRESS",
		set: assignOptional(func(c *Config) **string { return &c.InternalAddress })},
	{long: "internal-token", env: "INTERNAL_TOKEN", secret: true,
		set: assignOptional(func(c *Config) **string { return &c.InternalToken })},
	{long: "machine-id", env: "FLY_MACHINE_ID",
		set: assignOptional(func(c *Config) **string { return &c.MachineID })},
	{long: "region", env: "FLY_REGION", def: "local",
		set: assign(func(c *Config) *string { return &c.Region }, parseString)},
	{long: "private-ip", env: "FLY_PRIVATE_IP",
		set: assign(func(c *Config) **netip.Addr { return &c.PrivateIP }, parseAddr)},
	{long: "fly-app-name", env: "FLY_APP_NAME",
		set: assignOptional(func(c *Config) **string { return &c.FlyAppName })},
	{long: "mesh-dns", env: "MESH_DNS",
		set: assignOptional(func(c *Config) **string { return &c.MeshDNS })},
	{long: "mesh-peers", env: "MESH_PEERS",
		set: appendList(func(c *Config) *[]string { return &c.MeshPeers })},
	{long: "mesh-discovery-ms", env: "MESH_DISCOVERY_MS", def: "5000",
		set: assign(func(c *Config) *uint64 { return &c.MeshDiscoveryMS }, parseUint64)},
	{long: "mesh-ping-ms", env: "MESH_PING_MS", def: "1000",
		set: assign(func(c *Config) *uint64 { return &c.MeshPingMS }, parseUint64)},
	{long: "mesh-dead-ms", env: "MESH_DEAD_MS", def: "5000",
		set: assign(func(c *Config) *uint64 { return &c.MeshDeadMS }, parseUint64)},
	{long: "mesh-verify-address", env: "MESH_VERIFY_ADDRESS", def: "true",
		set: assign(func(c *Config) *bool { return &c.MeshVerifyAddress }, parseBoolish)},
	{long: "connection-idle-timeout-ms", env: "CONNECTION_IDLE_TIMEOUT_MS", def: "900000",
		set: assign(func(c *Config) *uint64 { return &c.ConnectionIdleTimeoutMS }, parseUint64)},
	{long: "half-close-timeout-ms", env: "HALF_CLOSE_TIMEOUT_MS", def: "60000",
		set: assign(func(c *Config) *uint64 { return &c.HalfCloseTimeoutMS }, parseUint64)},
	{long: "create-rate-per-hour", env: "CREATE_RATE_PER_HOUR", def: "30",
		set: assign(func(c *Config) *uint32 { return &c.CreateRatePerHour }, parseUint32)},
	{long: "create-rate-burst", env: "CREATE_RATE_BURST", def: "10",
		set: assign(func(c *Config) *uint32 { return &c.CreateRateBurst }, parseUint32)},
	{long: "issuance-rate-per-day", env: "ISSUANCE_RATE_PER_DAY", def: "5",
		set: assign(func(c *Config) *uint32 { return &c.IssuanceRatePerDay }, parseUint32)},
	{long: "issuance-rate-burst", env: "ISSUANCE_RATE_BURST", def: "5",
		set: assign(func(c *Config) *uint32 { return &c.IssuanceRateBurst }, parseUint32)},
	{long: "issuance-backlog-limit", env: "ISSUANCE_BACKLOG_LIMIT", def: "200",
		set: assign(func(c *Config) *uint64 { return &c.IssuanceBacklogLimit }, parseUint64)},
	{long: "trusted-proxy-ranges", env: "TRUSTED_PROXY_RANGES",
		set: appendList(func(c *Config) *[]string { return &c.TrustedProxyRanges })},
	{long: "max-conns-per-bridge", env: "MAX_CONNS_PER_BRIDGE", def: "256",
		set: assign(func(c *Config) *int { return &c.MaxConnsPerBridge }, parseCount)},
	{long: "max-conns-per-tunnel", env: "MAX_CONNS_PER_TUNNEL", def: "1024",
		set: assign(func(c *Config) *int { return &c.MaxConnsPerTunnel }, parseCount)},
	{long: "buffered-bytes-limit", env: "BUFFERED_BYTES_LIMIT", def: "268435456",
		set: assign(func(c *Config) *int { return &c.BufferedBytesLimit }, parseCount)},
	{long: "metrics-listen", env: "METRICS_LISTEN", def: "off",
		set: assign(func(c *Config) *string { return &c.MetricsListen }, parseString)},
	{long: "metrics-prefix", env: "METRICS_PREFIX", brandEnv: true, def: "",
		set: assign(func(c *Config) *string { return &c.MetricsPrefix }, parseString)},
	{long: "shutdown-drain-ms", env: "SHUTDOWN_DRAIN_MS", def: "10000",
		set: assign(func(c *Config) *uint64 { return &c.ShutdownDrainMS }, parseUint64)},
	{long: "log-format", env: "LOG_FORMAT", def: "text",
		set: assign(func(c *Config) *logging.Format { return &c.LogFormat }, parseLogFormat)},
}

// Load parses flags over environment variables over defaults. --k v and --k=v are
// equivalent, comma-separated list values accumulate across repetitions, and requires
// is validated against values provided by either flags or the environment.
func Load(args []string, getenv func(string) (string, bool)) (Config, error) {
	if getenv == nil {
		getenv = os.LookupEnv
	}
	brand, err := protocol.LoadBrand(getenv)
	if err != nil {
		return Config{}, err
	}
	config := defaultForBrand(brand)
	index := make(map[string]*spec, len(specs))
	for i := range specs {
		index[specs[i].long] = &specs[i]
	}
	provided := make(map[string]bool, len(specs))
	for i := 0; i < len(args); i++ {
		token := args[i]
		if token == "--" {
			if i+1 < len(args) {
				return config, fmt.Errorf("unexpected argument %q", args[i+1])
			}
			break
		}
		if !strings.HasPrefix(token, "--") {
			return config, fmt.Errorf("unexpected argument %q", token)
		}
		name := token[2:]
		value := ""
		given := false
		if cut := strings.IndexByte(name, '='); cut >= 0 {
			name, value, given = name[:cut], name[cut+1:], true
		}
		entry, ok := index[name]
		if !ok {
			return config, fmt.Errorf("unexpected argument %q", token)
		}
		if !given {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return config, fmt.Errorf("a value is required for '--%s'", name)
			}
			i++
			value = args[i]
		}
		if err := entry.set(&config, value); err != nil {
			return config, fmt.Errorf("invalid value %q for '--%s': %w", value, name, err)
		}
		provided[name] = true
	}
	for i := range specs {
		entry := &specs[i]
		if provided[entry.long] {
			continue
		}
		envName := entry.env
		if entry.brandEnv {
			envName = brand.Env(entry.env)
		}
		value, ok := getenv(envName)
		if !ok {
			continue
		}
		if err := entry.set(&config, value); err != nil {
			return config, fmt.Errorf("invalid value %q for %s: %w", value, envName, err)
		}
		provided[entry.long] = true
	}
	for i := range specs {
		entry := &specs[i]
		if entry.requires == "" || !provided[entry.long] {
			continue
		}
		if !provided[entry.requires] {
			return config, fmt.Errorf("required arguments were not provided: --%s", entry.requires)
		}
	}
	if !provided["acme-email"] && config.Domain != "" && (config.ACMEEmail == "" || config.Domain != brand.Domain) {
		config.ACMEEmail = "acme@" + config.Domain
	}
	return config, nil
}
