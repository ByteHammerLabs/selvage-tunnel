package config

import (
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
)

const (
	// unset marks an unset optional value.
	unset    = "<unset>"
	redacted = "<redacted>"
)

// String returns a readable key=value configuration with secrets redacted.
// DATABASE_URL, *_TOKEN, *_HMAC_KEY, and ACCOUNT_KEY_JWK are always redacted.
func (c *Config) String() string {
	var builder strings.Builder
	write := func(key, value string) {
		if builder.Len() > 0 {
			builder.WriteByte(' ')
		}
		builder.WriteString(key)
		builder.WriteByte('=')
		builder.WriteString(value)
	}
	write("brand", c.Brand.Name)
	write("domain", c.Domain)
	write("tls-listen", c.TLSListen.String())
	write("http-listen", c.HTTPListen)
	write("http-mode", c.HTTPMode.String())
	write("proxy-protocol", strconv.FormatBool(c.ProxyProtocol))
	write("database-url", secret(c.DatabaseURL))
	write("database-pool-size", strconv.FormatUint(uint64(c.DatabasePoolSize), 10))
	write("startup-db-timeout-ms", strconv.FormatUint(c.StartupDBTimeoutMS, 10))
	write("website-dir", c.WebsiteDir)
	write("tls-cert-file", optional(c.TLSCertFile))
	write("tls-key-file", optional(c.TLSKeyFile))
	write("issuer", c.Issuer.String())
	write("local-ca-file", optional(c.LocalCAFile))
	write("local-ca-validity-days", strconv.FormatUint(uint64(c.LocalCAValidityDays), 10))
	write("acme-url", c.ACMEURL)
	write("acme-email", c.ACMEEmail)
	write("acme-eab-kid", secret(c.ACMEEABKID))
	write("acme-eab-hmac-key", secret(c.ACMEEABHMACKey))
	write("acme-account-key-jwk", secret(c.ACMEAccountKeyJWK))
	write("acme-ca-bundle", optional(c.ACMECABundle))
	write("acme-dns-propagation-timeout-ms", strconv.FormatUint(c.ACMEDNSPropagationTimeoutMS, 10))
	write("acme-poll-interval-ms", strconv.FormatUint(c.ACMEPollIntervalMS, 10))
	write("dns-provider", c.DNSProvider.String())
	write("dns-hook", optional(c.DNSHook))
	write("cloudflare-zone-id", c.CloudflareZoneID)
	write("cloudflare-api-token", secret(c.CloudflareAPIToken))
	write("cloudflare-api-url", c.CloudflareAPIURL)
	write("challtestsrv-url", c.ChalltestsrvURL)
	write("issuance-concurrency", strconv.Itoa(c.IssuanceConcurrency))
	write("issuance-retry-delay-ms", strconv.FormatUint(c.IssuanceRetryDelayMS, 10))
	write("analytics-url", optional(c.AnalyticsURL))
	write("analytics-token", secret(c.AnalyticsToken))
	write("admin-token", secret(c.AdminToken))
	write("internal-listen", c.InternalListen)
	write("internal-address", optional(c.InternalAddress))
	write("internal-token", secret(c.InternalToken))
	write("machine-id", optional(c.MachineID))
	write("region", c.Region)
	write("private-ip", address(c.PrivateIP))
	write("fly-app-name", optional(c.FlyAppName))
	write("mesh-dns", optional(c.MeshDNS))
	write("mesh-peers", list(c.MeshPeers))
	write("mesh-discovery-ms", strconv.FormatUint(c.MeshDiscoveryMS, 10))
	write("mesh-ping-ms", strconv.FormatUint(c.MeshPingMS, 10))
	write("mesh-dead-ms", strconv.FormatUint(c.MeshDeadMS, 10))
	write("mesh-verify-address", strconv.FormatBool(c.MeshVerifyAddress))
	write("connection-idle-timeout-ms", strconv.FormatUint(c.ConnectionIdleTimeoutMS, 10))
	write("half-close-timeout-ms", strconv.FormatUint(c.HalfCloseTimeoutMS, 10))
	write("create-rate-per-hour", strconv.FormatUint(uint64(c.CreateRatePerHour), 10))
	write("create-rate-burst", strconv.FormatUint(uint64(c.CreateRateBurst), 10))
	write("issuance-rate-per-day", strconv.FormatUint(uint64(c.IssuanceRatePerDay), 10))
	write("issuance-rate-burst", strconv.FormatUint(uint64(c.IssuanceRateBurst), 10))
	write("issuance-backlog-limit", strconv.FormatUint(c.IssuanceBacklogLimit, 10))
	write("trusted-proxy-ranges", list(c.TrustedProxyRanges))
	write("max-conns-per-bridge", strconv.Itoa(c.MaxConnsPerBridge))
	write("max-conns-per-tunnel", strconv.Itoa(c.MaxConnsPerTunnel))
	write("buffered-bytes-limit", strconv.Itoa(c.BufferedBytesLimit))
	write("metrics-listen", c.MetricsListen)
	write("metrics-prefix", c.MetricsPrefix)
	write("shutdown-drain-ms", strconv.FormatUint(c.ShutdownDrainMS, 10))
	write("log-format", c.LogFormat.String())
	return builder.String()
}

// LogValue makes slog print the redacted String form.
func (c *Config) LogValue() slog.Value {
	return slog.StringValue(c.String())
}

func optional(value *string) string {
	if value == nil {
		return unset
	}
	return *value
}

func secret(value *string) string {
	if value == nil {
		return unset
	}
	return redacted
}

func address(value *netip.Addr) string {
	if value == nil {
		return unset
	}
	return value.String()
}

func list(values []string) string {
	if values == nil {
		return unset
	}
	return strings.Join(values, ",")
}
