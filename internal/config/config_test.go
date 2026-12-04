package config

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/logging"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/mesh"
	netpkg "github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/testconfig"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

func emptyEnv(string) (string, bool) {
	return "", false
}

func envOf(values map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func stringPointer(value string) *string {
	return &value
}

func load(t *testing.T, args []string, values map[string]string) Config {
	t.Helper()
	config, err := Load(args, envOf(values))
	if err != nil {
		t.Fatalf("Load(%q) returned an error: %v", args, err)
	}
	return config
}

// The product defaults are asserted one by one below; brand defaults live in
// protocol.Brand.
func TestDefaultsMatchUpstream(t *testing.T) {
	config := load(t, nil, nil)
	cases := []struct {
		name string
		got  any
		want any
	}{
		{"Domain", config.Domain, ""},
		{"TLSListen", config.TLSListen, netip.MustParseAddrPort("0.0.0.0:8443")},
		{"HTTPListen", config.HTTPListen, "0.0.0.0:8080"},
		{"HTTPMode", config.HTTPMode, HTTPModeRedirect},
		{"ProxyProtocol", config.ProxyProtocol, false},
		{"DatabaseURL", config.DatabaseURL, (*string)(nil)},
		{"DatabasePoolSize", config.DatabasePoolSize, uint32(50)},
		{"StartupDBTimeoutMS", config.StartupDBTimeoutMS, uint64(120_000)},
		{"WebsiteDir", config.WebsiteDir, "/app/website"},
		{"TLSCertFile", config.TLSCertFile, (*string)(nil)},
		{"TLSKeyFile", config.TLSKeyFile, (*string)(nil)},
		{"Issuer", config.Issuer, IssuerACME},
		{"LocalCAFile", config.LocalCAFile, (*string)(nil)},
		{"LocalCAValidityDays", config.LocalCAValidityDays, uint32(90)},
		{"ACMEURL", config.ACMEURL, "https://acme.zerossl.com/v2/DV90"},
		{"ACMEEmail", config.ACMEEmail, ""},
		{"ACMEEABKID", config.ACMEEABKID, (*string)(nil)},
		{"ACMEEABHMACKey", config.ACMEEABHMACKey, (*string)(nil)},
		{"ACMEAccountKeyJWK", config.ACMEAccountKeyJWK, (*string)(nil)},
		{"ACMECABundle", config.ACMECABundle, (*string)(nil)},
		{"ACMEDNSPropagationTimeoutMS", config.ACMEDNSPropagationTimeoutMS, uint64(10_000)},
		{"ACMEPollIntervalMS", config.ACMEPollIntervalMS, uint64(5_000)},
		{"DNSProvider", config.DNSProvider, DNSCloudflare},
		{"DNSHook", config.DNSHook, (*string)(nil)},
		{"CloudflareZoneID", config.CloudflareZoneID, ""},
		{"CloudflareAPIToken", config.CloudflareAPIToken, (*string)(nil)},
		{"CloudflareAPIURL", config.CloudflareAPIURL, "https://api.cloudflare.com/client/v4"},
		{"ChalltestsrvURL", config.ChalltestsrvURL, "http://127.0.0.1:8055"},
		{"IssuanceConcurrency", config.IssuanceConcurrency, 4},
		{"IssuanceRetryDelayMS", config.IssuanceRetryDelayMS, uint64(15_000)},
		{"AnalyticsURL", config.AnalyticsURL, (*string)(nil)},
		{"AnalyticsToken", config.AnalyticsToken, (*string)(nil)},
		{"AdminToken", config.AdminToken, (*string)(nil)},
		{"InternalListen", config.InternalListen, "off"},
		{"InternalAddress", config.InternalAddress, (*string)(nil)},
		{"InternalToken", config.InternalToken, (*string)(nil)},
		{"MachineID", config.MachineID, (*string)(nil)},
		{"Region", config.Region, "local"},
		{"PrivateIP", config.PrivateIP, (*netip.Addr)(nil)},
		{"FlyAppName", config.FlyAppName, (*string)(nil)},
		{"MeshDNS", config.MeshDNS, (*string)(nil)},
		{"MeshPeers", config.MeshPeers, []string(nil)},
		{"MeshDiscoveryMS", config.MeshDiscoveryMS, uint64(5_000)},
		{"MeshPingMS", config.MeshPingMS, uint64(1_000)},
		{"MeshDeadMS", config.MeshDeadMS, uint64(5_000)},
		{"MeshVerifyAddress", config.MeshVerifyAddress, true},
		{"ConnectionIdleTimeoutMS", config.ConnectionIdleTimeoutMS, uint64(900_000)},
		{"HalfCloseTimeoutMS", config.HalfCloseTimeoutMS, uint64(60_000)},
		{"CreateRatePerHour", config.CreateRatePerHour, uint32(30)},
		{"CreateRateBurst", config.CreateRateBurst, uint32(10)},
		{"IssuanceRatePerDay", config.IssuanceRatePerDay, uint32(5)},
		{"IssuanceRateBurst", config.IssuanceRateBurst, uint32(5)},
		{"IssuanceBacklogLimit", config.IssuanceBacklogLimit, uint64(200)},
		{"TrustedProxyRanges", config.TrustedProxyRanges, []string(nil)},
		{"MaxConnsPerBridge", config.MaxConnsPerBridge, 256},
		{"MaxConnsPerTunnel", config.MaxConnsPerTunnel, 1024},
		{"BufferedBytesLimit", config.BufferedBytesLimit, 256 * 1024 * 1024},
		{"MetricsListen", config.MetricsListen, "off"},
		{"ShutdownDrainMS", config.ShutdownDrainMS, uint64(10_000)},
		{"LogFormat", config.LogFormat, logging.FormatText},
	}
	if len(cases) != 60 {
		t.Fatalf("default assertions cover %d fields, want 60", len(cases))
	}
	for _, testCase := range cases {
		if !reflect.DeepEqual(testCase.got, testCase.want) {
			t.Errorf("%s = %#v, want %#v", testCase.name, testCase.got, testCase.want)
		}
	}
	if config.Brand.Name != "selvage-tunnel" {
		t.Errorf("Brand.Name = %q, want selvage-tunnel", config.Brand.Name)
	}
	if config.MetricsPrefix != "selvage_tunnel" {
		t.Errorf("MetricsPrefix = %q, want selvage_tunnel", config.MetricsPrefix)
	}
}

// TestEnvOverridesDefaults covers environment variables overriding defaults.
func TestEnvOverridesDefaults(t *testing.T) {
	config := load(t, nil, map[string]string{
		"SELVAGE_DOMAIN":      "example.com",
		"HTTP_LISTEN":         "off",
		"DATABASE_POOL_SIZE":  "10",
		"TLS_LISTEN":          "[::]:9443",
		"ISSUER":              "local",
		"LOG_FORMAT":          "json",
		"MESH_VERIFY_ADDRESS": "false",
	})
	if config.Domain != "example.com" {
		t.Errorf("Domain = %q, the environment should override the default", config.Domain)
	}
	if config.HTTPListen != "off" {
		t.Errorf("HTTPListen = %q, the environment should override the default", config.HTTPListen)
	}
	if config.DatabasePoolSize != 10 {
		t.Errorf("DatabasePoolSize = %d, the environment should override the default", config.DatabasePoolSize)
	}
	if config.TLSListen != netip.MustParseAddrPort("[::]:9443") {
		t.Errorf("TLSListen = %v, the environment should override the default", config.TLSListen)
	}
	if config.Issuer != IssuerLocal {
		t.Errorf("Issuer = %v, the environment should override the default", config.Issuer)
	}
	if config.LogFormat != logging.FormatJSON {
		t.Errorf("LogFormat = %v, the environment should override the default", config.LogFormat)
	}
	if config.MeshVerifyAddress {
		t.Errorf("MeshVerifyAddress = true, the environment should override the default")
	}
}

func TestBrandProfileSelectsEnvPrefix(t *testing.T) {
	defBrand := protocol.DefaultBrand()
	upstreamBrand, err := protocol.LoadBrand(func(key string) (string, bool) {
		if key == "BRAND_PROFILE" {
			return testconfig.Get().Brand.Upstream.Profile, true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("LoadBrand(compatibility profile): %v", err)
	}
	def := load(t, nil, map[string]string{defBrand.Env("DOMAIN"): "new.example"})
	if def.Domain != "new.example" || def.Brand.Name != defBrand.Name {
		t.Errorf("default profile = domain %q brand %q", def.Domain, def.Brand.Name)
	}
	upstream := load(t, nil, map[string]string{
		"BRAND_PROFILE":             upstreamBrand.Profile,
		upstreamBrand.Env("DOMAIN"): "upstream.example",
		defBrand.Env("DOMAIN"):      "ignored.example",
	})
	if upstream.Domain != "upstream.example" || upstream.Brand.Name != upstreamBrand.Name {
		t.Errorf("compatibility profile = domain %q brand %q", upstream.Domain, upstream.Brand.Name)
	}
}

// The compatibility profile is restored explicitly.
func TestUpstreamCompatDefaults(t *testing.T) {
	expected := testconfig.Get().Brand.Upstream
	config := load(t, nil, map[string]string{"BRAND_PROFILE": expected.Profile})
	if config.Domain != expected.Domain || config.ACMEEmail != expected.ACMEEmail {
		t.Errorf("compat defaults = domain %q, email %q", config.Domain, config.ACMEEmail)
	}
	if config.MetricsPrefix != expected.MetricsPrefix || config.Brand.StorageDir != expected.StorageDir {
		t.Errorf("compat brand = %+v prefix %q", config.Brand, config.MetricsPrefix)
	}
}

// TestFlagBeatsEnv checks that a flag wins when both a flag and an environment
// variable are given.
func TestFlagBeatsEnv(t *testing.T) {
	config := load(t, []string{"--domain", "from-flag", "--database-pool-size=7"}, map[string]string{
		"SELVAGE_DOMAIN":     "from-env",
		"DATABASE_POOL_SIZE": "50",
	})
	if config.Domain != "from-flag" {
		t.Errorf("Domain = %q, the flag should override the environment", config.Domain)
	}
	if config.DatabasePoolSize != 7 {
		t.Errorf("DatabasePoolSize = %d, the flag should override the environment", config.DatabasePoolSize)
	}
}

// TestKebabLongNames locks all long names to prevent hand-written drift.
func TestKebabLongNames(t *testing.T) {
	want := []string{
		"domain", "tls-listen", "http-listen", "http-mode", "proxy-protocol",
		"database-url", "database-pool-size", "startup-db-timeout-ms", "website-dir",
		"tls-cert-file", "tls-key-file", "issuer", "local-ca-file", "local-ca-validity-days",
		"acme-url", "acme-email", "acme-eab-kid", "acme-eab-hmac-key", "acme-account-key-jwk",
		"acme-ca-bundle", "acme-dns-propagation-timeout-ms", "acme-poll-interval-ms",
		"dns-provider", "dns-hook", "cloudflare-zone-id", "cloudflare-api-token",
		"cloudflare-api-url", "challtestsrv-url", "issuance-concurrency", "issuance-retry-delay-ms",
		"analytics-url", "analytics-token", "admin-token", "internal-listen", "internal-address",
		"internal-token", "machine-id", "region", "private-ip", "fly-app-name", "mesh-dns",
		"mesh-peers", "mesh-discovery-ms", "mesh-ping-ms", "mesh-dead-ms", "mesh-verify-address",
		"connection-idle-timeout-ms", "half-close-timeout-ms", "create-rate-per-hour",
		"create-rate-burst", "issuance-rate-per-day", "issuance-rate-burst",
		"issuance-backlog-limit", "trusted-proxy-ranges", "max-conns-per-bridge",
		"max-conns-per-tunnel", "buffered-bytes-limit", "metrics-listen", "metrics-prefix",
		"shutdown-drain-ms", "log-format",
	}
	flags := Flags()
	if len(flags) != len(want) {
		t.Fatalf("Flags() returned %d entries, want %d", len(flags), len(want))
	}
	for i, flag := range flags {
		if flag.Long != want[i] {
			t.Errorf("Flags()[%d].Long = %q, want %q", i, flag.Long, want[i])
		}
		if strings.Contains(flag.Long, "_") || flag.Long != strings.ToLower(flag.Long) {
			t.Errorf("long name %q is not lowercase kebab case", flag.Long)
		}
		if flag.Env == "" {
			t.Errorf("long name %q is missing an environment variable name", flag.Long)
		}
	}
}

// TestBoolishValues covers the accepted values and the required-value rule.
func TestBoolishValues(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"true", true}, {"false", false}, {"yes", true}, {"no", false},
		{"on", true}, {"off", false}, {"1", true}, {"0", false}, {"TRUE", true},
	}
	for _, testCase := range cases {
		config := load(t, []string{"--proxy-protocol", testCase.value}, nil)
		if config.ProxyProtocol != testCase.want {
			t.Errorf("--proxy-protocol %s = %v, want %v", testCase.value, config.ProxyProtocol, testCase.want)
		}
	}
	if _, err := Load([]string{"--proxy-protocol"}, emptyEnv); err == nil {
		t.Fatal("--proxy-protocol without a value should fail")
	} else if !strings.Contains(err.Error(), "a value is required") {
		t.Errorf("missing-value error = %q, want it to contain \"a value is required\"", err)
	}
	if _, err := Load([]string{"--proxy-protocol", "maybe"}, emptyEnv); err == nil {
		t.Fatal("--proxy-protocol maybe should fail")
	} else if !strings.Contains(err.Error(), "invalid value") {
		t.Errorf("invalid boolean error = %q, want it to contain \"invalid value\"", err)
	}
}

// TestEnumValuesAndErrors covers the three enums and the log-format values and errors.
func TestEnumValuesAndErrors(t *testing.T) {
	cases := []struct {
		name  string
		value string
		check func(Config) bool
	}{
		{"http-mode", "serve", func(c Config) bool { return c.HTTPMode == HTTPModeServe }},
		{"http-mode", "redirect", func(c Config) bool { return c.HTTPMode == HTTPModeRedirect }},
		{"issuer", "local", func(c Config) bool { return c.Issuer == IssuerLocal }},
		{"issuer", "acme", func(c Config) bool { return c.Issuer == IssuerACME }},
		{"dns-provider", "exec", func(c Config) bool { return c.DNSProvider == DNSExec }},
		{"dns-provider", "challtestsrv", func(c Config) bool { return c.DNSProvider == DNSChalltestsrv }},
		{"dns-provider", "cloudflare", func(c Config) bool { return c.DNSProvider == DNSCloudflare }},
		{"log-format", "json", func(c Config) bool { return c.LogFormat == logging.FormatJSON }},
		{"log-format", "text", func(c Config) bool { return c.LogFormat == logging.FormatText }},
	}
	for _, testCase := range cases {
		config := load(t, []string{"--" + testCase.name, testCase.value}, nil)
		if !testCase.check(config) {
			t.Errorf("--%s %s was not accepted", testCase.name, testCase.value)
		}
	}
	invalid := []struct{ name, value, want string }{
		{"http-mode", "always", "redirect, serve"},
		{"issuer", "self-signed", "acme, local"},
		{"dns-provider", "route53", "cloudflare, exec, challtestsrv"},
		{"log-format", "xml", "json, text"},
	}
	for _, testCase := range invalid {
		_, err := Load([]string{"--" + testCase.name, testCase.value}, emptyEnv)
		if err == nil {
			t.Fatalf("--%s %s should fail", testCase.name, testCase.value)
		}
		if !strings.Contains(err.Error(), testCase.want) {
			t.Errorf("error for --%s %s = %q, want values %q", testCase.name, testCase.value, err, testCase.want)
		}
	}
}

// TestRequiresTLSPair covers the two-way requires constraint; values from the
// environment also count as provided.
func TestRequiresTLSPair(t *testing.T) {
	if _, err := Load([]string{"--tls-cert-file", "/certs/cert.pem"}, emptyEnv); err == nil {
		t.Fatal("cert without key should fail")
	} else if !strings.Contains(err.Error(), "--tls-key-file") {
		t.Errorf("error = %q, want it to point to --tls-key-file", err)
	}
	if _, err := Load([]string{"--tls-key-file", "/certs/key.pem"}, emptyEnv); err == nil {
		t.Fatal("key without cert should fail")
	} else if !strings.Contains(err.Error(), "--tls-cert-file") {
		t.Errorf("error = %q, want it to point to --tls-cert-file", err)
	}
	config := load(t, []string{"--tls-cert-file", "/certs/cert.pem", "--tls-key-file", "/certs/key.pem"}, nil)
	if config.TLSCertFile == nil || *config.TLSCertFile != "/certs/cert.pem" {
		t.Errorf("TLSCertFile = %v", config.TLSCertFile)
	}
	if config.TLSKeyFile == nil || *config.TLSKeyFile != "/certs/key.pem" {
		t.Errorf("TLSKeyFile = %v", config.TLSKeyFile)
	}
	if _, err := Load(nil, envOf(map[string]string{"TLS_CERT_FILE": "/certs/cert.pem"})); err == nil {
		t.Fatal("cert in the environment without key should also fail")
	}
	if _, err := Load(nil, envOf(map[string]string{
		"TLS_CERT_FILE": "/certs/cert.pem",
		"TLS_KEY_FILE":  "/certs/key.pem",
	})); err != nil {
		t.Errorf("both values in the environment should pass, got %v", err)
	}
}

// TestSocketAddrAndIPParsing covers address fields validated during parsing.
func TestSocketAddrAndIPParsing(t *testing.T) {
	config := load(t, []string{"--tls-listen", "[::]:9000", "--private-ip", "::1"}, nil)
	if config.TLSListen != netip.MustParseAddrPort("[::]:9000") {
		t.Errorf("TLSListen = %v", config.TLSListen)
	}
	if config.PrivateIP == nil || *config.PrivateIP != netip.MustParseAddr("::1") {
		t.Errorf("PrivateIP = %v", config.PrivateIP)
	}
	for _, args := range [][]string{
		{"--tls-listen", "example.com:443"},
		{"--tls-listen", "0.0.0.0:99999"},
		{"--private-ip", "999.0.0.1"},
		{"--private-ip", "localhost"},
	} {
		if _, err := Load(args, emptyEnv); err == nil {
			t.Errorf("Load(%q) should fail", args)
		}
	}
}

// TestDelimitedLists covers comma splitting, accumulation, and empty-item preservation.
func TestDelimitedLists(t *testing.T) {
	config := load(t, []string{"--mesh-peers", "a:1,b:2", "--mesh-peers", "c:3"}, nil)
	want := []string{"a:1", "b:2", "c:3"}
	if !reflect.DeepEqual(config.MeshPeers, want) {
		t.Errorf("MeshPeers = %q, want %q", config.MeshPeers, want)
	}
	config = load(t, nil, map[string]string{"MESH_PEERS": "x:1,y:2"})
	if !reflect.DeepEqual(config.MeshPeers, []string{"x:1", "y:2"}) {
		t.Errorf("env MeshPeers = %q", config.MeshPeers)
	}
	config = load(t, []string{"--mesh-peers", "a,,b"}, nil)
	if !reflect.DeepEqual(config.MeshPeers, []string{"a", "", "b"}) {
		t.Errorf("MeshPeers = %q, empty entries should be preserved (Mesh() filters them)", config.MeshPeers)
	}
	if peers := config.Mesh().Peers; !reflect.DeepEqual(peers, []string{"a", "b"}) {
		t.Errorf("Mesh().Peers = %q, empty entries should be filtered", peers)
	}
	config = load(t, []string{"--trusted-proxy-ranges", "10.0.0.0/8,192.168.0.0/16"}, nil)
	if !reflect.DeepEqual(config.TrustedProxyRanges, []string{"10.0.0.0/8", "192.168.0.0/16"}) {
		t.Errorf("TrustedProxyRanges = %q", config.TrustedProxyRanges)
	}
}

// TestMeshDerivation covers the DNS states, machine name template, interval clamping,
// and default snapshot block.
func TestMeshDerivation(t *testing.T) {
	cases := []struct {
		name           string
		values         map[string]string
		wantDNS        *string
		wantMachineDNS *string
	}{
		{"none set", nil, nil, nil},
		{"app name only", map[string]string{"FLY_APP_NAME": "app"}, stringPointer("app.internal"), stringPointer("{}.vm.app.internal")},
		{"empty app name", map[string]string{"FLY_APP_NAME": ""}, nil, nil},
		{"explicit empty DNS", map[string]string{"FLY_APP_NAME": "app", "MESH_DNS": ""}, nil, nil},
		{"explicit off", map[string]string{"FLY_APP_NAME": "app", "MESH_DNS": "off"}, nil, nil},
		{"explicit name", map[string]string{"FLY_APP_NAME": "app", "MESH_DNS": "peers.internal"}, stringPointer("peers.internal"), nil},
	}
	for _, testCase := range cases {
		config := load(t, nil, testCase.values)
		derived := config.Mesh()
		if !reflect.DeepEqual(derived.DNS, testCase.wantDNS) {
			t.Errorf("%s: Mesh().DNS = %v, want %v", testCase.name, derived.DNS, testCase.wantDNS)
		}
		if !reflect.DeepEqual(derived.MachineDNS, testCase.wantMachineDNS) {
			t.Errorf("%s: Mesh().MachineDNS = %v, want %v", testCase.name, derived.MachineDNS, testCase.wantMachineDNS)
		}
	}
	config := load(t, nil, map[string]string{
		"MESH_DISCOVERY_MS": "0",
		"MESH_PING_MS":      "0",
		"MESH_DEAD_MS":      "0",
	})
	derived := config.Mesh()
	if derived.Discovery != time.Millisecond || derived.Ping != time.Millisecond || derived.Dead != time.Millisecond {
		t.Errorf("zero milliseconds should clamp to 1ms, got %v / %v / %v", derived.Discovery, derived.Ping, derived.Dead)
	}
	if derived.SnapshotChunk != mesh.SnapshotChunk {
		t.Errorf("SnapshotChunk = %d, want default %d", derived.SnapshotChunk, mesh.SnapshotChunk)
	}
	if !derived.VerifyAddress {
		t.Errorf("VerifyAddress = false, the default should be true")
	}
	config = load(t, nil, map[string]string{"MESH_VERIFY_ADDRESS": "false"})
	if config.Mesh().VerifyAddress {
		t.Errorf("VerifyAddress should follow the configuration and be false")
	}
}

// TestBridgeLimitsClamp covers the three clamps on connections and buffers.
func TestBridgeLimitsClamp(t *testing.T) {
	config := load(t, nil, map[string]string{
		"MAX_CONNS_PER_BRIDGE": "0",
		"MAX_CONNS_PER_TUNNEL": "0",
		"BUFFERED_BYTES_LIMIT": "0",
	})
	limits := config.BridgeLimits()
	want := service.BridgeLimits{ConnsPerBridge: 1, ConnsPerTunnel: 1, BufferedBytes: 1024 * 1024}
	if limits != want {
		t.Errorf("zero values should clamp to %+v, got %+v", want, limits)
	}
	config = load(t, nil, nil)
	want = service.BridgeLimits{ConnsPerBridge: 256, ConnsPerTunnel: 1024, BufferedBytes: 256 * 1024 * 1024}
	if config.BridgeLimits() != want {
		t.Errorf("defaults should be %+v, got %+v", want, config.BridgeLimits())
	}
}

// TestTimeoutsClamp covers clamping and defaults for both timeouts.
func TestTimeoutsClamp(t *testing.T) {
	config := load(t, nil, map[string]string{
		"CONNECTION_IDLE_TIMEOUT_MS": "0",
		"HALF_CLOSE_TIMEOUT_MS":      "0",
	})
	want := netpkg.Timeouts{Idle: time.Millisecond, HalfClose: time.Millisecond}
	if config.Timeouts() != want {
		t.Errorf("zero values should clamp to %+v, got %+v", want, config.Timeouts())
	}
	config = load(t, nil, nil)
	want = netpkg.Timeouts{Idle: 15 * time.Minute, HalfClose: time.Minute}
	if config.Timeouts() != want {
		t.Errorf("defaults should be %+v, got %+v", want, config.Timeouts())
	}
}

// TestRedactedString asserts that all eight secrets are redacted and non-secret
// fields are visible.
func TestRedactedString(t *testing.T) {
	secrets := map[string]string{
		"DATABASE_URL":         "mysql://user:password@host/db",
		"ACME_EAB_KID":         "kid-secret",
		"ACME_EAB_HMAC_KEY":    "hmac-secret",
		"ACME_ACCOUNT_KEY_JWK": "jwk-secret",
		"CLOUDFLARE_API_TOKEN": "cf-secret",
		"ANALYTICS_TOKEN":      "analytics-secret",
		"ADMIN_TOKEN":          "admin-secret",
		"INTERNAL_TOKEN":       "internal-secret",
	}
	config := load(t, nil, secrets)
	rendered := config.String()
	if got := strings.Count(rendered, redacted); got != len(secrets) {
		t.Errorf("redacted placeholder appears %d times, want %d: %s", got, len(secrets), rendered)
	}
	for key, value := range secrets {
		if strings.Contains(rendered, value) {
			t.Errorf("secret %s leaked into the output: %s", key, rendered)
		}
	}
	if !strings.Contains(rendered, "brand=selvage-tunnel") {
		t.Errorf("non-secret field should be visible: %s", rendered)
	}
	if !strings.Contains(rendered, "metrics-prefix=selvage_tunnel") {
		t.Errorf("non-secret field should be visible: %s", rendered)
	}
	if !strings.Contains(rendered, "region=local") {
		t.Errorf("non-secret field should be visible: %s", rendered)
	}
	empty := load(t, nil, nil)
	unset := empty.String()
	if !strings.Contains(unset, "database-url=<unset>") {
		t.Errorf("an unset secret should render as <unset>: %s", unset)
	}
}

// TestRequiredDatabaseURL checks that an empty or missing DATABASE_URL counts as unset.
func TestRequiredDatabaseURL(t *testing.T) {
	config := load(t, nil, nil)
	if _, err := config.RequiredDatabaseURL(); err == nil {
		t.Fatal("unset DATABASE_URL should fail")
	} else if err.Error() != "DATABASE_URL is not set" {
		t.Errorf("error = %q, want %q", err, "DATABASE_URL is not set")
	}
	config = load(t, nil, map[string]string{"DATABASE_URL": ""})
	if _, err := config.RequiredDatabaseURL(); err == nil {
		t.Fatal("empty DATABASE_URL should fail")
	}
	config = load(t, nil, map[string]string{"DATABASE_URL": "mysql://host/db"})
	value, err := config.RequiredDatabaseURL()
	if err != nil {
		t.Fatalf("non-empty DATABASE_URL should pass, got %v", err)
	}
	if value != "mysql://host/db" {
		t.Errorf("RequiredDatabaseURL() = %q", value)
	}
}

func TestEmptyEnvCountsAsPresent(t *testing.T) {
	config := load(t, nil, map[string]string{"FLY_APP_NAME": "app", "MESH_DNS": ""})
	if config.MeshDNS == nil {
		t.Fatal("MESH_DNS=\"\" should be an explicit empty string, not nil")
	}
	derived := config.Mesh()
	if derived.DNS != nil {
		t.Errorf("Mesh().DNS = %v, an explicit empty string should disable DNS", *derived.DNS)
	}
	if derived.MachineDNS != nil {
		t.Errorf("Mesh().MachineDNS = %v, an explicit empty string should yield none", *derived.MachineDNS)
	}
}

// TestNumberRanges covers negative values, overflow, and syntax errors.
func TestNumberRanges(t *testing.T) {
	cases := [][]string{
		{"--database-pool-size", "-1"},
		{"--database-pool-size", "4294967296"},
		{"--startup-db-timeout-ms", "-5"},
		{"--startup-db-timeout-ms", "abc"},
		{"--max-conns-per-bridge", "-1"},
		{"--issuance-concurrency", "1.5"},
	}
	for _, args := range cases {
		if _, err := Load(args, emptyEnv); err == nil {
			t.Errorf("Load(%q) should fail", args)
		}
	}
}

// TestUnexpectedArguments covers unknown flags, positional arguments, and leftovers
// after --.
func TestUnexpectedArguments(t *testing.T) {
	for _, args := range [][]string{
		{"--nope", "x"},
		{"serve"},
		{"--", "serve"},
	} {
		if _, err := Load(args, emptyEnv); err == nil {
			t.Errorf("Load(%q) should fail", args)
		} else if !strings.Contains(err.Error(), "unexpected argument") {
			t.Errorf("error for Load(%q) = %q, want it to contain \"unexpected argument\"", args, err)
		}
	}
	config := load(t, []string{"--domain=a.b"}, nil)
	if config.Domain != "a.b" {
		t.Errorf("--domain=a.b should equal --domain a.b, got %q", config.Domain)
	}
}
