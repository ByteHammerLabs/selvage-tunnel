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
		t.Fatalf("Load(%q) 返回错误: %v", args, err)
	}
	return config
}

// TestDefaultsMatchUpstream 逐项断言产品默认值（品牌层见 protocol.Brand）。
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
		t.Fatalf("默认值断言覆盖 %d 个字段，应为 60", len(cases))
	}
	for _, testCase := range cases {
		if !reflect.DeepEqual(testCase.got, testCase.want) {
			t.Errorf("%s = %#v，上游默认为 %#v", testCase.name, testCase.got, testCase.want)
		}
	}
	if config.Brand.Name != "selvage-tunnel" {
		t.Errorf("Brand.Name = %q，want selvage-tunnel", config.Brand.Name)
	}
	if config.MetricsPrefix != "selvage_tunnel" {
		t.Errorf("MetricsPrefix = %q，want selvage_tunnel", config.MetricsPrefix)
	}
}

// TestEnvOverridesDefaults 覆盖 env 回退到默认值之上的语义。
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
		t.Errorf("Domain = %q，env 应覆盖默认", config.Domain)
	}
	if config.HTTPListen != "off" {
		t.Errorf("HTTPListen = %q，env 应覆盖默认", config.HTTPListen)
	}
	if config.DatabasePoolSize != 10 {
		t.Errorf("DatabasePoolSize = %d，env 应覆盖默认", config.DatabasePoolSize)
	}
	if config.TLSListen != netip.MustParseAddrPort("[::]:9443") {
		t.Errorf("TLSListen = %v，env 应覆盖默认", config.TLSListen)
	}
	if config.Issuer != IssuerLocal {
		t.Errorf("Issuer = %v，env 应覆盖默认", config.Issuer)
	}
	if config.LogFormat != logging.FormatJSON {
		t.Errorf("LogFormat = %v，env 应覆盖默认", config.LogFormat)
	}
	if config.MeshVerifyAddress {
		t.Errorf("MeshVerifyAddress = true，env 应覆盖默认")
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
		t.Fatalf("LoadBrand(upstream): %v", err)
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
		t.Errorf("upstream profile = domain %q brand %q", upstream.Domain, upstream.Brand.Name)
	}
}

// TestUpstreamCompatDefaults restores the upstream profile explicitly.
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

// TestFlagBeatsEnv flag 与 env 同时给出时，flag 胜。
func TestFlagBeatsEnv(t *testing.T) {
	config := load(t, []string{"--domain", "from-flag", "--database-pool-size=7"}, map[string]string{
		"SELVAGE_DOMAIN":     "from-env",
		"DATABASE_POOL_SIZE": "50",
	})
	if config.Domain != "from-flag" {
		t.Errorf("Domain = %q，flag 应覆盖 env", config.Domain)
	}
	if config.DatabasePoolSize != 7 {
		t.Errorf("DatabasePoolSize = %d，flag 应覆盖 env", config.DatabasePoolSize)
	}
}

// TestKebabLongNames 锁定全部长名，防止手写漂移。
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
		t.Fatalf("Flags() 返回 %d 项，上游为 %d 项", len(flags), len(want))
	}
	for i, flag := range flags {
		if flag.Long != want[i] {
			t.Errorf("Flags()[%d].Long = %q，应为 %q", i, flag.Long, want[i])
		}
		if strings.Contains(flag.Long, "_") || flag.Long != strings.ToLower(flag.Long) {
			t.Errorf("长名 %q 不是 kebab 小写", flag.Long)
		}
		if flag.Env == "" {
			t.Errorf("长名 %q 缺 env 变量名", flag.Long)
		}
	}
}

// TestBoolishValues 覆盖 clap 的 `BoolishValueParser` 取值集合与「必须带值」语义。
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
			t.Errorf("--proxy-protocol %s = %v，应为 %v", testCase.value, config.ProxyProtocol, testCase.want)
		}
	}
	if _, err := Load([]string{"--proxy-protocol"}, emptyEnv); err == nil {
		t.Fatal("--proxy-protocol 不带值应报错（上游 ArgAction::Set 必须带值）")
	} else if !strings.Contains(err.Error(), "a value is required") {
		t.Errorf("不带值的错误 = %q，应含 \"a value is required\"", err)
	}
	if _, err := Load([]string{"--proxy-protocol", "maybe"}, emptyEnv); err == nil {
		t.Fatal("--proxy-protocol maybe 应报错")
	} else if !strings.Contains(err.Error(), "invalid value") {
		t.Errorf("非法布尔值的错误 = %q，应含 \"invalid value\"", err)
	}
}

// TestEnumValuesAndErrors 覆盖三个枚举与 `log-format` 的取值与错误文案。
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
			t.Errorf("--%s %s 未被接受", testCase.name, testCase.value)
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
			t.Fatalf("--%s %s 应报错", testCase.name, testCase.value)
		}
		if !strings.Contains(err.Error(), testCase.want) {
			t.Errorf("--%s %s 的错误 = %q，应列出取值 %q", testCase.name, testCase.value, err, testCase.want)
		}
	}
}

// TestRequiresTLSPair 覆盖 clap 的 `requires` 双向约束，env 提供的也算出现。
func TestRequiresTLSPair(t *testing.T) {
	if _, err := Load([]string{"--tls-cert-file", "/certs/cert.pem"}, emptyEnv); err == nil {
		t.Fatal("只给 cert 应报错")
	} else if !strings.Contains(err.Error(), "--tls-key-file") {
		t.Errorf("错误 = %q，应指向 --tls-key-file", err)
	}
	if _, err := Load([]string{"--tls-key-file", "/certs/key.pem"}, emptyEnv); err == nil {
		t.Fatal("只给 key 应报错")
	} else if !strings.Contains(err.Error(), "--tls-cert-file") {
		t.Errorf("错误 = %q，应指向 --tls-cert-file", err)
	}
	config := load(t, []string{"--tls-cert-file", "/certs/cert.pem", "--tls-key-file", "/certs/key.pem"}, nil)
	if config.TLSCertFile == nil || *config.TLSCertFile != "/certs/cert.pem" {
		t.Errorf("TLSCertFile = %v", config.TLSCertFile)
	}
	if config.TLSKeyFile == nil || *config.TLSKeyFile != "/certs/key.pem" {
		t.Errorf("TLSKeyFile = %v", config.TLSKeyFile)
	}
	if _, err := Load(nil, envOf(map[string]string{"TLS_CERT_FILE": "/certs/cert.pem"})); err == nil {
		t.Fatal("env 只给 cert 也应报错")
	}
	if _, err := Load(nil, envOf(map[string]string{
		"TLS_CERT_FILE": "/certs/cert.pem",
		"TLS_KEY_FILE":  "/certs/key.pem",
	})); err != nil {
		t.Errorf("env 同时给出两边应通过，得到 %v", err)
	}
}

// TestSocketAddrAndIPParsing 覆盖解析期即校验的地址字段。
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
			t.Errorf("Load(%q) 应报错", args)
		}
	}
}

// TestDelimitedLists 覆盖 `value_delimiter = ','` 的切分、累积与空项保留。
func TestDelimitedLists(t *testing.T) {
	config := load(t, []string{"--mesh-peers", "a:1,b:2", "--mesh-peers", "c:3"}, nil)
	want := []string{"a:1", "b:2", "c:3"}
	if !reflect.DeepEqual(config.MeshPeers, want) {
		t.Errorf("MeshPeers = %q，应为 %q", config.MeshPeers, want)
	}
	config = load(t, nil, map[string]string{"MESH_PEERS": "x:1,y:2"})
	if !reflect.DeepEqual(config.MeshPeers, []string{"x:1", "y:2"}) {
		t.Errorf("env MeshPeers = %q", config.MeshPeers)
	}
	config = load(t, []string{"--mesh-peers", "a,,b"}, nil)
	if !reflect.DeepEqual(config.MeshPeers, []string{"a", "", "b"}) {
		t.Errorf("MeshPeers = %q，空项应保留（由 Mesh() 过滤）", config.MeshPeers)
	}
	if peers := config.Mesh().Peers; !reflect.DeepEqual(peers, []string{"a", "b"}) {
		t.Errorf("Mesh().Peers = %q，空项应被过滤", peers)
	}
	config = load(t, []string{"--trusted-proxy-ranges", "10.0.0.0/8,192.168.0.0/16"}, nil)
	if !reflect.DeepEqual(config.TrustedProxyRanges, []string{"10.0.0.0/8", "192.168.0.0/16"}) {
		t.Errorf("TrustedProxyRanges = %q", config.TrustedProxyRanges)
	}
}

// TestMeshDerivation 覆盖 `mesh()` 的 DNS 四态、机器名模板、周期夹紧与默认快照块。
func TestMeshDerivation(t *testing.T) {
	cases := []struct {
		name           string
		values         map[string]string
		wantDNS        *string
		wantMachineDNS *string
	}{
		{"都未设", nil, nil, nil},
		{"只有应用名", map[string]string{"FLY_APP_NAME": "app"}, stringPointer("app.internal"), stringPointer("{}.vm.app.internal")},
		{"应用名为空", map[string]string{"FLY_APP_NAME": ""}, nil, nil},
		{"显式空 DNS", map[string]string{"FLY_APP_NAME": "app", "MESH_DNS": ""}, nil, nil},
		{"显式 off", map[string]string{"FLY_APP_NAME": "app", "MESH_DNS": "off"}, nil, nil},
		{"显式名字", map[string]string{"FLY_APP_NAME": "app", "MESH_DNS": "peers.internal"}, stringPointer("peers.internal"), nil},
	}
	for _, testCase := range cases {
		config := load(t, nil, testCase.values)
		derived := config.Mesh()
		if !reflect.DeepEqual(derived.DNS, testCase.wantDNS) {
			t.Errorf("%s: Mesh().DNS = %v，应为 %v", testCase.name, derived.DNS, testCase.wantDNS)
		}
		if !reflect.DeepEqual(derived.MachineDNS, testCase.wantMachineDNS) {
			t.Errorf("%s: Mesh().MachineDNS = %v，应为 %v", testCase.name, derived.MachineDNS, testCase.wantMachineDNS)
		}
	}
	config := load(t, nil, map[string]string{
		"MESH_DISCOVERY_MS": "0",
		"MESH_PING_MS":      "0",
		"MESH_DEAD_MS":      "0",
	})
	derived := config.Mesh()
	if derived.Discovery != time.Millisecond || derived.Ping != time.Millisecond || derived.Dead != time.Millisecond {
		t.Errorf("零毫秒应夹紧为 1ms，得到 %v / %v / %v", derived.Discovery, derived.Ping, derived.Dead)
	}
	if derived.SnapshotChunk != mesh.SnapshotChunk {
		t.Errorf("SnapshotChunk = %d，应为上游默认 %d", derived.SnapshotChunk, mesh.SnapshotChunk)
	}
	if !derived.VerifyAddress {
		t.Errorf("VerifyAddress = false，上游默认 true")
	}
	config = load(t, nil, map[string]string{"MESH_VERIFY_ADDRESS": "false"})
	if config.Mesh().VerifyAddress {
		t.Errorf("VerifyAddress 应跟随配置为 false")
	}
}

// TestBridgeLimitsClamp 覆盖连接数与缓冲的三处夹紧。
func TestBridgeLimitsClamp(t *testing.T) {
	config := load(t, nil, map[string]string{
		"MAX_CONNS_PER_BRIDGE": "0",
		"MAX_CONNS_PER_TUNNEL": "0",
		"BUFFERED_BYTES_LIMIT": "0",
	})
	limits := config.BridgeLimits()
	want := service.BridgeLimits{ConnsPerBridge: 1, ConnsPerTunnel: 1, BufferedBytes: 1024 * 1024}
	if limits != want {
		t.Errorf("零值应夹紧为 %+v，得到 %+v", want, limits)
	}
	config = load(t, nil, nil)
	want = service.BridgeLimits{ConnsPerBridge: 256, ConnsPerTunnel: 1024, BufferedBytes: 256 * 1024 * 1024}
	if config.BridgeLimits() != want {
		t.Errorf("默认值应为 %+v，得到 %+v", want, config.BridgeLimits())
	}
}

// TestTimeoutsClamp 覆盖两个超时的夹紧与默认值。
func TestTimeoutsClamp(t *testing.T) {
	config := load(t, nil, map[string]string{
		"CONNECTION_IDLE_TIMEOUT_MS": "0",
		"HALF_CLOSE_TIMEOUT_MS":      "0",
	})
	want := netpkg.Timeouts{Idle: time.Millisecond, HalfClose: time.Millisecond}
	if config.Timeouts() != want {
		t.Errorf("零值应夹紧为 %+v，得到 %+v", want, config.Timeouts())
	}
	config = load(t, nil, nil)
	want = netpkg.Timeouts{Idle: 15 * time.Minute, HalfClose: time.Minute}
	if config.Timeouts() != want {
		t.Errorf("默认值应为 %+v，得到 %+v", want, config.Timeouts())
	}
}

// TestRedactedString 断言 8 个 secret 全部脱敏、非 secret 可见。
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
		t.Errorf("脱敏占位出现 %d 次，应为 %d 次: %s", got, len(secrets), rendered)
	}
	for key, value := range secrets {
		if strings.Contains(rendered, value) {
			t.Errorf("secret %s 的值泄漏到输出: %s", key, rendered)
		}
	}
	if !strings.Contains(rendered, "brand=selvage-tunnel") {
		t.Errorf("非 secret 字段应可见: %s", rendered)
	}
	if !strings.Contains(rendered, "metrics-prefix=selvage_tunnel") {
		t.Errorf("非 secret 字段应可见: %s", rendered)
	}
	if !strings.Contains(rendered, "region=local") {
		t.Errorf("非 secret 字段应可见: %s", rendered)
	}
	empty := load(t, nil, nil)
	unset := empty.String()
	if !strings.Contains(unset, "database-url=<unset>") {
		t.Errorf("未设的 secret 应渲染为 <unset>: %s", unset)
	}
}

// TestRequiredDatabaseURL 对齐上游 `main::database_url()` 的「空即未设」。
func TestRequiredDatabaseURL(t *testing.T) {
	config := load(t, nil, nil)
	if _, err := config.RequiredDatabaseURL(); err == nil {
		t.Fatal("未设 DATABASE_URL 应报错")
	} else if err.Error() != "DATABASE_URL is not set" {
		t.Errorf("错误 = %q，应为 %q", err, "DATABASE_URL is not set")
	}
	config = load(t, nil, map[string]string{"DATABASE_URL": ""})
	if _, err := config.RequiredDatabaseURL(); err == nil {
		t.Fatal("空 DATABASE_URL 应报错")
	}
	config = load(t, nil, map[string]string{"DATABASE_URL": "mysql://host/db"})
	value, err := config.RequiredDatabaseURL()
	if err != nil {
		t.Fatalf("非空 DATABASE_URL 应通过，得到 %v", err)
	}
	if value != "mysql://host/db" {
		t.Errorf("RequiredDatabaseURL() = %q", value)
	}
}

func TestEmptyEnvCountsAsPresent(t *testing.T) {
	config := load(t, nil, map[string]string{"FLY_APP_NAME": "app", "MESH_DNS": ""})
	if config.MeshDNS == nil {
		t.Fatal("MESH_DNS=\"\" 应表达为显式空串（非 nil）")
	}
	derived := config.Mesh()
	if derived.DNS != nil {
		t.Errorf("Mesh().DNS = %v，显式空串应关掉 DNS", *derived.DNS)
	}
	if derived.MachineDNS != nil {
		t.Errorf("Mesh().MachineDNS = %v，显式空串时不应给出", *derived.MachineDNS)
	}
}

// TestNumberRanges 覆盖数值域的负号、溢出与语法错误。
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
			t.Errorf("Load(%q) 应报错", args)
		}
	}
}

// TestUnexpectedArguments 覆盖未知 flag、位置参数与 `--` 之后的残留。
func TestUnexpectedArguments(t *testing.T) {
	for _, args := range [][]string{
		{"--nope", "x"},
		{"serve"},
		{"--", "serve"},
	} {
		if _, err := Load(args, emptyEnv); err == nil {
			t.Errorf("Load(%q) 应报错", args)
		} else if !strings.Contains(err.Error(), "unexpected argument") {
			t.Errorf("Load(%q) 的错误 = %q，应含 \"unexpected argument\"", args, err)
		}
	}
	config := load(t, []string{"--domain=a.b"}, nil)
	if config.Domain != "a.b" {
		t.Errorf("--domain=a.b 应等价 --domain a.b，得到 %q", config.Domain)
	}
}
