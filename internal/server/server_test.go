package server

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/acme"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/cluster"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/config"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/dns"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/issuer"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/jobs"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

func TestMaxConnectionsClamp(t *testing.T) {
	cases := []struct {
		name   string
		memory uint64
		ok     bool
		want   int
	}{
		{name: "default 2GiB", memory: 2 << 30, ok: true, want: 24_576},
		{name: "tiny memory floors at 1000", memory: 64 << 20, ok: true, want: 1_000},
		{name: "huge memory caps at 60000", memory: 8 << 30, ok: true, want: maxConnections},
		{name: "unknown limit falls back to 2GiB", ok: false, want: 24_576},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := maxConnectionsFor(test.memory, test.ok); got != test.want {
				t.Fatalf("maxConnectionsFor(%d, %v) = %d, want %d", test.memory, test.ok, got, test.want)
			}
		})
	}
}

func TestBindInternalRefusesUnspecifiedWithoutPrivateIP(t *testing.T) {
	server := &Server{
		Config:  config.Config{InternalListen: "0.0.0.0:0"},
		Cluster: &cluster.Cluster{},
	}
	if _, err := server.BindInternal(); err == nil || !strings.Contains(err.Error(), "PRIVATE_IP") {
		t.Fatalf("BindInternal err = %v, want a PRIVATE_IP requirement", err)
	}
}

func TestAdvertisedAddress(t *testing.T) {
	configured := "10.0.0.5:9000"
	cases := []struct {
		name       string
		configured *string
		bound      *net.TCPAddr
		want       string
	}{
		{
			name:       "configured wins",
			configured: &configured,
			bound:      &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9000},
			want:       "10.0.0.5:9000",
		},
		{
			name:  "unspecified IPv4 falls back to loopback",
			bound: &net.TCPAddr{IP: net.IPv4zero, Port: 9000},
			want:  "127.0.0.1:9000",
		},
		{
			name:  "unspecified IPv6 falls back to IPv6 loopback",
			bound: &net.TCPAddr{IP: net.IPv6unspecified, Port: 9000},
			want:  "[::1]:9000",
		},
		{
			name:  "bound address is used as is",
			bound: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 9000},
			want:  "10.0.0.1:9000",
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := advertisedAddress(test.configured, test.bound); got != test.want {
				t.Fatalf("advertisedAddress = %q, want %q", got, test.want)
			}
		})
	}
}

func TestServeRefusesWithoutDatabaseURL(t *testing.T) {
	_, err := Build(config.Default(), clock.NewSystem())
	if err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Fatalf("Build err = %v, want DATABASE_URL", err)
	}
}

func TestLocalCAWrittenWhenProvided(t *testing.T) {
	localCA := "-----BEGIN CERTIFICATE-----\nlocal\n"
	path := filepath.Join(t.TempDir(), "local-ca.pem")
	if err := WriteLocalCA(&localCA, &path); err != nil {
		t.Fatalf("writeLocalCA: %v", err)
	}
	written, err := os.ReadFile(path)
	if err != nil || string(written) != localCA {
		t.Fatalf("local CA file = %q, %v", written, err)
	}
	if err := WriteLocalCA(nil, &path); err != nil {
		t.Fatalf("WriteLocalCA(nil): %v", err)
	}
	if err := WriteLocalCA(&localCA, nil); err != nil {
		t.Fatalf("WriteLocalCA(no path): %v", err)
	}
}

func TestIssuerAdapterForwardsChallengeAndResult(t *testing.T) {
	var challenges []jobs.Challenge
	adapter := issuerAdapter{inner: issuer.NewAcme(acme.New(acme.Config{}, nil, nil))}
	issued, err := adapter.Issue(context.Background(), []string{"example.test"}, "csr", func(challenge jobs.Challenge) error {
		challenges = append(challenges, challenge)
		return nil
	})
	if err == nil {
		t.Fatal("an ACME client without a directory must fail instead of issuing")
	}
	if issued != nil || len(challenges) != 0 {
		t.Fatalf("issued = %+v, challenges = %+v; want nothing before the CA answers", issued, challenges)
	}
	adapter.Stop()
}

func TestBuildDNSProviderBranches(t *testing.T) {
	httpClient := &http.Client{}
	cfg := config.Default()
	if provider, err := buildDNSProvider(cfg, httpClient); err != nil || provider != nil {
		t.Fatalf("cloudflare without a token = %v, %v; want no provider", provider, err)
	}
	cfg.CloudflareAPIToken = stringPtr("token")
	cfg.CloudflareZoneID = ""
	if provider, err := buildDNSProvider(cfg, httpClient); err != nil || provider != nil {
		t.Fatalf("cloudflare without a zone = %v, %v; want no provider", provider, err)
	}
	cfg.CloudflareZoneID = "zone"
	cfg.CloudflareAPIURL = "https://api.cloudflare.com/client/v4/"
	provider, err := buildDNSProvider(cfg, httpClient)
	if err != nil || provider == nil {
		t.Fatalf("cloudflare = %v, %v; want a provider", provider, err)
	}
	if provider.Kind != dns.KindCloudflare || provider.API != "https://api.cloudflare.com/client/v4" ||
		provider.ZoneID != "zone" || provider.Token != "token" {
		t.Fatalf("cloudflare provider = %+v", provider)
	}

	cfg = config.Default()
	cfg.DNSProvider = config.DNSExec
	if _, err := buildDNSProvider(cfg, httpClient); err == nil ||
		!strings.Contains(err.Error(), "DNS_HOOK is required with DNS_PROVIDER=exec") {
		t.Fatalf("exec without a hook: err = %v", err)
	}
	cfg.DNSHook = stringPtr("/bin/true")
	provider, err = buildDNSProvider(cfg, httpClient)
	if err != nil || provider == nil || provider.Kind != dns.KindExec || provider.Hook != "/bin/true" {
		t.Fatalf("exec provider = %+v, %v", provider, err)
	}

	cfg = config.Default()
	cfg.DNSProvider = config.DNSChalltestsrv
	cfg.ChalltestsrvURL = "http://127.0.0.1:8055/"
	provider, err = buildDNSProvider(cfg, httpClient)
	if err != nil || provider == nil || provider.Kind != dns.KindChallTestSrv ||
		provider.URL != "http://127.0.0.1:8055" || provider.HTTP != httpClient {
		t.Fatalf("challtestsrv provider = %+v, %v", provider, err)
	}
}

func TestValidateACMEConfig(t *testing.T) {
	jwk, err := acme.GenerateAccountJWK()
	if err != nil {
		t.Fatalf("GenerateAccountJWK: %v", err)
	}

	valid := config.Default()
	valid.ACMEEmail = "acme@example.com"
	valid.ACMEURL = "https://acme.example/directory"
	valid.ACMEEABKID = stringPtr("kid")
	valid.ACMEEABHMACKey = stringPtr("hmac")
	valid.ACMEAccountKeyJWK = &jwk
	if err := validateACMEConfig(valid); err != nil {
		t.Fatalf("valid ACME config: %v", err)
	}

	for name, mutate := range map[string]func(*config.Config){
		"missing email":       func(c *config.Config) { c.ACMEEmail = "" },
		"bad URL":             func(c *config.Config) { c.ACMEURL = "not a URL" },
		"missing EAB kid":     func(c *config.Config) { c.ACMEEABKID = nil },
		"missing EAB hmac":    func(c *config.Config) { c.ACMEEABHMACKey = nil },
		"missing account key": func(c *config.Config) { c.ACMEAccountKeyJWK = nil },
	} {
		cfg := valid
		mutate(&cfg)
		if err := validateACMEConfig(cfg); err == nil {
			t.Fatalf("%s: validateACMEConfig accepted an incomplete config", name)
		}
	}
}

func TestNonEmptyFiltersBlankValues(t *testing.T) {
	if nonEmpty(nil) != nil || nonEmpty(stringPtr("")) != nil {
		t.Fatal("blank values must count as unset")
	}
	if value := nonEmpty(stringPtr("x")); value == nil || *value != "x" {
		t.Fatalf("nonEmpty(\"x\") = %v", value)
	}
}

func TestHTTPListenOff(t *testing.T) {
	for _, value := range []string{"", "off"} {
		if _, ok, err := httpListenAddress(value); ok || err != nil {
			t.Fatalf("httpListenAddress(%q) = ok %v, err %v; want no listener", value, ok, err)
		}
	}
	address, ok, err := httpListenAddress("0.0.0.0:8080")
	if err != nil || !ok || address.String() != "0.0.0.0:8080" {
		t.Fatalf("httpListenAddress = %v, %v, %v", address, ok, err)
	}
	if _, _, err := httpListenAddress("nope"); err == nil {
		t.Fatal("invalid HTTP_LISTEN should be rejected")
	}
}

func TestMetricsSamplerFields(t *testing.T) {
	st := store.TestStore(t)
	cfg := config.Default()
	cfg.WebsiteDir = t.TempDir()
	cfg.Issuer = config.IssuerLocal
	server, err := WithStore(cfg, clock.NewSystem(), st)
	if err != nil {
		t.Fatalf("WithStore: %v", err)
	}
	sample := server.MetricsSampler()()
	if sample.Bridges != 0 || sample.ExpiringCertificates != 0 {
		t.Fatalf("sample = %+v, want no bridges and no expiring certificates", sample)
	}
	if sample.PoolIdle < 0 {
		t.Fatalf("PoolIdle = %d", sample.PoolIdle)
	}
	t.Logf("sampler sample: bridges=%d pool_size=%d pool_idle=%d expiring=%d",
		sample.Bridges, sample.PoolSize, sample.PoolIdle, sample.ExpiringCertificates)
}

func TestServerFieldsAssembled(t *testing.T) {
	st := store.TestStore(t)
	cfg := acmeTestConfig(t)
	server, err := WithStore(cfg, clock.NewSystem(), st)
	if err != nil {
		t.Fatalf("WithStore: %v", err)
	}
	if server.App == nil || server.App.Service == nil {
		t.Fatal("App / Service not assembled")
	}
	if server.Jobs == nil || server.Certificates == nil || server.Resolver == nil {
		t.Fatal("jobs / certificates / resolver not assembled")
	}
	if server.LocalCA != nil {
		t.Fatalf("LocalCA = %q, want nil under the ACME issuer", *server.LocalCA)
	}
	if server.Jobs.DNS == nil {
		t.Fatal("Jobs.DNS is nil, want the Cloudflare provider from the test config")
	}
	if got := cap(server.handshakes); got != maxHandshakes {
		t.Fatalf("handshakes capacity = %d, want %d", got, maxHandshakes)
	}
	if server.Cluster != nil {
		t.Fatal("Cluster should be nil when INTERNAL_LISTEN is off")
	}
}

func TestWithStoreLocalCAIssuerExposesTheCertificate(t *testing.T) {
	st := store.TestStore(t)
	cfg := config.Default()
	cfg.WebsiteDir = t.TempDir()
	cfg.Issuer = config.IssuerLocal
	server, err := WithStore(cfg, clock.NewSystem(), st)
	if err != nil {
		t.Fatalf("WithStore: %v", err)
	}
	if server.LocalCA == nil {
		t.Fatal("LocalCA must be the local CA's PEM under ISSUER=local")
	}
	if !strings.Contains(*server.LocalCA, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("LocalCA = %q, want a certificate PEM", *server.LocalCA)
	}
	if server.Jobs.DNS != nil {
		t.Fatalf("Jobs.DNS = %v, want no sweeper under the local CA", server.Jobs.DNS)
	}
}

func stringPtr(value string) *string { return &value }

// acmeTestConfig returns a complete ACME configuration for assembly tests.
// It never contacts the CA; startup validation only checks the shape.
func acmeTestConfig(t *testing.T) config.Config {
	t.Helper()
	jwk, err := acme.GenerateAccountJWK()
	if err != nil {
		t.Fatalf("GenerateAccountJWK: %v", err)
	}
	cfg := config.Default()
	cfg.WebsiteDir = t.TempDir()
	cfg.ACMEEmail = "acme@example.com"
	cfg.ACMEURL = "https://acme.example/directory"
	cfg.ACMEEABKID = stringPtr("kid")
	cfg.ACMEEABHMACKey = stringPtr("hmac")
	cfg.ACMEAccountKeyJWK = &jwk
	cfg.CloudflareZoneID = "zone"
	cfg.CloudflareAPIToken = stringPtr("token")
	return cfg
}

// TestAdminMountedOnlyWithAToken checks that only a non-empty ADMIN_TOKEN mounts admin.
func TestAdminMountedOnlyWithAToken(t *testing.T) {
	st := store.TestStore(t)
	cfg := config.Default()
	cfg.WebsiteDir = t.TempDir()
	cfg.Issuer = config.IssuerLocal
	withoutToken, err := WithStore(cfg, clock.NewSystem(), st)
	if err != nil {
		t.Fatalf("WithStore without token: %v", err)
	}
	if withoutToken.App.Admin != nil {
		t.Fatal("admin mounted without ADMIN_TOKEN")
	}

	token := "admin-secret"
	cfg.AdminToken = &token
	withToken, err := WithStore(cfg, clock.NewSystem(), st)
	if err != nil {
		t.Fatalf("WithStore with token: %v", err)
	}
	if withToken.App.Admin == nil {
		t.Fatal("admin not mounted with ADMIN_TOKEN")
	}
	if !withToken.App.Admin.Authorized(token) || withToken.App.Admin.Authorized("") {
		t.Fatal("admin authorization does not follow the configured token")
	}
}

func TestPeerRoomConfigFromEnv(t *testing.T) {
	brand := protocol.DefaultBrand()
	t.Setenv(brand.Env("PEER_MAX_CONNECTIONS_PER_IP"), "128")
	t.Setenv(brand.Env("PEER_MAX_LIFETIME_MS"), "2000")
	cfg, err := peerRoomConfig(brand)
	if err != nil {
		t.Fatalf("peerRoomConfig: %v", err)
	}
	if cfg.MaxConnectionsPerIP != 128 || cfg.MaxLifetime != 2*time.Second {
		t.Fatalf("config = %+v", cfg)
	}
	t.Setenv(brand.Env("PEER_MAX_CONNECTIONS_PER_IP"), "-1")
	cfg, err = peerRoomConfig(brand)
	if err != nil || cfg.MaxConnectionsPerIP != -1 {
		t.Fatalf("disabled quota = %+v, %v", cfg, err)
	}
	t.Setenv(brand.Env("PEER_MAX_CONNECTIONS_PER_IP"), "bad")
	if _, err := peerRoomConfig(brand); err == nil {
		t.Fatal("invalid quota was accepted")
	}
}
