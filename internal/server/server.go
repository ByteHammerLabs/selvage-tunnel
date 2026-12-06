package server

import (
	"context"
	cryptotls "crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/acme"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/analytics"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/api/admin"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/bridge"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/cluster"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/config"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/dns"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/issuer"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/jobs"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/limits"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/logging"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
	selvagenet "github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/peerroom"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/relay"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/tls"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/website"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// Version is shared by the `User-Agent` header and `--version`.
// Builds may inject it with `-X github.com/ByteHammerLabs/selvage-tunnel/internal/server.Version=...`; the default is `dev`.
var Version = "dev"

const (
	// connectionMemory is the estimated memory of one public connection.
	connectionMemory uint64 = 64 * 1024
	// maxConnections is the public connection limit.
	maxConnections = 60_000
	// maxHandshakes is the number of concurrent API TLS handshakes.
	maxHandshakes = 256
	// handshakeQueueTimeout bounds the wait for a handshake slot; beyond it the connection is closed.
	handshakeQueueTimeout = 1 * time.Second
	// handshakeSlotHold is when a handshake releases its slot; the slow client keeps waiting afterwards.
	handshakeSlotHold = 1 * time.Second
	// closeTimeout is the window for HTTP connections to finish during shutdown.
	closeTimeout = 10 * time.Second
	// handshakeTimeout is the limit for a single TLS handshake.
	handshakeTimeout = 10 * time.Second
)

// Server assembles the layers into a process and holds the slots needed for listening.
type Server struct {
	// App is the HTTP surface (routes, website, stats, and the drain switch).
	App *api.App
	// Peer is the in-memory manager for P2P peer rooms and relays; Run closes it during shutdown.
	Peer *peerroom.Manager
	// Jobs is the job scheduler and lease tracking.
	Jobs *jobs.Jobs
	// Certificates loads and renews the API domain certificate.
	Certificates *jobs.ServerCertificates
	// Resolver holds the current API domain certificate in memory.
	Resolver *tls.ServerCertificate
	// Cluster is set only when `INTERNAL_LISTEN` is configured.
	Cluster *cluster.Cluster
	// Config is the parsed configuration.
	Config config.Config
	// LocalCA is set only under the local CA issuer: it is the local CA certificate PEM written to `LOCAL_CA_FILE`.
	LocalCA *string
	// Issuer is the assembled issuer; tests use it to observe how often the local CA signed.
	Issuer *issuer.Issuer
	// handshakes holds the API handshake slots (capacity `maxHandshakes`).
	handshakes chan struct{}
	// trustedProxies decides whether a TCP peer may supply a PROXY header.
	trustedProxies limits.TrustedProxies
}

// userAgentTransport adds the brand's fixed `User-Agent` (`<server-prefix>/<version>`) to every request.
type userAgentTransport struct {
	base  http.RoundTripper
	agent string
}

// RoundTrip implements http.RoundTripper.
func (t *userAgentTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	if clone.Header.Get("User-Agent") == "" {
		clone.Header.Set("User-Agent", t.agent)
	}
	return t.base.RoundTrip(clone)
}

func newHTTPClient(extra *string, brand protocol.Brand) (*http.Client, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if extra != nil && *extra != "" {
		pem, err := os.ReadFile(*extra)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", *extra, err)
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("reading %s: no certificate found", *extra)
		}
	}
	transport := &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		ForceAttemptHTTP2: true,
		TLSClientConfig: &cryptotls.Config{
			RootCAs:    roots,
			MinVersion: cryptotls.VersionTLS12,
		},
	}
	if brand.ServerUserAgent == "" {
		brand = protocol.DefaultBrand()
	}
	return &http.Client{Transport: &userAgentTransport{
		base:  transport,
		agent: brand.ServerUserAgentFor(Version),
	}}, nil
}

// issuerAdapter connects `internal/issuer`'s `Issue` result to the `jobs.Issuer` contract.
// The conversion happens only in the assembly layer: `internal/issuer` does not import
// `internal/jobs`, so the dependency direction stays one-way.
type issuerAdapter struct {
	inner *issuer.Issuer
}

// Issue forwards `onChallenge` and narrows `acme.Issued` to `jobs.Issued`.
func (adapter issuerAdapter) Issue(
	ctx context.Context,
	identifiers []string,
	csr string,
	onChallenge func(jobs.Challenge) error,
) (*jobs.Issued, error) {
	issued, err := adapter.inner.Issue(ctx, identifiers, csr, func(challenge acme.Challenge) error {
		return onChallenge(jobs.Challenge{Token: challenge.Token, Key: challenge.Key})
	})
	if err != nil {
		return nil, err
	}
	return &jobs.Issued{Certificate: issued.Certificate, Chain: issued.Chain, Expiry: issued.Expiry}, nil
}

// Stop cancels the in-flight attempt on the Acme branch; the Local branch is a no-op.
func (adapter issuerAdapter) Stop() { adapter.inner.Stop() }

// validateACMEConfig fails fast when ISSUER=acme cannot possibly issue
// certificates. Upstream acme.rs requires EAB unconditionally; keep that parity
// and make missing settings visible at startup instead of at first issuance.
func validateACMEConfig(cfg config.Config) error {
	if strings.TrimSpace(cfg.ACMEEmail) == "" {
		return errors.New("ISSUER=acme requires ACME_EMAIL")
	}
	parsed, err := url.Parse(cfg.ACMEURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return fmt.Errorf("ACME_URL %q is not a valid http(s) URL", cfg.ACMEURL)
	}
	if nonEmpty(cfg.ACMEEABKID) == nil || nonEmpty(cfg.ACMEEABHMACKey) == nil {
		return errors.New("ISSUER=acme requires ACME_EAB_KID and ACME_EAB_HMAC_KEY (ZeroSSL EAB); set both, or use ISSUER=local for a lab")
	}
	if err := acme.ValidateAccountKey(cfg.ACMEAccountKeyJWK); err != nil {
		return fmt.Errorf("ISSUER=acme requires a valid ACME_ACCOUNT_KEY_JWK (%w); run `selvage-tunnel-server account-key` to generate one", err)
	}
	return nil
}

// buildDNSProvider follows the three config.dns_provider branches: Cloudflare
// without a token or zone yields no provider, Exec without a hook fails, and
// ChallTestSrv always has a provider. A nil return means issuance uses no DNS provider.
func buildDNSProvider(cfg config.Config, httpClient *http.Client) (*dns.Provider, error) {
	switch cfg.DNSProvider {
	case config.DNSExec:
		if cfg.DNSHook == nil || *cfg.DNSHook == "" {
			return nil, errors.New("DNS_HOOK is required with DNS_PROVIDER=exec")
		}
		provider := dns.NewExec(*cfg.DNSHook)
		return &provider, nil
	case config.DNSChalltestsrv:
		provider := dns.NewChallTestSrv(httpClient, strings.TrimRight(cfg.ChalltestsrvURL, "/"))
		return &provider, nil
	default:
		if cfg.CloudflareAPIToken == nil || *cfg.CloudflareAPIToken == "" || cfg.CloudflareZoneID == "" {
			return nil, nil
		}
		provider := dns.NewCloudflare(
			httpClient,
			strings.TrimRight(cfg.CloudflareAPIURL, "/"),
			cfg.CloudflareZoneID,
			*cfg.CloudflareAPIToken,
		)
		return &provider, nil
	}
}

// nonEmpty treats an empty string as unset.
func nonEmpty(value *string) *string {
	if value == nil || *value == "" {
		return nil
	}
	return value
}

// Build validates `DATABASE_URL`, connects to the database, waits for it to become ready, and assembles the server.
func Build(cfg config.Config, clk clock.Clock) (*Server, error) {
	url, err := cfg.RequiredDatabaseURL()
	if err != nil {
		return nil, err
	}
	st, err := store.Connect(url, cfg.DatabasePoolSize, store.WithOperationHook(metrics.DBOperation))
	if err != nil {
		return nil, fmt.Errorf("connecting to the database: %w", err)
	}
	// Do not listen until the database answers, so health checks fail and traffic moves to another machine.
	var limit *time.Duration
	if cfg.StartupDBTimeoutMS > 0 {
		value := time.Duration(cfg.StartupDBTimeoutMS) * time.Millisecond
		limit = &value
	}
	if err := st.WaitReady(context.Background(), limit); err != nil {
		logging.Log("error", "the database is not available, exiting", map[string]any{"error": err.Error()})
		_ = st.Close()
		return nil, err
	}
	return WithStore(cfg, clk, st)
}

// WithStore assembles the layers in their dependency order.
// peerRoomConfig applies optional peerroom limits from the brand environment.
// A negative PEER_MAX_CONNECTIONS_PER_IP disables the per-IP quota.
func peerRoomConfig(brand protocol.Brand) (peerroom.Config, error) {
	cfg := peerroom.DefaultConfig()
	if raw, ok := os.LookupEnv(brand.Env("PEER_MAX_CONNECTIONS_PER_IP")); ok && raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < -1 {
			return peerroom.Config{}, fmt.Errorf("invalid %s: %q", brand.Env("PEER_MAX_CONNECTIONS_PER_IP"), raw)
		}
		cfg.MaxConnectionsPerIP = parsed
	}
	if raw, ok := os.LookupEnv(brand.Env("PEER_MAX_LIFETIME_MS")); ok && raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || parsed == 0 {
			return peerroom.Config{}, fmt.Errorf("invalid %s: %q", brand.Env("PEER_MAX_LIFETIME_MS"), raw)
		}
		cfg.MaxLifetime = time.Duration(parsed) * time.Millisecond
	}
	return cfg, nil
}

func WithStore(cfg config.Config, clk clock.Clock, st store.Store) (*Server, error) {
	metrics.Configure(cfg.MetricsPrefix, cfg.MetricsRuntimeName, cfg.MetricsRuntimeHelp)
	httpClient, err := newHTTPClient(cfg.ACMECABundle, cfg.Brand)
	if err != nil {
		return nil, err
	}
	if cfg.Issuer == config.IssuerACME {
		if err := validateACMEConfig(cfg); err != nil {
			return nil, err
		}
	}
	var publisher service.Publisher
	if cfg.AnalyticsURL != nil && *cfg.AnalyticsURL != "" {
		publisher = analytics.HTTP(clk, httpClient, *cfg.AnalyticsURL, cfg.AnalyticsToken).WithRegion(cfg.Region).WithSource(cfg.Brand.AnalyticsSource)
	} else {
		publisher = analytics.Disabled(clk).WithSource(cfg.Brand.AnalyticsSource)
	}
	svc := service.New(cfg.Domain, st, clk, publisher)
	svc.SetTimeouts(cfg.Timeouts())
	rateLimits, err := limits.FromConfig(limits.Config{
		TrustedProxyRanges:   cfg.TrustedProxyRanges,
		CreateRatePerHour:    cfg.CreateRatePerHour,
		CreateRateBurst:      cfg.CreateRateBurst,
		IssuanceRatePerDay:   cfg.IssuanceRatePerDay,
		IssuanceRateBurst:    cfg.IssuanceRateBurst,
		IssuanceBacklogLimit: cfg.IssuanceBacklogLimit,
	}, st, clk)
	if err != nil {
		return nil, err
	}
	svc.SetLimits(rateLimits)
	svc.SetBridgeLimits(cfg.BridgeLimits())

	var localCA *string
	var builtIssuer *issuer.Issuer
	var dnsProvider *dns.Provider
	if cfg.Issuer == config.IssuerLocal {
		logging.Log("warn", "using the INSECURE local test CA to sign certificates", nil)
		ca, err := issuer.LoadLocal(context.Background(), st, cfg.LocalCAValidityDays, cfg.Brand.LocalCACommonName)
		if err != nil {
			return nil, err
		}
		pem := ca.CertificatePEM()
		localCA = &pem
		builtIssuer = issuer.NewLocal(ca)
	} else {
		provider, err := buildDNSProvider(cfg, httpClient)
		if err != nil {
			return nil, err
		}
		if provider == nil {
			return nil, errors.New("ISSUER=acme requires a DNS provider: set CLOUDFLARE_ZONE_ID and CLOUDFLARE_API_TOKEN, or DNS_PROVIDER=exec with DNS_HOOK")
		}
		dnsProvider = provider
		poll := time.Duration(cfg.ACMEPollIntervalMS) * time.Millisecond
		builtIssuer = issuer.NewAcme(acme.New(acme.Config{
			Directory:             cfg.ACMEURL,
			Email:                 cfg.ACMEEmail,
			EABKID:                nonEmpty(cfg.ACMEEABKID),
			EABHMACKey:            nonEmpty(cfg.ACMEEABHMACKey),
			AccountKeyJWK:         cfg.ACMEAccountKeyJWK,
			DNSPropagationTimeout: time.Duration(cfg.ACMEDNSPropagationTimeoutMS) * time.Millisecond,
			AuthorizationPoll:     poll,
			OrderPoll:             time.Duration(float64(poll) * float64(float32(0.6))),
		}, httpClient, provider))
	}
	var jobIssuer jobs.Issuer = issuerAdapter{inner: builtIssuer}

	resolver := &tls.ServerCertificate{}
	certificates := &jobs.ServerCertificates{
		Service:  svc,
		Name:     strings.ToLower(cfg.Domain),
		Resolver: resolver,
	}
	jobRunner := jobs.New(svc, jobIssuer, cfg.IssuanceConcurrency, cfg.IssuanceRetryDelayMS, certificates)
	if dnsProvider != nil {
		jobRunner.DNS = dnsProvider
	}

	var site *website.Site
	if info, err := os.Stat(cfg.WebsiteDir); err == nil && info.IsDir() {
		site, err = website.Load(cfg.WebsiteDir)
		if err != nil {
			return nil, fmt.Errorf("loading the website: %w", err)
		}
		logging.Log("info", "loaded the website", map[string]any{"files": site.Len(), "dir": cfg.WebsiteDir})
	} else {
		logging.Log("warn", "no website directory; only the API is served", map[string]any{"dir": cfg.WebsiteDir})
		site = &website.Site{}
	}

	app := &api.App{Service: svc, Website: site, Brand: cfg.Brand}
	app.Ready = func(ctx context.Context) error {
		if !resolver.IsInstalled() {
			return errors.New("the API certificate is not installed")
		}
		if _, err := st.Meta(ctx, "schema_version"); err != nil {
			return fmt.Errorf("database readiness: %w", err)
		}
		return nil
	}

	var cl *cluster.Cluster
	switch cfg.InternalListen {
	case "", "off":
	default:
		machineID := jobRunner.Owner
		if cfg.MachineID != nil && *cfg.MachineID != "" {
			machineID = *cfg.MachineID
		}
		token := ""
		if cfg.InternalToken != nil {
			token = *cfg.InternalToken
		}
		created, err := cluster.New(machineID, cfg.Region, token, clk, &app.Stats, cfg.Mesh(), cfg.Brand.Protocol)
		if err != nil {
			return nil, err
		}
		cl = created
		svc.SetCluster(cl)
	}

	if cfg.AdminToken != nil && *cfg.AdminToken != "" {
		var clusterInfo *admin.ClusterInfo
		if cl != nil {
			clusterInfo = &admin.ClusterInfo{
				MachineID: cl.MachineID,
				Region:    cl.Region,
				Address: func() *string {
					address := cl.Address()
					if address == "" {
						return nil
					}
					return &address
				},
				View: cl.View,
			}
		}
		app.Admin = admin.TokenAdmin{TokenHash: crypto.HashToken(*cfg.AdminToken), Cluster: clusterInfo}
	}

	app.Bridge = bridge.Runner{}
	peerCfg, err := peerRoomConfig(cfg.Brand)
	if err != nil {
		return nil, err
	}
	peerRooms := peerroom.NewManager(peerCfg)
	app.Peer = peerRooms

	return &Server{
		App:            app,
		Peer:           peerRooms,
		Jobs:           jobRunner,
		Certificates:   certificates,
		Resolver:       resolver,
		Cluster:        cl,
		Config:         cfg,
		LocalCA:        localCA,
		Issuer:         builtIssuer,
		handshakes:     make(chan struct{}, maxHandshakes),
		trustedProxies: rateLimits.Proxies,
	}, nil
}

// StartBackground loads certificates and starts the background tasks.
// Each returned closure blocks until `ctx` ends; callers start them in goroutines.
func (s *Server) StartBackground(ctx context.Context) ([]func(), error) {
	svc := s.App.Service
	var tasks []func()
	if s.Config.TLSCertFile != nil && s.Config.TLSKeyFile != nil {
		chain, err := os.ReadFile(*s.Config.TLSCertFile)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", *s.Config.TLSCertFile, err)
		}
		key, err := os.ReadFile(*s.Config.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", *s.Config.TLSKeyFile, err)
		}
		if err := s.Resolver.Install(string(chain), string(key)); err != nil {
			return nil, err
		}
		logging.Log("info", "serving the configured certificate for the API domain", nil)
	} else {
		if err := s.Certificates.Load(ctx); err != nil {
			return nil, err
		}
		tasks = append(tasks, func() { s.Certificates.Run(ctx) })
	}
	switch resumed, err := svc.ResumeOrphanedIssuance(ctx, jobs.OrphanGraceMS); {
	case err != nil:
		logging.Log("warn", "resuming certificate issuance failed", map[string]any{"error": err.Error()})
	case resumed > 0:
		logging.Log("info", "resumed certificate issuance without a job", map[string]any{"resumed": resumed})
	}
	if s.Cluster != nil {
		tasks = append(tasks, s.Cluster.Start(svc)...)
	}
	tasks = append(tasks,
		func() { s.Jobs.Run(ctx) },
		func() { jobs.RunAlarms(ctx, svc) },
		func() { jobs.RunSweeper(ctx, svc) },
		func() { metrics.RunMonitor(ctx, svc.Store, svc.Clock) },
		func() { jobs.RunReconcile(ctx, svc) },
		func() { jobs.RunDNSSweeper(ctx, s.Jobs) },
	)
	return tasks, nil
}

// ServeTLS accepts public TLS connections until the listener fails or `ctx` ends.
func (s *Server) ServeTLS(ctx context.Context, listener net.Listener) {
	acceptor := tls.Acceptor(s.Resolver)
	limit := maxConnectionsFor(selvagenet.MemoryLimit())
	logging.Log("info", "public connection limit", map[string]any{"limit": limit})
	slots := make(chan struct{}, limit)
	acceptErrors := selvagenet.NewAcceptErrors("accept failed")
	acceptErrors.Report = metrics.AcceptError
	acceptErrors.Log = logAcceptFailure
	for {
		if ctx.Err() != nil {
			return
		}
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			acceptErrors.Failed(ctx, err)
			continue
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			selvagenet.Tune(tcp)
		}
		// Close immediately when all slots are taken; blocking the accept loop here would also stall healthy connections queued in the kernel.
		select {
		case slots <- struct{}{}:
		default:
			metrics.ConnectionShed("connections")
			_ = conn.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			s.Connection(conn, conn.RemoteAddr(), acceptor)
		}()
	}
}

// Connection routes API and tunnel traffic by SNI.
func (s *Server) Connection(conn net.Conn, peer net.Addr, acceptor *cryptotls.Config) {
	accepted, err := relay.Accept(conn, peer, s.Config.ProxyProtocol, s.trustedProxies)
	if err != nil {
		metrics.Visitor(metrics.HelloOutcome(err))
		logging.Log("debug", "TCP connection rejected", map[string]any{
			"error": err.Error(),
			"peer":  peer.String(),
		})
		_ = conn.Close()
		return
	}
	if accepted.SNI == s.App.Service.Domain {
		s.serveAPI(accepted, acceptor)
		return
	}
	api.Count(&s.App.Stats.TunnelConnections)
	open := metrics.VisitorOpen()
	defer open()
	// The connection belongs to the caller, so close the visitor connection after
	// routing returns; the idle timeout and vanished-bridge paths rely on this to
	// release the socket.
	defer func() { _ = conn.Close() }()
	origin := relay.Origin{Cluster: s.relayCluster()}
	if err := relay.RouteTunnel(context.Background(), s.App.Service, accepted, origin); err != nil {
		logging.Log("debug", "TCP connection rejected", map[string]any{
			"error": err.Error(),
			"peer":  accepted.Peer.String(),
		})
	}
}

// relayCluster converts a typed-nil `*cluster.Cluster` into a true nil interface.
func (s *Server) relayCluster() relay.Cluster {
	if s.Cluster == nil {
		return nil
	}
	return s.Cluster
}

// serveAPI handles the API branch of connection: handshake slot, 10s handshake, 1s slot hold.
func (s *Server) serveAPI(accepted relay.Accepted, acceptor *cryptotls.Config) {
	select {
	case s.handshakes <- struct{}{}:
	case <-time.After(handshakeQueueTimeout):
		metrics.ConnectionShed("handshakes")
		logging.Log("debug", "API connection shed: too many TLS handshakes waiting", map[string]any{
			"peer": accepted.Peer.String(),
		})
		_ = accepted.Conn.Close()
		return
	}
	released := false
	release := func() {
		if !released {
			released = true
			<-s.handshakes
		}
	}
	defer release()

	tcp, ok := accepted.Conn.(*net.TCPConn)
	if !ok {
		logging.Log("debug", "API connection rejected: not a TCP connection", map[string]any{
			"peer": accepted.Peer.String(),
		})
		_ = accepted.Conn.Close()
		return
	}
	stream := tls.NewReplay(accepted.Initial, tcp)
	settings := acceptor.Clone()
	_ = tcp.SetDeadline(time.Now().Add(handshakeTimeout))
	type handshake struct {
		conn *cryptotls.Conn
		err  error
	}
	done := make(chan handshake, 1)
	go func() {
		secure := cryptotls.Server(stream, settings)
		done <- handshake{conn: secure, err: secure.HandshakeContext(context.Background())}
	}()
	// The handshake completes as soon as the ClientHello is read; the rest of the time is spent waiting for the client, which must not hold the slot.
	hold := time.NewTimer(handshakeSlotHold)
	defer hold.Stop()
	var result handshake
	select {
	case result = <-done:
	case <-hold.C:
		release()
		result = <-done
	}
	_ = tcp.SetDeadline(time.Time{})
	if result.err != nil {
		var timeout interface{ Timeout() bool }
		if errors.As(result.err, &timeout) && timeout.Timeout() {
			metrics.APIHandshake("timeout")
			logging.Log("debug", "TLS handshake timed out", nil)
		} else {
			metrics.APIHandshake("failed")
			logging.Log("debug", "TLS handshake failed", map[string]any{"error": result.err.Error()})
		}
		_ = result.conn.Close()
		return
	}
	metrics.APIHandshake("ok")
	api.ServeConnection(s.App, result.conn, accepted.Peer, api.DefaultTimeouts())
}

// BindInternal binds the internal listener and records the address peers can use.
func (s *Server) BindInternal() (net.Listener, error) {
	if s.Cluster == nil {
		return nil, nil
	}
	configured := s.Config.InternalListen
	address, err := net.ResolveTCPAddr("tcp", configured)
	if err != nil {
		return nil, fmt.Errorf("INTERNAL_LISTEN %s: %w", configured, err)
	}
	// Listen only on the private network; never bind every interface.
	// Upstream binds the configured address as-is; this is a deliberate hardening
	// difference: a wildcard requires an explicit PRIVATE_IP.
	if address.IP == nil || address.IP.IsUnspecified() {
		if s.Config.PrivateIP == nil {
			return nil, fmt.Errorf("INTERNAL_LISTEN %s binds all interfaces; set PRIVATE_IP or bind a private address", configured)
		}
		address.IP = s.Config.PrivateIP.AsSlice()
	}
	listener, err := selvagenet.Listen(address.String())
	if err != nil {
		return nil, fmt.Errorf("binding %s: %w", address, err)
	}
	bound := listener.Addr().(*net.TCPAddr)
	advertised := advertisedAddress(s.Config.InternalAddress, bound)
	s.Cluster.SetAddress(advertised)
	logging.Log("info", "listening for other machines", map[string]any{
		"address":    bound.String(),
		"advertised": s.Cluster.Address(),
	})
	return listener, nil
}

// advertisedAddress chooses the address to advertise: an explicit value wins, and an unspecified bound IP falls back to loopback.
func advertisedAddress(configured *string, bound *net.TCPAddr) string {
	if configured != nil && *configured != "" {
		return *configured
	}
	if bound.IP.IsUnspecified() {
		loopback := net.IPv4(127, 0, 0, 1)
		if bound.IP.To4() == nil && bound.IP.To16() != nil {
			loopback = net.IPv6loopback
		}
		return net.JoinHostPort(loopback.String(), strconv.Itoa(bound.Port))
	}
	return bound.String()
}

// ServeInternal hands the internal listener to the cluster.
func (s *Server) ServeInternal(ctx context.Context, listener net.Listener) {
	if s.Cluster == nil {
		return
	}
	s.Cluster.ServeInternal(ctx, listener, s.App.Service)
}

// MetricsSampler samples four fields per scrape.
func (s *Server) MetricsSampler() metrics.Sampler {
	svc := s.App.Service
	return func() metrics.Sample {
		poolSize, poolIdle := svc.Store.PoolConnections()
		return metrics.Sample{
			Bridges:              svc.BridgeCount(),
			PoolSize:             poolSize,
			PoolIdle:             poolIdle,
			ExpiringCertificates: svc.ExpiringCertificates(svc.Now() + metrics.ExpiringWithinMS),
		}
	}
}

// ServeHTTP splits the plaintext port according to `HTTP_MODE`.
func (s *Server) ServeHTTP(ctx context.Context, listener net.Listener) {
	acceptErrors := selvagenet.NewAcceptErrors("HTTP accept failed")
	acceptErrors.Report = metrics.AcceptError
	acceptErrors.Log = logAcceptFailure
	domain := s.Config.Domain
	mode := s.Config.HTTPMode
	app := s.App
	for {
		if ctx.Err() != nil {
			return
		}
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			acceptErrors.Failed(ctx, err)
			continue
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			selvagenet.Tune(tcp)
		}
		go func() {
			if mode == config.HTTPModeServe {
				api.ServeConnection(app, conn, conn.RemoteAddr(), api.DefaultTimeouts())
				return
			}
			api.ServeRedirect(domain, app.Ready, api.DefaultRedirectTimeouts(), conn)
		}()
	}
}

// httpListenAddress applies the `HTTP_LISTEN` rule: empty or `off` means no listener.
func httpListenAddress(value string) (netip.AddrPort, bool, error) {
	if value == "" || value == "off" {
		return netip.AddrPort{}, false, nil
	}
	address, err := netip.ParseAddrPort(value)
	if err != nil {
		return netip.AddrPort{}, false, fmt.Errorf("HTTP_LISTEN: %w", err)
	}
	return address, true, nil
}

// maxConnectionsFor uses three quarters of memory / 64 KiB, clamped to [1000, 60000].
func maxConnectionsFor(memory uint64, ok bool) int {
	if !ok {
		memory = 2 << 30
	}
	value := memory / 4 * 3 / connectionMemory
	if value > maxConnections {
		value = maxConnections
	}
	if value < 1_000 {
		value = 1_000
	}
	return int(value)
}

// logAcceptFailure logs `AcceptErrors` entries.
func logAcceptFailure(failure selvagenet.AcceptFailure) {
	logging.Log("warn", failure.What, map[string]any{
		"error":       failure.Error.Error(),
		"error_class": failure.ErrorClass,
		"suppressed":  failure.Suppressed,
	})
}

// Run binds the listeners, starts background tasks, waits for a signal, and shuts down in order.
func (s *Server) Run(ctx context.Context, first, second <-chan struct{}) error {
	if _, err := s.Config.RequiredDomain(); err != nil {
		return err
	}
	tlsListener, err := selvagenet.Listen(s.Config.TLSListen.String())
	if err != nil {
		return fmt.Errorf("binding %s: %w", s.Config.TLSListen, err)
	}
	logging.Log("info", "listening for TLS", map[string]any{
		"address": s.Config.TLSListen.String(),
		"domain":  s.Config.Domain,
	})
	var httpListener net.Listener
	if address, ok, err := httpListenAddress(s.Config.HTTPListen); err != nil {
		_ = tlsListener.Close()
		return err
	} else if ok {
		httpListener, err = selvagenet.Listen(address.String())
		if err != nil {
			_ = tlsListener.Close()
			return fmt.Errorf("binding %s: %w", address, err)
		}
		logging.Log("info", "listening for HTTP", map[string]any{
			"address": address.String(),
			"mode":    s.Config.HTTPMode.String(),
		})
	}
	internalListener, err := s.BindInternal()
	if err != nil {
		_ = tlsListener.Close()
		if httpListener != nil {
			_ = httpListener.Close()
		}
		return err
	}
	metricsListener, err := metrics.Bind(s.Config.MetricsListen)
	if err != nil {
		_ = tlsListener.Close()
		if httpListener != nil {
			_ = httpListener.Close()
		}
		if internalListener != nil {
			_ = internalListener.Close()
		}
		return err
	}
	tasks, err := s.StartBackground(ctx)
	if err != nil {
		_ = tlsListener.Close()
		if httpListener != nil {
			_ = httpListener.Close()
		}
		if internalListener != nil {
			_ = internalListener.Close()
		}
		if metricsListener != nil {
			_ = metricsListener.Close()
		}
		return err
	}
	acceptCtx, stopAccept := context.WithCancel(ctx)
	defer stopAccept()
	for _, task := range tasks {
		go task()
	}
	if metricsListener != nil {
		go metrics.Serve(metricsListener, s.MetricsSampler())
	}
	go s.ServeTLS(acceptCtx, tlsListener)
	if httpListener != nil {
		go s.ServeHTTP(acceptCtx, httpListener)
	}
	if internalListener != nil {
		go s.ServeInternal(ctx, internalListener)
	}
	<-first
	// The proxy may keep sending new connections for a few seconds; listeners stay open, the API keeps answering, and bridges move to another machine.
	logging.Log("info", "shutting down; asking bridges to reconnect", map[string]any{
		"drain_ms": s.Config.ShutdownDrainMS,
	})
	s.Jobs.Stop()
	if s.Cluster != nil {
		s.Cluster.Shutdown()
	}
	go s.App.Service.Drain(ctx)
	s.App.Shutdown.Drain()
	drain := time.NewTimer(time.Duration(s.Config.ShutdownDrainMS) * time.Millisecond)
	defer drain.Stop()
	select {
	case <-drain.C:
	case <-second:
		logging.Log("info", "second shutdown signal; not waiting for the drain", nil)
	}
	stopAccept()
	if s.Peer != nil {
		s.Peer.Close()
	}
	_ = tlsListener.Close()
	if httpListener != nil {
		_ = httpListener.Close()
	}
	open := s.App.Shutdown.OpenConnections()
	if !s.App.Shutdown.Close(closeTimeout) {
		logging.Log("warn", "HTTP connections still open at shutdown", map[string]any{"open": open})
	}
	s.Jobs.Release(ctx)
	if internalListener != nil {
		_ = internalListener.Close()
	}
	if metricsListener != nil {
		_ = metricsListener.Close()
	}
	if s.Cluster != nil {
		s.Cluster.Mesh.Halt(false)
	}
	logging.Log("info", "shut down", nil)
	return nil
}

// WriteLocalCA writes the local CA certificate to `LOCAL_CA_FILE` when the local CA issuer is in use.
func WriteLocalCA(localCA *string, path *string) error {
	if localCA == nil || path == nil {
		return nil
	}
	if err := os.WriteFile(*path, []byte(*localCA), 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", *path, err)
	}
	logging.Log("warn", "wrote the local test CA certificate", map[string]any{"path": *path})
	return nil
}
