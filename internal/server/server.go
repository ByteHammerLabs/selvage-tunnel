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

// Version 对齐上游 `env!("CARGO_PKG_VERSION")`：`User-Agent` 与 `--version` 共用。
// 构建可注入 `-X github.com/ByteHammerLabs/selvage-tunnel/internal/server.Version=...`，缺省 `dev`。
var Version = "dev"

const (
	// connectionMemory 是一条公共连接的估算内存（上游 `CONNECTION_MEMORY`）。
	connectionMemory uint64 = 64 * 1024
	// maxConnections 是公共连接上限（上游 `MAX_CONNECTIONS`）。
	maxConnections = 60_000
	// maxHandshakes 是同时进行的 API TLS 握手数（上游 `MAX_HANDSHAKES`）。
	maxHandshakes = 256
	// handshakeQueueTimeout 是等待握手槽位的上限，超过即关连接（上游 `HANDSHAKE_QUEUE_TIMEOUT`）。
	handshakeQueueTimeout = 1 * time.Second
	// handshakeSlotHold 是握手让出槽位的时刻，之后继续等慢客户端（上游 `HANDSHAKE_SLOT_HOLD`）。
	handshakeSlotHold = 1 * time.Second
	// closeTimeout 是关机时 HTTP 连接收尾的窗口（上游 `CLOSE_TIMEOUT`）。
	closeTimeout = 10 * time.Second
	// handshakeTimeout 是单次 TLS 握手的上限（上游 `timeout(Duration::from_secs(10), ...)`）。
	handshakeTimeout = 10 * time.Second
)

// Server 对齐上游 `Server`：把各层装配成进程，并持有监听所需的槽位。
type Server struct {
	// App 是 HTTP 面（路由、网站、统计、排空开关）。
	App *api.App
	// Peer 是 P2P peer room/relay 的内存管理器；Run 收尾时关闭。
	Peer *peerroom.Manager
	// Jobs 是 job 调度器与租约。
	Jobs *jobs.Jobs
	// Certificates 负责 API 域名证书的装载与续期。
	Certificates *jobs.ServerCertificates
	// Resolver 是当前 API 域名证书的内存持有者。
	Resolver *tls.ServerCertificate
	// Cluster 只在配置了 `INTERNAL_LISTEN` 时有值。
	Cluster *cluster.Cluster
	// Config 是解析后的配置。
	Config config.Config
	// LocalCA 只在本地 CA 签发器下才有值：本地 CA 的证书 PEM，供 `LOCAL_CA_FILE` 写出。
	LocalCA *string
	// Issuer 是装配好的签发器，对齐上游 `jobs.issuer`：测试据此观察本地 CA 签了几次。
	Issuer *issuer.Issuer
	// handshakes 是 API 握手槽位（容量 `maxHandshakes`）。
	handshakes chan struct{}
}

// userAgentTransport 给每个请求补品牌固定的 `User-Agent`（`<server-prefix>/<version>`）。
type userAgentTransport struct {
	base  http.RoundTripper
	agent string
}

// RoundTrip 实现 http.RoundTripper。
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

// issuerAdapter 把 `internal/issuer` 的 `Issue` 结果接到 `jobs.Issuer` 契约上。
// 转换只在装配层做：`internal/issuer` 不 import `internal/jobs`，依赖方向保持单向（§2.36）。
type issuerAdapter struct {
	inner *issuer.Issuer
}

// Issue 对齐上游 `Issuer::issue`：透传 `onChallenge`，并把 `acme.Issued` 收窄成 `jobs.Issued`。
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

// Stop 对齐上游 `Issuer::stop`：Acme 分支取消在跑的尝试，Local 分支是空操作。
func (adapter issuerAdapter) Stop() { adapter.inner.Stop() }

// buildDNSProvider 对齐上游 `Server::with_store` 里 `match config.dns_provider` 的三分支：
// Cloudflare 缺 token 或 zone 时退化为 None（没有 provider），Exec 缺 hook 直接报错，
// ChallTestSrv 恒有 provider。返回 nil 表示本次签发不带 DNS 提供方。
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

// nonEmpty 对齐上游 `.filter(|value| !value.is_empty())`：空串当作未配置。
func nonEmpty(value *string) *string {
	if value == nil || *value == "" {
		return nil
	}
	return value
}

// Build 对齐上游 `Server::build`：校验 `DATABASE_URL`、连库、等库就绪，再装配。
func Build(cfg config.Config, clk clock.Clock) (*Server, error) {
	url, err := cfg.RequiredDatabaseURL()
	if err != nil {
		return nil, err
	}
	st, err := store.Connect(url, cfg.DatabasePoolSize, store.WithOperationHook(metrics.DBOperation))
	if err != nil {
		return nil, fmt.Errorf("connecting to the database: %w", err)
	}
	// 库答不上来之前不监听，健康检查因此失败、Fly 会把流量转到别的机器。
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

// WithStore 对齐上游 `Server::with_store`：按上游顺序装配各层（§2.5）。
func WithStore(cfg config.Config, clk clock.Clock, st store.Store) (*Server, error) {
	metrics.Configure(cfg.MetricsPrefix, cfg.MetricsRuntimeName, cfg.MetricsRuntimeHelp)
	httpClient, err := newHTTPClient(cfg.ACMECABundle, cfg.Brand)
	if err != nil {
		return nil, err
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
	peerRooms := peerroom.NewManager(peerroom.DefaultConfig())
	app.Peer = peerRooms

	return &Server{
		App:          app,
		Peer:         peerRooms,
		Jobs:         jobRunner,
		Certificates: certificates,
		Resolver:     resolver,
		Cluster:      cl,
		Config:       cfg,
		LocalCA:      localCA,
		Issuer:       builtIssuer,
		handshakes:   make(chan struct{}, maxHandshakes),
	}, nil
}

// StartBackground 对齐上游 `Server::start_background`：装载证书并发起后台任务。
// 返回的每个闭包都阻塞到 `ctx` 结束，调用方用 goroutine 启动。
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

// ServeTLS 对齐上游 `Server::serve_tls`：接受公共 TLS 连接，直到 listener 失败或 `ctx` 结束。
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
		// 槽位满时立刻关掉：让 accept 循环停在这里会把内核队列里的健康连接一起拖死。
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

// Connection 对齐上游 `Server::connection`：按 SNI 分流 API 与隧道。
func (s *Server) Connection(conn net.Conn, peer net.Addr, acceptor *cryptotls.Config) {
	accepted, err := relay.Accept(conn, peer, s.Config.ProxyProtocol)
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
	// 上游 `serve_connection` 结束时 stream 被 drop 即关闭；Go 的连接所有权在调用方，
	// 因此路由返回后由这里关掉访客连接（空闲超时、桥接消失等路径都靠它释放套接字）。
	defer func() { _ = conn.Close() }()
	origin := relay.Origin{Cluster: s.relayCluster()}
	if err := relay.RouteTunnel(context.Background(), s.App.Service, accepted, origin); err != nil {
		logging.Log("debug", "TCP connection rejected", map[string]any{
			"error": err.Error(),
			"peer":  accepted.Peer.String(),
		})
	}
}

// relayCluster 把 typed nil 的 `*cluster.Cluster` 变成真正的 nil 接口（上游 `Option<Arc<Cluster>>`）。
func (s *Server) relayCluster() relay.Cluster {
	if s.Cluster == nil {
		return nil
	}
	return s.Cluster
}

// serveAPI 对齐上游 `connection` 的 API 分支：握手槽位、10s 握手、1s 让槽。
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
	// ClientHello 一读完握手就完成，剩下的时间都在等客户端，不能让槽位一直占着。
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
	api.ServeConnection(s.App, result.conn, accepted.Peer)
}

// BindInternal 对齐上游 `Server::bind_internal`：绑定内部监听并记下对端可用地址。
func (s *Server) BindInternal() (net.Listener, error) {
	if s.Cluster == nil {
		return nil, nil
	}
	configured := s.Config.InternalListen
	address, err := net.ResolveTCPAddr("tcp", configured)
	if err != nil {
		return nil, fmt.Errorf("INTERNAL_LISTEN %s: %w", configured, err)
	}
	// Fly 上只走私网，绝不监听所有网卡。
	if (address.IP == nil || address.IP.IsUnspecified()) && s.Config.PrivateIP != nil {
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

// advertisedAddress 对齐上游 `bind_internal` 的地址选择：显式值优先，未指定 IP 时回环兜底。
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

// ServeInternal 对齐上游 `Server::serve_internal`：把内部 listener 交给 cluster。
func (s *Server) ServeInternal(ctx context.Context, listener net.Listener) {
	if s.Cluster == nil {
		return
	}
	s.Cluster.ServeInternal(ctx, listener, s.App.Service)
}

// MetricsSampler 对齐上游 `Server::metrics_sampler`：一次 scrape 采四个字段。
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

// ServeHTTP 对齐上游 `Server::serve_http`：明文端口按 `HTTP_MODE` 分流。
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
				api.ServeConnection(app, conn, conn.RemoteAddr())
				return
			}
			api.ServeRedirect(domain, conn)
		}()
	}
}

// httpListenAddress 对齐上游 `run` 的 `HTTP_LISTEN` 判定：空或 `off` 不监听。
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

// maxConnectionsFor 对齐上游 `max_connections`：内存四分之三 / 64 KiB，夹在 [1000, 60000]。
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

// logAcceptFailure 是 `AcceptErrors` 的日志出口，字段与上游一致。
func logAcceptFailure(failure selvagenet.AcceptFailure) {
	logging.Log("warn", failure.What, map[string]any{
		"error":       failure.Error.Error(),
		"error_class": failure.ErrorClass,
		"suppressed":  failure.Suppressed,
	})
}

// Run 对齐上游 `Server::run`：绑定监听、跑后台任务、等信号、按上游顺序收尾。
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
	// 代理可能还会往这里送几秒新连接，监听保持打开、API 继续应答，桥接则搬到别的机器。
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

// WriteLocalCA 对齐上游 `main` 写 `LOCAL_CA_FILE` 的分支：只有本地 CA 签发器才有内容可写。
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
