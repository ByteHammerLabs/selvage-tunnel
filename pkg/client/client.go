package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// ProvisionStage 对齐上游 `enum ProvisionStage`。
type ProvisionStage string

// 签发进度阶段，取值与上游变体一一对应。
const (
	StageCreatingTunnel ProvisionStage = "creating-tunnel"
	StageGeneratingKey  ProvisionStage = "generating-key"
	StageGeneratingCSR  ProvisionStage = "generating-csr"
	StageResuming       ProvisionStage = "resuming-certificate"
	StageRequesting     ProvisionStage = "requesting-certificate"
	StageWaiting        ProvisionStage = "waiting-certificate"
	StageSavingIdentity ProvisionStage = "saving-identity"
	StageReady          ProvisionStage = "ready"
)

// ClientOptions 对齐上游 `struct ClientOptions`。
type ClientOptions struct {
	// API 是 API 基地址；空时用品牌的 DefaultAPI（默认品牌为空，需显式配置）。
	API *url.URL
	// Storage 是 identity 存储；空时用 XDG data 目录。
	Storage *Storage
	// CACert 是额外信任的 PEM 文件；空时读品牌的 CA_CERT 环境变量。
	CACert string
	// Brand 是产品品牌；nil 时从 BRAND_PROFILE / BRAND_FILE 解析。
	Brand *protocol.Brand
	// UserAgent 覆盖品牌默认的 User-Agent；空时用 <brand>/<version>。
	UserAgent string
}

// Client 对齐上游 `struct Client`：创建、保存并连接 tunnel。
type Client struct {
	api     *API
	storage *Storage
	trust   *Trust
	proxies *ProxyConfig
}

// DefaultClient 对齐上游 `Client::default()`。
func DefaultClient() *Client { return NewClient(ClientOptions{}) }

// NewClient 对齐上游 `Client::new`。
func NewClient(options ClientOptions) *Client {
	brand := protocol.DefaultBrand()
	if options.Brand != nil {
		brand = *options.Brand
	} else {
		brand = protocol.MustLoadBrand(os.LookupEnv)
	}
	base := options.API
	if base == nil && brand.DefaultAPI != "" {
		parsed, err := url.Parse(brand.DefaultAPI)
		if err != nil {
			panic("client: the default API URL is invalid")
		}
		base = parsed
	}
	storage := options.Storage
	if storage == nil {
		storage = NewStorage(dataDirFor(brand))
	}
	trust := NewTrust(RootsForBrand(brand, options.CACert))
	proxies := ProxyFromEnvironment()
	httpClient := &http.Client{Transport: apiTransport(trust, proxies)}
	api := NewAPI(base, httpClient)
	api.brand = brand
	if options.UserAgent != "" {
		api.userAgent = options.UserAgent
	} else {
		api.userAgent = brand.UserAgentFor(Version)
	}
	return &Client{
		api:     api,
		storage: storage,
		trust:   trust,
		proxies: proxies,
	}
}

// API 返回底层 API client。
func (c *Client) API() *API { return c.api }

// Brand returns the profile used by this client.
func (c *Client) Brand() protocol.Brand { return c.api.brand }

// WebSocketHTTPClient 返回 API/bridge WebSocket 使用的 HTTP client。
// secure 必须对 wss:// 目标为 true；它复用 v1 的信任根、代理与 CONNECT 逻辑。
func (c *Client) WebSocketHTTPClient(secure bool) *http.Client {
	return bridgeHTTPClient(c.trust, c.proxies, secure)
}

// Storage 返回 identity 存储。
func (c *Client) Storage() *Storage { return c.storage }

// Profiles 对齐上游 `profiles()`。
func (c *Client) Profiles() ([]string, error) { return c.storage.Profiles() }

// ProfileIdentity 是 `List()` 的一项，对齐上游 `(String, Identity)`。
type ProfileIdentity struct {
	Profile  string
	Identity *Identity
}

// List 对齐上游 `list()`。
func (c *Client) List() ([]ProfileIdentity, error) {
	entries, err := c.storage.List()
	if err != nil {
		return nil, err
	}
	out := make([]ProfileIdentity, 0, len(entries))
	for _, entry := range entries {
		out = append(out, ProfileIdentity(entry))
	}
	return out, nil
}

// Get 对齐上游 `get(profile)`。
func (c *Client) Get(profile string) (*Identity, error) { return c.storage.Load(profile) }

// Pending 对齐上游 `pending(profile)`。
func (c *Client) Pending(profile string) (*PendingIdentity, error) {
	return c.storage.LoadPending(profile)
}

// Create 对齐上游 `create`：已有 tunnel 报错；有 pending 则续做；否则创建并签发。
func (c *Client) Create(ctx context.Context, profile string, progress func(ProvisionStage)) (*Identity, error) {
	if progress == nil {
		progress = func(ProvisionStage) {}
	}
	existing, err := c.storage.Load(profile)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return nil, invalid("profile '%s' already has a tunnel", profile)
	}
	pending, err := c.storage.LoadPending(profile)
	if err != nil {
		return nil, err
	}
	if pending != nil {
		progress(StageResuming)
		return c.complete(ctx, profile, pending, progress)
	}
	progress(StageCreatingTunnel)
	created, err := c.api.Create(ctx)
	if err != nil {
		return nil, err
	}
	return c.provision(ctx, profile, created.Tunnel.ID, created.Tunnel.Hostname, created.Token, progress)
}

// Resume 对齐上游 `resume`：没有 pending 时返回 (nil, nil)。
func (c *Client) Resume(ctx context.Context, profile string, progress func(ProvisionStage)) (*Identity, error) {
	if progress == nil {
		progress = func(ProvisionStage) {}
	}
	pending, err := c.storage.LoadPending(profile)
	if err != nil || pending == nil {
		return nil, err
	}
	progress(StageResuming)
	return c.complete(ctx, profile, pending, progress)
}

// Ensure 对齐上游 `ensure`：有 identity 就检查/续期证书，否则创建。
func (c *Client) Ensure(ctx context.Context, profile string) (*Identity, error) {
	existing, err := c.storage.Load(profile)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return c.Create(ctx, profile, nil)
	}
	certificate, err := c.api.Certificate(ctx, existing.Token, existing.ID)
	if err != nil {
		if IsTransient(err) && !expired(existing.CertificateExpiry) {
			return existing, nil
		}
		return nil, err
	}
	switch certificate.State.Type {
	case protocol.CertificateReady:
		if certificate.State.Certificate != existing.Certificate {
			renewed := *existing
			renewed.Certificate = certificate.State.Certificate
			renewed.Chain = certificate.State.Chain
			renewed.CertificateExpiry = certificate.State.Expiry
			if err := c.storage.Save(profile, &renewed); err != nil {
				return nil, err
			}
			return &renewed, nil
		}
		return existing, nil
	case protocol.CertificateFailed:
		return c.provision(ctx, profile, existing.ID, existing.Hostname, existing.Token, func(ProvisionStage) {})
	default:
		return existing, nil
	}
}

// Remove 对齐上游 `remove`：服务端 404 视为已删除，随后删本地。
func (c *Client) Remove(ctx context.Context, profile string) error {
	identity, err := c.storage.Load(profile)
	if err != nil {
		return err
	}
	if identity != nil {
		if err := c.api.Remove(ctx, identity.Token, identity.ID); err != nil {
			var apiError *APIError
			if !errors.As(err, &apiError) || apiError.Status != http.StatusNotFound {
				return err
			}
		}
	}
	return c.storage.Remove(profile)
}

// Connect 对齐上游 `connect`：启动一条运行中的 tunnel。
func (c *Client) Connect(profile string, routes Routes) (*Tunnel, error) {
	if c.api.Base() == nil {
		return nil, &NoAPIError{Message: c.api.brand.Render(c.api.brand.NoAPIError, Version)}
	}
	identity, err := c.storage.Load(profile)
	if err != nil {
		return nil, err
	}
	if identity == nil {
		return nil, invalid("profile '%s' has no tunnel", profile)
	}
	return startTunnel(c.api, c.trust, c.proxies, identity, routes, c.storage, profile)
}

// provision 对齐上游 `provision`：生成 key/CSR，先持久化 pending 再提交。
func (c *Client) provision(ctx context.Context, profile, id, hostname, token string, progress func(ProvisionStage)) (*Identity, error) {
	progress(StageGeneratingKey)
	progress(StageGeneratingCSR)
	generated, err := generateKeyAndCSR(hostname)
	if err != nil {
		return nil, err
	}
	pending := &PendingIdentity{
		ID:         id,
		Hostname:   hostname,
		Token:      token,
		PrivateKey: generated.privateKey,
		CSR:        generated.csr,
	}
	if err := c.storage.SavePending(profile, pending); err != nil {
		return nil, err
	}
	return c.complete(ctx, profile, pending, progress)
}

// complete 对齐上游 `complete`：提交 CSR，轮询到 ready/failed，保存 identity。
func (c *Client) complete(ctx context.Context, profile string, pending *PendingIdentity, progress func(ProvisionStage)) (*Identity, error) {
	progress(StageRequesting)
	if _, err := c.api.BindCertificate(ctx, pending.Token, pending.ID, pending.CSR); err != nil {
		var apiError *APIError
		if !errors.As(err, &apiError) || apiError.Tag != "CertificateInProgressError" {
			return nil, err
		}
	}
	var certificate, chain, expiry string
	for {
		progress(StageWaiting)
		info, err := c.api.Certificate(ctx, pending.Token, pending.ID)
		if err != nil {
			return nil, err
		}
		switch info.State.Type {
		case protocol.CertificateReady:
			certificate, chain, expiry = info.State.Certificate, info.State.Chain, info.State.Expiry
		case protocol.CertificateFailed:
			return nil, &CertificateError{Reason: info.State.Reason}
		default:
			timer := time.NewTimer(certificatePoll)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		break
	}
	identity := &Identity{
		ID:                pending.ID,
		Hostname:          pending.Hostname,
		Token:             pending.Token,
		PrivateKey:        pending.PrivateKey,
		Certificate:       certificate,
		Chain:             chain,
		CertificateExpiry: expiry,
	}
	progress(StageSavingIdentity)
	if err := c.storage.Save(profile, identity); err != nil {
		return nil, err
	}
	progress(StageReady)
	return identity, nil
}
