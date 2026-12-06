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

// ProvisionStage identifies a certificate issuance stage.
type ProvisionStage string

// Certificate issuance progress stages.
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

// ClientOptions configures a Client.
type ClientOptions struct {
	// API is the API base URL; when empty, the brand's DefaultAPI is used (the default brand leaves it empty and requires explicit configuration).
	API *url.URL
	// Storage stores identities; when nil, the XDG data directory is used.
	Storage *Storage
	// CACert is an additional trusted PEM file; when empty, the brand's CA_CERT environment variable is read.
	CACert string
	// Brand is the product brand; when nil, it is resolved from BRAND_PROFILE / BRAND_FILE.
	Brand *protocol.Brand
	// UserAgent overrides the brand User-Agent; when empty, <brand>/<version> is used.
	UserAgent string
}

// Client creates, stores, and connects tunnels.
type Client struct {
	api     *API
	storage *Storage
	trust   *Trust
	proxies *ProxyConfig
}

// DefaultClient returns a Client with default options.
func DefaultClient() *Client { return NewClient(ClientOptions{}) }

// NewClient returns a Client with the given options.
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

// API returns the underlying API client.
func (c *Client) API() *API { return c.api }

// Brand returns the profile used by this client.
func (c *Client) Brand() protocol.Brand { return c.api.brand }

// WebSocketHTTPClient returns the HTTP client used for API and bridge WebSockets.
// secure must be true for wss:// targets; it reuses the v1 trust roots, proxy, and CONNECT logic.
func (c *Client) WebSocketHTTPClient(secure bool) *http.Client {
	return bridgeHTTPClient(c.trust, c.proxies, secure)
}

// Storage returns the identity storage.
func (c *Client) Storage() *Storage { return c.storage }

// Profiles lists stored profile names.
func (c *Client) Profiles() ([]string, error) { return c.storage.Profiles() }

// ProfileIdentity is one entry from List.
type ProfileIdentity struct {
	Profile  string
	Identity *Identity
}

// List returns all profiles with complete identities.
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

// Get loads the identity for a profile.
func (c *Client) Get(profile string) (*Identity, error) { return c.storage.Load(profile) }

// Pending loads a pending identity for a profile.
func (c *Client) Pending(profile string) (*PendingIdentity, error) {
	return c.storage.LoadPending(profile)
}

// Create provisions a tunnel: it fails if an identity exists, resumes a pending identity, or creates and issues a new one.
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

// Resume continues a pending identity and returns (nil, nil) when none exists.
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

// Ensure checks or renews the certificate for an existing identity, or creates a new one if none exists.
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
			if _, _, err := validateIdentityCertificate(&renewed); err != nil {
				return nil, err
			}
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

// Remove deletes the server tunnel (a 404 means already deleted) and then removes local storage.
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

// Connect starts a running tunnel.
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

// provision generates a key and CSR, persists the pending identity, and then submits it.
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

// complete submits the CSR, polls until ready or failed, and saves the identity.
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
	if _, _, err := validateIdentityCertificate(identity); err != nil {
		return nil, err
	}
	progress(StageSavingIdentity)
	if err := c.storage.Save(profile, identity); err != nil {
		return nil, err
	}
	progress(StageReady)
	return identity, nil
}
