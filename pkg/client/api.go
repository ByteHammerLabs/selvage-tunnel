package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// Version is the client version used in the User-Agent.
// Release builds can override it with
// -X github.com/ByteHammerLabs/selvage-tunnel/pkg/client.Version=<version>.
var Version = "0.6.2"

const (
	// maxAPIResponseBody bounds regular API responses; certificates get a
	// larger budget because a chain can contain several intermediates.
	maxAPIResponseBody         = 1 << 20
	maxCertificateResponseBody = 4 << 20
	apiRequestTimeout          = 60 * time.Second
	maxRedirects               = 10
)

// NoAPIError means the profile has no API endpoint configured. The message is
// rendered from config/brand.json, not hardcoded here.
type NoAPIError struct{ Message string }

func (e *NoAPIError) Error() string { return e.Message }

// API is an API base URL, HTTP client, proxy, and retry scaling.
type API struct {
	base       *url.URL
	http       *http.Client
	retryScale uint64
	brand      protocol.Brand
	userAgent  string
}

// UserAgent returns the User-Agent used for API and bridge requests.
func (a *API) UserAgent() string {
	if a != nil && a.userAgent != "" {
		return a.userAgent
	}
	return a.brand.UserAgentFor(Version)
}

// BridgeSubprotocol returns the v1 bridge WebSocket subprotocol from config/brand.json.
func (a *API) BridgeSubprotocol() string { return a.brand.Protocol.BridgeSubprotocol }

// NewAPI returns an API client; httpClient must already be configured with trust roots and a proxy.
func NewAPI(base *url.URL, httpClient *http.Client) *API {
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	if httpClient.Timeout == 0 {
		httpClient.Timeout = apiRequestTimeout
	}
	if httpClient.CheckRedirect == nil {
		httpClient.CheckRedirect = sameOriginRedirect
	}
	return &API{base: base, http: httpClient, retryScale: 1, brand: protocol.DefaultBrand()}
}

// Base returns the API base URL.
func (a *API) Base() *url.URL { return a.base }

// SetRetryScale scales retry backoff; tests use a large value to shorten waits.
func (a *API) SetRetryScale(scale uint64) {
	if scale == 0 {
		scale = 1
	}
	a.retryScale = scale
}

// request builds a request with the URL, User-Agent, and bearer token.
func (a *API) request(method, path, token string, body io.Reader) (*http.Request, error) {
	if a.base == nil {
		return nil, &NoAPIError{Message: a.brand.Render(a.brand.NoAPIError, Version)}
	}
	target := *a.base
	setAPIPath(&target, path)
	target.RawQuery = ""
	target.Fragment = ""
	request, err := http.NewRequest(method, target.String(), body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", a.UserAgent())
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return request, nil
}

// send sends a request and returns on success; retryable failures are retried with exponential backoff, and the last error is returned.
func (a *API) send(ctx context.Context, repeat protocol.Repeat, build func() (*http.Request, error)) (*http.Response, error) {
	attempt := uint32(0)
	for {
		request, err := build()
		if err != nil {
			return nil, err
		}
		request = request.WithContext(ctx)
		response, err := a.http.Do(request)
		retryAfter := ""
		if err == nil {
			if response.StatusCode < http.StatusBadRequest {
				return response, nil
			}
			retryAfter = strings.TrimSpace(response.Header.Get("Retry-After"))
			if attempt >= protocol.Retries || !protocol.RetryableStatus(uint16(response.StatusCode), repeat) {
				return nil, errorResponse(response)
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxAPIResponseBody))
			_ = response.Body.Close()
		} else {
			if attempt >= protocol.Retries || !retryableError(err, repeat) {
				return nil, err
			}
		}
		minimum, maximum := protocol.RetryDelayMS(attempt, retryAfter)
		delay := minimum
		if maximum > minimum {
			delay += uint64(rand.IntN(int(maximum-minimum) + 1))
		}
		if scale := a.retryScale; scale > 1 {
			delay /= scale
		}
		if delay > 0 {
			timer := time.NewTimer(time.Duration(delay) * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		attempt++
	}
}

// retryableError reports whether a request can be retried: idempotent requests
// may retry connection, timeout, and request-stage failures; one-shot requests retry only failures before the connection is established.
func retryableError(err error, repeat protocol.Repeat) bool {
	if isTLSVerificationError(err) || isFatalRedirectError(err) {
		return false
	}
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		return false
	}
	var opErr *net.OpError
	if errors.As(urlErr.Err, &opErr) && opErr.Op == "dial" {
		return true
	}
	return repeat == protocol.RepeatIdempotent
}

// errorResponse prefers an API error body and otherwise falls back to the status message.
func errorResponse(response *http.Response) error {
	defer func() { _ = response.Body.Close() }()
	body, _ := readLimitedBody(response.Body, maxAPIResponseBody)
	var apiError protocol.APIError
	tag, message := "HttpError", protocol.StatusMessage(uint16(response.StatusCode), string(body))
	if err := json.Unmarshal(body, &apiError); err == nil {
		tag = apiError.Tag
		message = apiError.Message
	}
	return &APIError{Status: response.StatusCode, Tag: tag, Message: message}
}

// readLimitedBody reads at most limit bytes. A body larger than the limit is
// rejected before it can be fully buffered.
func readLimitedBody(body io.Reader, limit int64) ([]byte, error) {
	if body == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, &InvalidError{Message: fmt.Sprintf("API response body exceeds %d bytes", limit)}
	}
	return data, nil
}

// decodeJSON reads a bounded response body and decodes one JSON value.
func decodeJSON(response *http.Response, target any, limit int64) error {
	data, err := readLimitedBody(response.Body, limit)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}

var (
	errCrossOriginRedirect = errors.New("client: refusing cross-origin redirect")
	errTooManyRedirects    = errors.New("client: too many redirects")
)

// sameOriginRedirect only follows redirects that stay on the original origin
// (scheme, hostname, and effective port). This keeps bearer tokens and API
// paths from being sent to a third party.
func sameOriginRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errTooManyRedirects
	}
	if len(via) == 0 {
		return nil
	}
	if !sameOrigin(via[0].URL, request.URL) {
		return errCrossOriginRedirect
	}
	return nil
}

func sameOrigin(a, b *url.URL) bool {
	if !strings.EqualFold(a.Scheme, b.Scheme) || !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectivePort(a) == effectivePort(b)
}

func effectivePort(target *url.URL) string {
	if port := target.Port(); port != "" {
		return port
	}
	switch strings.ToLower(target.Scheme) {
	case "https", "wss":
		return "443"
	case "http", "ws":
		return "80"
	default:
		return ""
	}
}

// Create creates a tunnel with POST /api/tunnel and an empty JSON object.
func (a *API) Create(ctx context.Context) (*protocol.CreateTunnelResponse, error) {
	response, err := a.send(ctx, protocol.RepeatOnce, func() (*http.Request, error) {
		request, err := a.request(http.MethodPost, "/api/tunnel", "", strings.NewReader("{}"))
		if err != nil {
			return nil, err
		}
		request.Header.Set("Content-Type", "application/json")
		return request, nil
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	var created protocol.CreateTunnelResponse
	if err := decodeJSON(response, &created, maxAPIResponseBody); err != nil {
		return nil, err
	}
	return &created, nil
}

// Get fetches a tunnel with GET /api/tunnel/:id.
func (a *API) Get(ctx context.Context, token, id string) (*protocol.TunnelInfo, error) {
	response, err := a.send(ctx, protocol.RepeatIdempotent, func() (*http.Request, error) {
		return a.request(http.MethodGet, tunnelPath(id, ""), token, nil)
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	var info protocol.TunnelInfo
	if err := decodeJSON(response, &info, maxAPIResponseBody); err != nil {
		return nil, err
	}
	return &info, nil
}

// BindCertificate binds a certificate with POST /api/tunnel/:id/certificate.
func (a *API) BindCertificate(ctx context.Context, token, id, csr string) (*protocol.CertificateInfo, error) {
	body, err := json.Marshal(protocol.BindCertificateRequest{CSR: csr})
	if err != nil {
		return nil, err
	}
	response, err := a.send(ctx, protocol.RepeatIdempotent, func() (*http.Request, error) {
		request, err := a.request(http.MethodPost, tunnelPath(id, "/certificate"), token, strings.NewReader(string(body)))
		if err != nil {
			return nil, err
		}
		request.Header.Set("Content-Type", "application/json")
		return request, nil
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	var info protocol.CertificateInfo
	if err := decodeJSON(response, &info, maxCertificateResponseBody); err != nil {
		return nil, err
	}
	return &info, nil
}

// Certificate fetches a certificate with GET /api/tunnel/:id/certificate.
func (a *API) Certificate(ctx context.Context, token, id string) (*protocol.CertificateInfo, error) {
	response, err := a.send(ctx, protocol.RepeatIdempotent, func() (*http.Request, error) {
		return a.request(http.MethodGet, tunnelPath(id, "/certificate"), token, nil)
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	var info protocol.CertificateInfo
	if err := decodeJSON(response, &info, maxCertificateResponseBody); err != nil {
		return nil, err
	}
	return &info, nil
}

// Remove deletes a tunnel with DELETE /api/tunnel/:id.
func (a *API) Remove(ctx context.Context, token, id string) error {
	response, err := a.send(ctx, protocol.RepeatOnce, func() (*http.Request, error) {
		return a.request(http.MethodDelete, tunnelPath(id, ""), token, nil)
	})
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxAPIResponseBody))
	return response.Body.Close()
}

// ConnectURL returns /api/tunnel/:id/connect, mapping https to wss and http to ws.
func (a *API) ConnectURL(id string) *url.URL {
	if a == nil || a.base == nil {
		return &url.URL{}
	}
	target := *a.base
	setAPIPath(&target, tunnelPath(id, "/connect"))
	target.RawQuery = ""
	target.Fragment = ""
	if target.Scheme == "https" {
		target.Scheme = "wss"
	} else {
		target.Scheme = "ws"
	}
	return &target
}

// tunnelPath builds the API path for a tunnel and encodes id as one segment.
func tunnelPath(id, suffix string) string {
	return "/api/tunnel/" + url.PathEscape(id) + suffix
}

// setAPIPath keeps the API base path and applies escapedPath as a suffix. Path
// and RawPath are set together so an escaped id is not double-escaped.
func setAPIPath(target *url.URL, escapedPath string) {
	basePath := target.Path
	baseRaw := target.EscapedPath()
	decoded, err := url.PathUnescape(escapedPath)
	if err != nil {
		decoded = escapedPath
	}
	target.Path = joinAPIPath(basePath, decoded)
	target.RawPath = joinAPIPath(baseRaw, escapedPath)
}

func joinAPIPath(prefix, path string) string {
	if prefix == "" || prefix == "/" {
		return path
	}
	return strings.TrimRight(prefix, "/") + "/" + strings.TrimLeft(path, "/")
}
