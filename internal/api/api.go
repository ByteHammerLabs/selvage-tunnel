package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/analytics"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/limits"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

// MaxBody is the API request body limit.
const MaxBody = 1024 * 1024

// adminBodyLimit is the admin request body limit (64 MiB).
const adminBodyLimit = 64 * 1024 * 1024

// websocketGUID is the RFC 6455 accept-key constant.
const websocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// backlogRetryMS is the retry interval while certificate issuance is backlogged.
const backlogRetryMS uint64 = limits.BacklogRetryMS

// Response is a complete HTTP response. A non-nil Stream makes the body streamed.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
	// Stream produces the response body in chunks, with Body empty. io.EOF marks
	// normal completion; any other error ends the stream early.
	Stream StreamBody
}

// StreamBody is a streamed response body: each Next call returns one chunk.
type StreamBody interface {
	Next() ([]byte, error)
}

// NewResponse returns a response with the given status, no entity headers, and an empty body.
func NewResponse(status int) *Response {
	return &Response{Status: status, Header: http.Header{}}
}

// JSONResponse returns a response with content type application/json.
func JSONResponse(status int, body any) *Response {
	response := NewResponse(status)
	response.Header.Set("Content-Type", "application/json")
	response.Body = marshal(body)
	return response
}

// TextResponse returns a response with content type text/plain;charset=UTF-8.
func TextResponse(status int, text string) *Response {
	response := NewResponse(status)
	response.Header.Set("Content-Type", "text/plain;charset=UTF-8")
	response.Body = []byte(text)
	return response
}

// marshal serializes a response body without escaping <, >, or & and without a trailing newline.
func marshal(value any) []byte {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		panic("api: responses serialize: " + err.Error())
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte{'\n'})
}

// field is one key/value pair in an ordered JSON object.
type field struct {
	key   string
	value any
}

// ordered writes a JSON object in the given field order so error bodies keep a stable key order.
func ordered(status int, fields ...field) *Response {
	var out bytes.Buffer
	out.WriteByte('{')
	for index, entry := range fields {
		if index > 0 {
			out.WriteByte(',')
		}
		out.Write(marshal(entry.key))
		out.WriteByte(':')
		out.Write(marshal(entry.value))
	}
	out.WriteByte('}')
	response := NewResponse(status)
	response.Header.Set("Content-Type", "application/json")
	response.Body = out.Bytes()
	return response
}

// unauthorized returns the 401 error response.
func unauthorized() *Response {
	return ordered(
		http.StatusUnauthorized,
		field{"_tag", "UnauthorizedError"},
		field{"message", "Invalid bearer token"},
	)
}

// tunnelNotFound returns the 404 response for a missing tunnel.
func tunnelNotFound(id string) *Response {
	return ordered(
		http.StatusNotFound,
		field{"_tag", "TunnelNotFoundError"},
		field{"tunnelID", id},
		field{"message", "Tunnel not found"},
	)
}

// certificateNotFound returns the 404 response for a missing certificate.
func certificateNotFound(id string) *Response {
	return ordered(
		http.StatusNotFound,
		field{"_tag", "CertificateNotFoundError"},
		field{"tunnelID", id},
		field{"message", "Certificate not found"},
	)
}

// unavailable returns a 503 response whose message uses the outermost API context.
// Storage errors therefore read `storage unavailable`, and the underlying cause stays in the log (store.Unavailable).
func unavailable(message error) *Response {
	text := message.Error()
	var readable interface{ APIMessage() string }
	if errors.As(message, &readable) {
		text = readable.APIMessage()
	}
	return ordered(
		http.StatusServiceUnavailable,
		field{"_tag", "ServiceUnavailableError"},
		field{"message", text},
	)
}

// rateLimited adds `try again in` followed by the retry delay rounded up to whole minutes.
func rateLimited(message string, retryAfterMS uint64) *Response {
	minutes := (retryAfterMS + 59_999) / 60_000
	if minutes < 1 {
		minutes = 1
	}
	when := strconv.FormatUint(minutes, 10) + " minutes"
	if minutes == 1 {
		when = "a minute"
	}
	response := ordered(
		http.StatusTooManyRequests,
		field{"_tag", "RateLimitedError"},
		field{"message", message + "; try again in " + when},
	)
	return retryAfter(response, retryAfterMS)
}

// backlogged returns the 503 response used while certificate issuance is backlogged.
func backlogged() *Response {
	return retryAfter(unavailable(errors.New("certificate issuance is busy; try again later")), backlogRetryMS)
}

// retryAfter sets Retry-After to the delay in seconds, rounded up and at least one.
func retryAfter(response *Response, retryAfterMS uint64) *Response {
	seconds := (retryAfterMS + 999) / 1000
	if seconds < 1 {
		seconds = 1
	}
	response.Header.Set("Retry-After", strconv.FormatUint(seconds, 10))
	return response
}

// bearer extracts the bearer token from Authorization, matching the scheme case-insensitively.
func bearer(header http.Header) string {
	value := header.Get("Authorization")
	if len(value) < 7 {
		return ""
	}
	if strings.EqualFold(value[:7], "bearer ") {
		return value[7:]
	}
	return ""
}

// userAgent returns the request User-Agent. It returns nil when the header is
// missing or its value contains bytes outside visible ASCII.
func userAgent(r *http.Request) *string {
	value := r.Header.Get("User-Agent")
	if value == "" {
		return nil
	}
	for index := 0; index < len(value); index++ {
		if value[index] < 0x20 || value[index] > 0x7E {
			return nil
		}
	}
	return &value
}

// PercentDecode implements decodeURIComponent: valid %XX sequences are decoded,
// and the input is returned unchanged when the result is not valid UTF-8.
func PercentDecode(value string) string {
	raw := []byte(value)
	out := make([]byte, 0, len(raw))
	for index := 0; index < len(raw); {
		if raw[index] == '%' && index+2 < len(raw) {
			high, highOK := hexDigit(raw[index+1])
			low, lowOK := hexDigit(raw[index+2])
			if highOK && lowOK {
				out = append(out, high*16+low)
				index += 3
				continue
			}
		}
		out = append(out, raw[index])
		index++
	}
	if !utf8Valid(out) {
		return value
	}
	return string(out)
}

// hexDigit parses one hexadecimal digit.
func hexDigit(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	case value >= 'A' && value <= 'F':
		return value - 'A' + 10, true
	}
	return 0, false
}

// utf8Valid reports whether a byte sequence is valid UTF-8.
func utf8Valid(data []byte) bool {
	for index := 0; index < len(data); {
		lead := data[index]
		if lead < 0x80 {
			index++
			continue
		}
		width := 0
		switch {
		case lead >= 0xC2 && lead <= 0xDF:
			width = 2
		case lead >= 0xE0 && lead <= 0xEF:
			width = 3
		case lead >= 0xF0 && lead <= 0xF4:
			width = 4
		default:
			return false
		}
		if index+width > len(data) {
			return false
		}
		for offset := 1; offset < width; offset++ {
			if data[index+offset] < 0x80 || data[index+offset] > 0xBF {
				return false
			}
		}
		index += width
	}
	return true
}

// DeriveAcceptKey computes the WebSocket accept key from Sec-WebSocket-Key.
func DeriveAcceptKey(key []byte) string {
	hash := sha1.New()
	hash.Write(key)
	hash.Write([]byte(websocketGUID))
	return base64.StdEncoding.EncodeToString(hash.Sum(nil))
}

// payload reads a JSON request body. A non-JSON content type returns 415, and an
// unreadable or invalid body returns a bare 400.
func payload(r *http.Request) (any, *Response) {
	if values := r.Header.Values("Content-Type"); len(values) > 0 {
		mime := strings.TrimSpace(strings.SplitN(values[0], ";", 2)[0])
		if !strings.EqualFold(mime, "application/json") {
			response := TextResponse(http.StatusUnsupportedMediaType, "Unsupported content-type: "+mime)
			response.Header.Set("Content-Type", "text/plain")
			return nil, response
		}
	}
	body, err := readLimited(r.Body, MaxBody)
	if err != nil {
		return nil, NewResponse(http.StatusBadRequest)
	}
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		return nil, NewResponse(http.StatusBadRequest)
	}
	return value, nil
}

// readLimited reads at most limit bytes and fails when the body is larger.
func readLimited(body io.Reader, limit int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("body is too large")
	}
	return data, nil
}

// Stats holds bridge and forwarding counters.
type Stats struct {
	// TunnelConnections is the number of established bridges.
	TunnelConnections atomic.Uint64
	// ForwardedOut is the number of requests forwarded to a tunnel.
	ForwardedOut atomic.Uint64
	// ForwardedIn is the number of responses coming back from tunnels.
	ForwardedIn atomic.Uint64
	// ForwardFailures is the number of failed forwards.
	ForwardFailures atomic.Uint64
}

// Count increments a counter.
func Count(counter *atomic.Uint64) {
	counter.Add(1)
}

// Shutdown closes in-flight connections after they drain. The zero value works:
// both channels are created lazily, so App can be built with a struct literal.
type Shutdown struct {
	open      atomic.Int64
	draining  atomic.Bool
	init      sync.Once
	onceDrain sync.Once
	onceClose sync.Once
	drained   chan struct{}
	closing   chan struct{}
}

// signals returns the `drained` and `closing` channels, creating them on first use.
func (s *Shutdown) signals() (drained chan struct{}, closing chan struct{}) {
	s.init.Do(func() {
		s.drained = make(chan struct{})
		s.closing = make(chan struct{})
	})
	return s.drained, s.closing
}

// Connection registers an in-flight connection. The returned release must be called
// after the connection really ends.
func (s *Shutdown) Connection() (release func()) {
	s.open.Add(1)
	return func() { s.open.Add(-1) }
}

// OpenConnections reports how many connections are still serving requests.
func (s *Shutdown) OpenConnections() int {
	return int(s.open.Load())
}

// Drain asks open connections to close once they become idle.
func (s *Shutdown) Drain() {
	drained, _ := s.signals()
	s.draining.Store(true)
	s.onceDrain.Do(func() { close(drained) })
}

// Draining reports whether draining has started.
func (s *Shutdown) Draining() bool {
	return s.draining.Load()
}

// CloseSignal returns the shutdown signal a connection should wait on.
// Connections accepted after draining starts wait for `closing`.
func (s *Shutdown) CloseSignal(late bool) <-chan struct{} {
	drained, closing := s.signals()
	if late {
		return closing
	}
	return drained
}

// Close drains in-flight connections within timeout and reports whether all of them finished.
func (s *Shutdown) Close(timeout time.Duration) bool {
	// Close also starts draining so connections that are already open
	// exit once they become idle.
	s.Drain()
	_, closing := s.signals()
	s.onceClose.Do(func() { close(closing) })
	deadline := time.Now().Add(timeout)
	for s.open.Load() > 0 {
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	return true
}

// ResolvedKind is the kind of static-asset resolution result.
type ResolvedKind uint8

const (
	// ResolvedFile means a directly writable asset was found.
	ResolvedFile ResolvedKind = iota
	// ResolvedRedirect means the request should be redirected with 307 to another path.
	ResolvedRedirect
	// ResolvedNotFound means the resource does not exist.
	ResolvedNotFound
)

// Asset is a static resource that can be written directly.
type Asset struct {
	// Body is the response body.
	Body []byte
	// ContentType is the response content type.
	ContentType string
	// ETag is the strong validator.
	ETag string
	// Immutable means the content never changes and can be cached long-term.
	Immutable bool
}

type Resolved struct {
	// Kind is the result kind.
	Kind ResolvedKind
	// Asset is set only for ResolvedFile.
	Asset Asset
	// Location is set only for ResolvedRedirect.
	Location string
}

type Website interface {
	Resolve(path string) Resolved
}

type Admin interface {
	// Authorized reports whether the bearer token is accepted.
	Authorized(token string) bool
	// Handle processes an admin path. path has no /api/admin/ prefix but may contain
	// a query string, and body is the raw request body.
	Handle(ctx context.Context, app *App, path string, body []byte) *Response
}

// BridgeRunner takes over an upgraded connection and owns reading, writing, and closing it.
type BridgeRunner interface {
	Run(ctx context.Context, service *service.Service, id string, conn net.Conn, client service.ClientInfo)
}

// PeerHandler runs the peer-mode signaling and relay sockets after the
// WebSocket upgrade. It is optional: a nil handler makes /api/peer/** return
// 503, just as a nil Bridge does on /api/tunnel/**/connect.
// peerSourceHandler lets a PeerHandler receive the API layer's trusted client
// address, when one is available, without changing the base interface.
type peerSourceHandler interface {
	ConnectWithSource(ctx context.Context, version peerproto.Version, code string, conn net.Conn, source netip.Addr)
	RelayWithSource(ctx context.Context, version peerproto.Version, code, token string, conn net.Conn, source netip.Addr)
}

type PeerHandler interface {
	// Connect runs one signaling socket. code is already percent-decoded.
	Connect(ctx context.Context, version peerproto.Version, code string, conn net.Conn)
	// Relay runs one paired byte-relay socket.
	Relay(ctx context.Context, version peerproto.Version, code, token string, conn net.Conn)
	// ValidRelay lets the HTTP layer reject a bad token with 404 before the
	// upgrade. Relay revalidates after the upgrade to close the race.
	ValidRelay(version peerproto.Version, code, token string) bool
}

// App is the shared HTTP state. Stats is held by value and accessed through a
// pointer; the counters themselves are atomic.
type App struct {
	// Service is the tunnel service.
	Service *service.Service
	// Website resolves static assets; nil always returns 404.
	Website Website
	// Admin handles /api/admin/*; when nil the prefix returns 404.
	Admin Admin
	// Stats holds bridge and forwarding counters.
	Stats Stats
	// Shutdown controls draining and closing.
	Shutdown Shutdown
	Bridge   BridgeRunner
	// Peer takes over connections after the /api/peer/** 101 response; nil returns 503.
	Peer PeerHandler
	// Brand selects product-visible names (for example the OpenAPI title).
	Brand protocol.Brand
	// Ready is the readiness probe used by /readyz. nil makes the endpoint 503.
	Ready func(context.Context) error
}

func (a *App) brand() protocol.Brand {
	if a.Brand.Name == "" {
		return protocol.DefaultBrand()
	}
	return a.Brand
}

// Handle maps a request to a response. w is used only for the /connect
// upgrade, where Go needs it to hijack the connection.
func (a *App) Handle(w http.ResponseWriter, r *http.Request) *Response {
	path := requestPath(r)
	if path == "/health" {
		return JSONResponse(http.StatusOK, map[string]bool{"ok": true})
	}
	if path == "/readyz" {
		if a.Ready == nil {
			return JSONResponse(http.StatusServiceUnavailable, map[string]string{"error": "readiness is not configured"})
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := a.Ready(ctx); err != nil {
			return JSONResponse(http.StatusServiceUnavailable, map[string]string{"error": "not ready"})
		}
		return JSONResponse(http.StatusOK, map[string]bool{"ok": true})
	}
	if code, ok := peerConnectPath(path); ok && r.Method == http.MethodGet {
		return a.peerUpgrade(w, r, PercentDecode(code), false)
	}
	if code, ok := peerRelayPath(path); ok && r.Method == http.MethodGet {
		return a.peerUpgrade(w, r, PercentDecode(code), true)
	}
	if id, ok := connectPath(path); ok && r.Method == http.MethodGet {
		return a.upgrade(w, PercentDecode(id), r)
	}
	if rest, ok := strings.CutPrefix(path, "/api/admin/"); ok && a.Admin != nil {
		if r.Method != http.MethodPost || !a.Admin.Authorized(bearer(r.Header)) {
			return NewResponse(http.StatusNotFound)
		}
		if r.URL.RawQuery != "" {
			rest += "?" + r.URL.RawQuery
		}
		body, err := readLimited(r.Body, adminBodyLimit)
		if err != nil {
			return NewResponse(http.StatusBadRequest)
		}
		return a.Admin.Handle(r.Context(), a, rest, body)
	}
	if strings.HasPrefix(path, "/api/") || path == "/openapi.json" {
		return a.api(r)
	}
	return a.staticFile(r)
}

// requestPath returns the raw request path without percent-decoding.
func requestPath(r *http.Request) string {
	return r.URL.EscapedPath()
}

// connectPath extracts id from /api/tunnel/{id}/connect. Empty ids and ids
// containing / do not match.
func connectPath(path string) (string, bool) {
	id, ok := strings.CutPrefix(path, "/api/tunnel/")
	if !ok {
		return "", false
	}
	id, ok = strings.CutSuffix(id, "/connect")
	if !ok {
		return "", false
	}
	if id == "" || strings.Contains(id, "/") {
		return "", false
	}
	return id, true
}

// peerConnectPath / peerRelayPath split /api/peer/{code}/{connect,relay}.
// The code is one path segment; deeper paths are not peer routes.
func peerConnectPath(path string) (string, bool) { return peerPath(path, "/connect") }
func peerRelayPath(path string) (string, bool)   { return peerPath(path, "/relay") }

func peerPath(path, suffix string) (string, bool) {
	rest, ok := strings.CutPrefix(path, "/api/peer/")
	if !ok {
		return "", false
	}
	code, ok := strings.CutSuffix(rest, suffix)
	if !ok || code == "" || strings.Contains(code, "/") {
		return "", false
	}
	return code, true
}

// api handles /api/ and /openapi.json.
func (a *App) api(r *http.Request) *Response {
	path := requestPath(r)
	if path == "/openapi.json" {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			response := NewResponse(http.StatusOK)
			response.Header.Set("Content-Type", "application/json")
			response.Body = []byte(openapiBody(a.brand()))
			return response
		}
		return NewResponse(http.StatusNotFound)
	}
	segments := make([]string, 0, 4)
	for _, segment := range strings.Split(path, "/") {
		if segment == "" {
			continue
		}
		segments = append(segments, PercentDecode(segment))
	}
	method := r.Method
	get := method == http.MethodGet || method == http.MethodHead
	switch {
	case len(segments) == 2 && segments[0] == "api" && segments[1] == "tunnel" && method == http.MethodPost:
		return a.create(r)
	case len(segments) == 3 && segments[0] == "api" && segments[1] == "tunnel" && get:
		id := segments[2]
		lookup, err := a.Service.Info(r.Context(), id, bearer(r.Header))
		if err != nil {
			return unavailable(err)
		}
		switch lookup.Kind {
		case service.LookupOK:
			return JSONResponse(http.StatusOK, lookup.Value)
		case service.LookupUnauthorized:
			return unauthorized()
		default:
			return tunnelNotFound(id)
		}
	case len(segments) == 3 && segments[0] == "api" && segments[1] == "tunnel" && method == http.MethodDelete:
		id := segments[2]
		lookup, err := a.Service.Remove(r.Context(), id, bearer(r.Header))
		if err != nil {
			return unavailable(err)
		}
		switch lookup.Kind {
		case service.LookupOK:
			return NewResponse(http.StatusNoContent)
		case service.LookupUnauthorized:
			return unauthorized()
		default:
			return tunnelNotFound(id)
		}
	case len(segments) == 4 && segments[0] == "api" && segments[1] == "tunnel" && segments[3] == "certificate" && method == http.MethodPost:
		return a.bind(segments[2], r)
	case len(segments) == 4 && segments[0] == "api" && segments[1] == "tunnel" && segments[3] == "certificate" && get:
		id := segments[2]
		lookup, err := a.Service.Certificate(r.Context(), id, bearer(r.Header))
		if err != nil {
			return unavailable(err)
		}
		switch lookup.Kind {
		case service.CertificateLookupOK:
			return JSONResponse(http.StatusOK, lookup.Certificate)
		case service.CertificateLookupUnauthorized:
			return unauthorized()
		case service.CertificateLookupNotFound:
			return tunnelNotFound(id)
		default:
			return certificateNotFound(id)
		}
	case len(segments) == 4 && segments[0] == "api" && segments[1] == "tunnel" && segments[3] == "connect" && get:
		return JSONResponse(http.StatusOK, true)
	}
	return NewResponse(http.StatusNotFound)
}

// created is the response body for tunnel creation, with fields in declaration order.
type created struct {
	Tunnel record.TunnelView `json:"tunnel"`
	Token  string            `json:"token"`
}

// create handles POST /api/tunnel.
func (a *App) create(r *http.Request) *Response {
	body, failure := payload(r)
	if failure != nil {
		return failure
	}
	object, ok := body.(map[string]any)
	if !ok {
		return NewResponse(http.StatusBadRequest)
	}
	if name, present := object["name"]; present && name != nil {
		if _, isString := name.(string); isString {
			return ordered(
				http.StatusBadRequest,
				field{"_tag", "InvalidRequestError"},
				field{"message", "Custom tunnel names are not supported; omit name to get a random hostname"},
			)
		}
		return NewResponse(http.StatusBadRequest)
	}
	if rateLimits := a.Service.Limits(); rateLimits != nil {
		if rateLimits.Backlogged(r.Context()) {
			return backlogged()
		}
		if client, ok := clientAddress(rateLimits, r); ok {
			verdict, err := rateLimits.Create(r.Context(), client)
			if err != nil {
				return unavailable(err)
			}
			if !verdict.Allowed {
				return rateLimited("Too many tunnels created from this address", verdict.RetryAfterMS)
			}
		}
	}
	id := crypto.Slug()
	token := crypto.Token()
	view, err := a.Service.Create(r.Context(), id, crypto.HashToken(token))
	if err != nil {
		return unavailable(err)
	}
	if view == nil {
		return ordered(
			http.StatusConflict,
			field{"_tag", "HostnameUnavailableError"},
			field{"name", id},
			field{"message", "Hostname is unavailable"},
		)
	}
	event := map[string]any{"tunnel_id": id}
	for key, value := range analytics.ClientWithNames(userAgent(r), a.brand().AnalyticsCLINames, a.brand().AnalyticsSDKNames).Fields() {
		event[key] = value
	}
	if a.Service.Analytics != nil {
		a.Service.Analytics.Publish("tunnel.created", event)
	}
	return JSONResponse(http.StatusCreated, created{Tunnel: *view, Token: token})
}

// bind handles POST /api/tunnel/{id}/certificate.
func (a *App) bind(id string, r *http.Request) *Response {
	token := bearer(r.Header)
	body, failure := payload(r)
	if failure != nil {
		return failure
	}
	object, ok := body.(map[string]any)
	if !ok {
		return NewResponse(http.StatusBadRequest)
	}
	csr, ok := object["csr"].(string)
	if !ok {
		return NewResponse(http.StatusBadRequest)
	}
	result, err := a.Service.BindCertificate(r.Context(), id, token, csr)
	if err != nil {
		return unavailable(err)
	}
	switch result.Kind {
	case service.BindOK:
		return JSONResponse(http.StatusAccepted, result.Certificate)
	case service.BindUnauthorized:
		return unauthorized()
	case service.BindNotFound:
		return tunnelNotFound(id)
	case service.BindInvalidRequest:
		return ordered(
			http.StatusBadRequest,
			field{"_tag", "InvalidRequestError"},
			field{"message", result.Message},
		)
	case service.BindInvalidHostname:
		return ordered(
			http.StatusBadRequest,
			field{"_tag", "InvalidHostnameError"},
			field{"provided", result.Provided},
			field{"expected", result.Expected},
			field{"message", "CSR hostname does not match tunnel hostname"},
		)
	case service.BindInProgress:
		return ordered(
			http.StatusConflict,
			field{"_tag", "CertificateInProgressError"},
			field{"tunnelID", id},
			field{"message", "Certificate issuance is already in progress"},
		)
	case service.BindUnavailable:
		return unavailable(errors.New(result.Message))
	case service.BindRateLimited:
		return rateLimited("Too many new certificates requested for this tunnel", result.RetryAfterMS)
	case service.BindBacklogged:
		return backlogged()
	}
	return unavailable(errors.New("certificate bind returned an unknown result"))
}

// upgrade handles GET /api/tunnel/{id}/connect. The connection is handed to Bridge
// after the 101 response; the handshake is completed here because Go's Hijack
// does not provide a response object.
func (a *App) upgrade(w http.ResponseWriter, id string, r *http.Request) *Response {
	exists, err := a.Service.Exists(r.Context(), id)
	if err != nil {
		return unavailable(err)
	}
	if !exists {
		return TextResponse(http.StatusNotFound, "Tunnel not found")
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return TextResponse(http.StatusUpgradeRequired, "Expected WebSocket upgrade")
	}
	offered := make([]string, 0, 4)
	for _, value := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(value, ",") {
			offered = append(offered, strings.TrimSpace(part))
		}
	}
	bridgeProtocol := a.brand().Protocol.BridgeSubprotocol
	protocol := ""
	for _, value := range offered {
		if value == bridgeProtocol {
			protocol = bridgeProtocol
			break
		}
	}
	if protocol == "" {
		return TextResponse(http.StatusUpgradeRequired, "Expected "+bridgeProtocol+" WebSocket subprotocol")
	}
	keys := r.Header.Values("Sec-WebSocket-Key")
	if len(keys) == 0 {
		return TextResponse(http.StatusBadRequest, "Missing Sec-WebSocket-Key")
	}
	accept := DeriveAcceptKey([]byte(keys[0]))
	// Upstream clients put the token in the attach frame; if a client also
	// sends it as HTTP bearer, reject bad credentials before hijacking.
	if token := bearer(r.Header); token != "" {
		authorized, err := a.Service.AuthorizeBridge(r.Context(), id, token)
		if err != nil {
			return unavailable(err)
		}
		if !authorized {
			return unauthorized()
		}
	}
	pending, err := a.Service.PendingBridges(r.Context(), id)
	if err != nil {
		return unavailable(err)
	}
	if pending >= service.MaxPendingBridges {
		return TextResponse(http.StatusTooManyRequests, "Too many pending bridge connections")
	}
	if a.Bridge == nil {
		return unavailable(errors.New("bridge is not available"))
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		return unavailable(errors.New("connection cannot be upgraded"))
	}
	conn, buffered, err := hijacker.Hijack()
	if err != nil {
		return unavailable(err)
	}
	handshake := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n" +
		"Sec-WebSocket-Protocol: " + protocol + "\r\n\r\n"
	if _, err := buffered.WriteString(handshake); err != nil {
		_ = conn.Close()
		return nil
	}
	if err := buffered.Flush(); err != nil {
		_ = conn.Close()
		return nil
	}
	upgraded := bufferedConn{Conn: conn, reader: buffered.Reader}
	client := analytics.ClientWithNames(userAgent(r), a.brand().AnalyticsCLINames, a.brand().AnalyticsSDKNames)
	runner := a.Bridge
	tunnel := a.Service
	go func() {
		defer func() { _ = conn.Close() }()
		runner.Run(context.Background(), tunnel, id, upgraded, client)
	}()
	return nil
}

// peerUpgrade handles GET /api/peer/{code}/{connect,relay}. It is a separate
// handshake from the v1 tunnel upgrade so the v1 status/body behavior stays
// byte-for-byte unchanged.
func (a *App) peerUpgrade(w http.ResponseWriter, r *http.Request, code string, relay bool) *Response {
	if a.Peer == nil {
		return unavailable(errors.New("peer rooms are not available"))
	}
	protocolConfig := a.brand().Protocol
	candidates := []string{protocolConfig.P2PSubprotocolV3, protocolConfig.P2PSubprotocolV2}
	if relay {
		candidates = []string{protocolConfig.P2PRelaySubprotocolV3, protocolConfig.P2PRelaySubprotocolV2}
	}
	expected := "Expected " + strings.Join(candidates, " or ") + " WebSocket subprotocol"
	chosen := selectSubprotocol(r, candidates...)
	version := peerproto.VersionV2
	if chosen == protocolConfig.P2PSubprotocolV3 || chosen == protocolConfig.P2PRelaySubprotocolV3 {
		version = peerproto.VersionV3
	}
	if version == peerproto.VersionV3 {
		if !peerproto.ValidNameplate(code) {
			return TextResponse(http.StatusNotFound, "Peer room not found")
		}
	} else if !peerproto.ValidCode(code) {
		return TextResponse(http.StatusNotFound, "Peer room not found")
	}
	token := ""
	if relay {
		token = bearerToken(r.Header.Get("Authorization"))
		if !a.Peer.ValidRelay(version, code, token) {
			return TextResponse(http.StatusNotFound, "Peer relay not found")
		}
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return TextResponse(http.StatusUpgradeRequired, "Expected WebSocket upgrade")
	}
	if chosen == "" {
		return TextResponse(http.StatusUpgradeRequired, expected)
	}
	keys := r.Header.Values("Sec-WebSocket-Key")
	if len(keys) == 0 {
		return TextResponse(http.StatusBadRequest, "Missing Sec-WebSocket-Key")
	}
	accept := DeriveAcceptKey([]byte(keys[0]))
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		return unavailable(errors.New("connection cannot be upgraded"))
	}
	conn, buffered, err := hijacker.Hijack()
	if err != nil {
		return unavailable(err)
	}
	handshake := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n" +
		"Sec-WebSocket-Protocol: " + chosen + "\r\n\r\n"
	if _, err := buffered.WriteString(handshake); err != nil {
		_ = conn.Close()
		return nil
	}
	if err := buffered.Flush(); err != nil {
		_ = conn.Close()
		return nil
	}
	upgraded := bufferedConn{Conn: conn, reader: buffered.Reader}
	handler := a.Peer
	source := netip.Addr{}
	if a.Service != nil {
		if rateLimits := a.Service.Limits(); rateLimits != nil {
			if client, ok := clientAddress(rateLimits, r); ok {
				source = client
			}
		}
	}
	go func() {
		defer func() { _ = conn.Close() }()
		if sourced, ok := handler.(peerSourceHandler); ok {
			if relay {
				sourced.RelayWithSource(context.Background(), version, code, token, upgraded, source)
				return
			}
			sourced.ConnectWithSource(context.Background(), version, code, upgraded, source)
			return
		}
		if relay {
			handler.Relay(context.Background(), version, code, token, upgraded)
			return
		}
		handler.Connect(context.Background(), version, code, upgraded)
	}()
	return nil
}

// bearerToken extracts a Bearer token without accepting other auth schemes.
func bearerToken(value string) string {
	const prefix = "bearer "
	value = strings.TrimSpace(value)
	if len(value) < len(prefix) || !strings.EqualFold(value[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(value[len(prefix):])
}

// selectSubprotocol returns the first offered candidate, or the empty string.
func selectSubprotocol(r *http.Request, candidates ...string) string {
	for _, candidate := range candidates {
		if offersSubprotocol(r, candidate) {
			return candidate
		}
	}
	return ""
}

// offersSubprotocol reports whether the upgrade request offers protocol.
func offersSubprotocol(r *http.Request, protocol string) bool {
	for _, value := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(value, ",") {
			if strings.TrimSpace(part) == protocol {
				return true
			}
		}
	}
	return false
}

// bufferedConn reads bytes already buffered in bufio.Reader before reading from the connection.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

// Read implements io.Reader.
func (c bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (a *App) staticFile(r *http.Request) *Response {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return TextResponse(http.StatusNotFound, "Not found")
	}
	if a.Website == nil {
		return TextResponse(http.StatusNotFound, "Not found")
	}
	resolved := a.Website.Resolve(requestPath(r))
	switch resolved.Kind {
	case ResolvedFile:
		asset := resolved.Asset
		matches := false
		if values := r.Header.Values("If-None-Match"); len(values) > 0 {
			for _, tag := range strings.Split(values[0], ",") {
				if strings.TrimSpace(tag) == asset.ETag {
					matches = true
					break
				}
			}
		}
		var response *Response
		if matches {
			response = NewResponse(http.StatusNotModified)
		} else {
			response = NewResponse(http.StatusOK)
			response.Header.Set("Content-Type", asset.ContentType)
			response.Body = asset.Body
		}
		response.Header.Set("ETag", asset.ETag)
		if asset.Immutable {
			response.Header.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			response.Header.Set("Cache-Control", "public, max-age=0, must-revalidate")
		}
		return response
	case ResolvedRedirect:
		location := resolved.Location
		if r.URL.RawQuery != "" {
			location += "?" + r.URL.RawQuery
		}
		response := NewResponse(http.StatusTemporaryRedirect)
		if headerValue(location) {
			response.Header.Set("Location", location)
		}
		return response
	default:
		return TextResponse(http.StatusNotFound, "Not found")
	}
}

// headerValue reports whether a string can be used as a response header value.
func headerValue(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] < 0x20 && value[index] != '\t' || value[index] == 0x7f {
			return false
		}
	}
	return true
}

// ServeHTTP writes the result of Handle back to the connection.
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	response := a.Handle(w, r)
	if response == nil {
		return
	}
	if a.Shutdown.Draining() && response.Status != http.StatusSwitchingProtocols {
		response.Header.Set("Connection", "close")
	}
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.Status)
	if r.Method == http.MethodHead || !bodyAllowed(response.Status) {
		return
	}
	writeResponseBody(w, response)
}

// bodyAllowed reports whether a status code may carry a response body.
func bodyAllowed(status int) bool {
	return status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified
}
