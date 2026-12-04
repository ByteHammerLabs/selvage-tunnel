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

// MaxBody 是 API 请求体的上限，对齐上游 MAX_BODY。
const MaxBody = 1024 * 1024

// adminBodyLimit 是 admin 请求体的上限，对齐上游 64 * 1024 * 1024。
const adminBodyLimit = 64 * 1024 * 1024

// websocketGUID 是 RFC 6455 的 accept key 常量。
const websocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// backlogRetryMS 是待签发积压时的重试间隔，对齐上游 BACKLOG_RETRY_MS。
const backlogRetryMS uint64 = limits.BacklogRetryMS

// Response 是一整块 HTTP 响应，对齐上游 Response<Body>；Stream 非 nil 时为流式体（D97）。
type Response struct {
	Status int
	Header http.Header
	Body   []byte
	// Stream 逐块产出响应体，`Body` 此时为空：返回 `io.EOF` 表示正常结束，
	// 其它错误表示流提前结束（上游 `mpsc::Receiver<Result<Bytes>>` 的 `Err`）。
	Stream StreamBody
}

// StreamBody 是流式响应体，对齐上游 `Body` 的 streamed 形态：每次 `Next` 返回一块字节。
type StreamBody interface {
	Next() ([]byte, error)
}

// NewResponse 返回给定状态码、无实体头、空响应体的响应，对齐上游 response。
func NewResponse(status int) *Response {
	return &Response{Status: status, Header: http.Header{}}
}

// JSONResponse 返回 content-type 为 application/json 的响应，对齐上游 json_response。
func JSONResponse(status int, body any) *Response {
	response := NewResponse(status)
	response.Header.Set("Content-Type", "application/json")
	response.Body = marshal(body)
	return response
}

// TextResponse 返回 content-type 为 text/plain;charset=UTF-8 的响应，对齐上游 text_response。
func TextResponse(status int, text string) *Response {
	response := NewResponse(status)
	response.Header.Set("Content-Type", "text/plain;charset=UTF-8")
	response.Body = []byte(text)
	return response
}

// marshal 序列化响应体：不转义 <、>、&，不追加换行，对齐上游 serde_json::to_vec。
func marshal(value any) []byte {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		panic("api: responses serialize: " + err.Error())
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte{'\n'})
}

// field 是有序 JSON 对象的一个键值对，对齐上游 ordered 的 (&str, Value)。
type field struct {
	key   string
	value any
}

// ordered 按给定顺序手写 JSON 对象，保证错误体的键序与上游一致，对齐上游 ordered。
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

// unauthorized 对齐上游 unauthorized。
func unauthorized() *Response {
	return ordered(
		http.StatusUnauthorized,
		field{"_tag", "UnauthorizedError"},
		field{"message", "Invalid bearer token"},
	)
}

// tunnelNotFound 对齐上游 tunnel_not_found。
func tunnelNotFound(id string) *Response {
	return ordered(
		http.StatusNotFound,
		field{"_tag", "TunnelNotFoundError"},
		field{"tunnelID", id},
		field{"message", "Tunnel not found"},
	)
}

// certificateNotFound 对齐上游 certificate_not_found。
func certificateNotFound(id string) *Response {
	return ordered(
		http.StatusNotFound,
		field{"_tag", "CertificateNotFoundError"},
		field{"tunnelID", id},
		field{"message", "Certificate not found"},
	)
}

// unavailable 对齐上游 unavailable：message 取 anyhow 的 Display（最外层上下文），
// 存储错误因此只写 `storage unavailable`，底层原因留给日志（store.Unavailable）。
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

// rateLimited 对齐上游 rate_limited：文案带「try again in」与向上取整的分钟数。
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

// backlogged 对齐上游 backlogged。
func backlogged() *Response {
	return retryAfter(unavailable(errors.New("certificate issuance is busy; try again later")), backlogRetryMS)
}

// retryAfter 写入 Retry-After，秒数向上取整且至少 1，对齐上游 retry_after。
func retryAfter(response *Response, retryAfterMS uint64) *Response {
	seconds := (retryAfterMS + 999) / 1000
	if seconds < 1 {
		seconds = 1
	}
	response.Header.Set("Retry-After", strconv.FormatUint(seconds, 10))
	return response
}

// bearer 取 Authorization 里的 bearer token，方案名大小写不敏感，对齐上游 bearer。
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

// userAgent 取请求的 User-Agent，对齐上游 user_agent：
// 没有该头或值不是可见 ASCII 时为空指针（HeaderValue::to_str 的容忍域）。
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

// PercentDecode 实现 decodeURIComponent：合法的 %XX 解码，整体不是合法 UTF-8 时原样返回，
// 对齐上游 percent_decode。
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

// hexDigit 解析一位十六进制数字，对齐上游 char::to_digit(16)。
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

// utf8Valid 报告字节序列是否整体是合法 UTF-8。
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

// DeriveAcceptKey 由 Sec-WebSocket-Key 算出 accept key，对齐上游 tokio_tungstenite::derive_accept_key。
func DeriveAcceptKey(key []byte) string {
	hash := sha1.New()
	hash.Write(key)
	hash.Write([]byte(websocketGUID))
	return base64.StdEncoding.EncodeToString(hash.Sum(nil))
}

// payload 读 JSON 请求体：非 JSON 的 content-type 返回 415，读不出或解析失败返回裸 400，
// 对齐上游 payload。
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

// readLimited 最多读 limit 字节，超出即失败，对齐上游 Limited::new(body, limit)。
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

// Stats 是桥接与转发的计数器，对齐上游 Stats。
type Stats struct {
	// TunnelConnections 是已建立的桥接数。
	TunnelConnections atomic.Uint64
	// ForwardedOut 是转发到 tunnel 的请求数。
	ForwardedOut atomic.Uint64
	// ForwardedIn 是从 tunnel 回来的响应数。
	ForwardedIn atomic.Uint64
	// ForwardFailures 是转发失败数。
	ForwardFailures atomic.Uint64
}

// Count 把计数器加一，对齐上游 count。
func Count(counter *atomic.Uint64) {
	counter.Add(1)
}

// Shutdown 让在途连接在排空后关闭，对齐上游 Shutdown。
// 零值可用：两个通道在首次使用时惰性建立，`App` 可以只用结构字面量构造。
type Shutdown struct {
	open      atomic.Int64
	draining  atomic.Bool
	init      sync.Once
	onceDrain sync.Once
	onceClose sync.Once
	drained   chan struct{}
	closing   chan struct{}
}

// signals 建立并返回（`drained`, `closing`）两个通道，对齐上游 `draining` / `closing` 两个 CancellationToken。
func (s *Shutdown) signals() (drained chan struct{}, closing chan struct{}) {
	s.init.Do(func() {
		s.drained = make(chan struct{})
		s.closing = make(chan struct{})
	})
	return s.drained, s.closing
}

// Connection 登记一条在途连接，返回的 release 必须在这条连接真正结束后调用，对齐上游 `connections.token()`。
func (s *Shutdown) Connection() (release func()) {
	s.open.Add(1)
	return func() { s.open.Add(-1) }
}

// OpenConnections 报告仍在处理请求的连接数，对齐上游 `open_connections()`。
func (s *Shutdown) OpenConnections() int {
	return int(s.open.Load())
}

// Drain 请求当前打开的连接在空闲后关闭。
func (s *Shutdown) Drain() {
	drained, _ := s.signals()
	s.draining.Store(true)
	s.onceDrain.Do(func() { close(drained) })
}

// Draining 报告是否已开始排空。
func (s *Shutdown) Draining() bool {
	return s.draining.Load()
}

// CloseSignal 返回一条连接应当等待的关闭信号，对齐上游
// `if late { closing } else { draining }`：排空开始后才接受的连接要等 `close`。
func (s *Shutdown) CloseSignal(late bool) <-chan struct{} {
	drained, closing := s.signals()
	if late {
		return closing
	}
	return drained
}

// Close 让在途连接在 `timeout` 内收尾，返回是否全部收尾完成，对齐上游 `close(timeout)`。
func (s *Shutdown) Close(timeout time.Duration) bool {
	// 上游 close 先取消 draining 再取消 closing；单独调用 Close 也要让
	// 已经打开的连接在空闲后退出。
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

// ResolvedKind 是静态资源解析结果的种类，对齐上游 Resolved 的变体。
type ResolvedKind uint8

const (
	// ResolvedFile 表示命中一个可直接写出的资产。
	ResolvedFile ResolvedKind = iota
	// ResolvedRedirect 表示要 307 到另一个路径。
	ResolvedRedirect
	// ResolvedNotFound 表示没有这个资源。
	ResolvedNotFound
)

// Asset 是可直接写出的静态资源，对齐上游 website::Asset。
type Asset struct {
	// Body 是响应体。
	Body []byte
	// ContentType 是响应的 content-type。
	ContentType string
	// ETag 是强校验标签。
	ETag string
	// Immutable 表示内容不会变，可以长期缓存。
	Immutable bool
}

type Resolved struct {
	// Kind 是结果种类。
	Kind ResolvedKind
	// Asset 只在 ResolvedFile 时有值。
	Asset Asset
	// Location 只在 ResolvedRedirect 时有值。
	Location string
}

type Website interface {
	Resolve(path string) Resolved
}

type Admin interface {
	// Authorized 报告 bearer token 是否被接受。
	Authorized(token string) bool
	// Handle 处理 admin 路径，path 含前导斜杠与查询串，body 是原始请求体。
	Handle(ctx context.Context, app *App, path string, body []byte) *Response
}

// conn 已完成 WebSocket 握手，实现方负责读写与关闭。
type BridgeRunner interface {
	Run(ctx context.Context, service *service.Service, id string, conn net.Conn, client service.ClientInfo)
}

// PeerHandler runs the peer-mode signaling and relay sockets after the
// WebSocket upgrade. It is optional: a nil handler makes /api/peer/** return
// 503, exactly like a nil Bridge on /api/tunnel/**/connect.
type PeerHandler interface {
	// Connect runs one signaling socket. code is already percent-decoded.
	Connect(ctx context.Context, code string, conn net.Conn)
	// Relay runs one paired byte-relay socket.
	Relay(ctx context.Context, code, token string, conn net.Conn)
	// ValidRelay lets the HTTP layer reject a bad token with 404 before the
	// upgrade. Relay revalidates after the upgrade to close the race.
	ValidRelay(code, token string) bool
}

// App 是 HTTP 面的共享状态，对齐上游 App。
// 上游的 Arc<Stats> 在此按值持有：App 只经指针使用，计数器本身是原子的。
type App struct {
	// Service 是 tunnel 服务。
	Service *service.Service
	// Website 解析静态资源，nil 时一律 404。
	Website Website
	// Admin 处理 /api/admin/*，nil 时该前缀落到 404。
	Admin Admin
	// Stats 是桥接与转发的计数器。
	Stats Stats
	// Shutdown 是排空开关。
	Shutdown Shutdown
	Bridge   BridgeRunner
	// Peer 接管 /api/peer/** 的 101 之后连接；nil 时返回 503。
	Peer PeerHandler
	// Brand selects product-visible names (for example the OpenAPI title).
	Brand protocol.Brand
}

func (a *App) brand() protocol.Brand {
	if a.Brand.Name == "" {
		return protocol.DefaultBrand()
	}
	return a.Brand
}

// Handle 把请求映射到响应，对齐上游 App::handle。
// w 只在 /connect 升级时使用（Go 需要它来 Hijack 连接）。
func (a *App) Handle(w http.ResponseWriter, r *http.Request) *Response {
	path := requestPath(r)
	if path == "/health" {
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

// requestPath 返回请求行里的原始路径，对齐上游 request.uri().path()（不做百分号解码）。
func requestPath(r *http.Request) string {
	return r.URL.EscapedPath()
}

// connectPath 从 /api/tunnel/{id}/connect 里取 id，空或带 / 的 id 不算，对齐上游 connect_path。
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

// api 处理 /api/ 与 /openapi.json，对齐上游 App::api。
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

// created 是创建 tunnel 的响应体，字段序对齐上游 Created。
type created struct {
	Tunnel record.TunnelView `json:"tunnel"`
	Token  string            `json:"token"`
}

// create 处理 POST /api/tunnel，对齐上游 create。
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

// bind 处理 POST /api/tunnel/{id}/certificate，对齐上游 bind。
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

// upgrade 处理 GET /api/tunnel/{id}/connect，对齐上游 upgrade。
// 101 之后交给 Bridge；握手本身在这里完成，因为 Go 的 Hijack 不提供响应对象。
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
	if !peerproto.ValidCode(code) {
		return TextResponse(http.StatusNotFound, "Peer room not found")
	}
	protocolConfig := a.brand().Protocol
	subprotocol := protocolConfig.P2PSubprotocol
	legacy := protocolConfig.P2PLegacySubprotocol
	expected := "Expected " + subprotocol + " or " + legacy + " WebSocket subprotocol"
	token := ""
	if relay {
		token = r.URL.Query().Get("token")
		if !a.Peer.ValidRelay(code, token) {
			return TextResponse(http.StatusNotFound, "Peer relay not found")
		}
		subprotocol = protocolConfig.P2PRelaySubprotocol
		legacy = protocolConfig.P2PLegacyRelaySubprotocol
		expected = "Expected " + subprotocol + " or " + legacy + " WebSocket subprotocol"
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return TextResponse(http.StatusUpgradeRequired, "Expected WebSocket upgrade")
	}
	chosen := selectSubprotocol(r, subprotocol, legacy)
	if chosen == "" {
		return TextResponse(http.StatusUpgradeRequired, expected)
	}
	subprotocol = chosen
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
		"Sec-WebSocket-Protocol: " + subprotocol + "\r\n\r\n"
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
	go func() {
		defer func() { _ = conn.Close() }()
		if relay {
			handler.Relay(context.Background(), code, token, upgraded)
			return
		}
		handler.Connect(context.Background(), code, upgraded)
	}()
	return nil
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

// bufferedConn 先读 bufio.Reader 里已缓冲的字节，再读连接，对齐上游 hyper 的 upgrade。
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

// Read 实现 io.Reader。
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

// headerValue 报告字符串能否作为响应头值，对齐上游 HeaderValue::from_str 的失败分支。
func headerValue(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] < 0x20 && value[index] != '\t' || value[index] == 0x7f {
			return false
		}
	}
	return true
}

// ServeHTTP 把 Handle 的结果写回连接，对齐上游 serve_connection 的响应写回部分（D98）。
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

// bodyAllowed 报告该状态码是否允许带响应体。
func bodyAllowed(status int) bool {
	return status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified
}
