// 把产品事件按批投递到平台事件流，并从 User-Agent 识别客户端、把证书失败原因归类成 bucket。
//
// 边界：事件永不影响隧道 —— 投递在后台 goroutine，队列满或投递失败即丢事件并只告警。
package analytics

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// ActiveIntervalMS 是每条挂接的桥接上报 tunnel.active 的最小间隔（借客户端 ping 搭车）。
const ActiveIntervalMS uint64 = 5 * clock.MinuteMS

// 队列容量、单批上限与批量窗口，对齐上游 QUEUE / BATCH / FLUSH_INTERVAL。
const (
	queue          = 10_000
	batchLimit     = 200
	flushInterval  = 2 * time.Second
	requestTimeout = 10 * time.Second
)

// Event 是平台事件流的信封，对齐上游 Event；`kind` 在 JSON 里叫 `type`。
type Event struct {
	Source    string         `json:"source"`
	Type      string         `json:"type"`
	Timestamp string         `json:"timestamp"`
	Payload   map[string]any `json:"payload"`
}

// Analytics 对齐上游 Analytics：时钟 + 可选发送端 + 可选区域标签。
// sender 为 nil 即上游的 disabled；region 为 nil 即未打区域标签。
type Analytics struct {
	Clock  clock.Clock
	sender chan Event
	region *string
	source string
}

// ClientInfo 对齐上游 ClientInfo：`cli` / `sdk` / `other` / `none`。
type ClientInfo struct {
	Client        string
	ClientVersion *string
}

// Fields 返回事件载荷里的客户端字段，对齐上游 ClientInfo::fields。
func (info ClientInfo) Fields() map[string]any {
	fields := map[string]any{"client": info.Client}
	if info.ClientVersion != nil {
		fields["client_version"] = *info.ClientVersion
	}
	return fields
}

// Disabled 丢弃每个事件，对齐上游 Analytics::disabled。
func Disabled(clk clock.Clock) *Analytics {
	return &Analytics{Clock: clk, source: protocol.DefaultBrand().AnalyticsSource}
}

// HTTP 把事件按批 POST 到 url（可选 Bearer token），对齐上游 Analytics::http。
func HTTP(clk clock.Clock, client *http.Client, url string, token *string) *Analytics {
	sender := make(chan Event, queue)
	go deliver(client, url, token, sender)
	return &Analytics{Clock: clk, sender: sender, source: protocol.DefaultBrand().AnalyticsSource}
}

// WithRegion 给每个事件打上发送机器的区域，对齐上游 Analytics::with_region。
func (a *Analytics) WithRegion(region string) *Analytics {
	if a == nil {
		return a
	}
	a.region = &region
	return a
}

// WithSource overrides the event source (product brand). It returns the receiver
// for chaining.
func (a *Analytics) WithSource(source string) *Analytics {
	if a == nil {
		return a
	}
	a.source = source
	return a
}

// Channel 在内存里收事件（测试用），对齐上游 Analytics::channel。
func Channel(clk clock.Clock) (*Analytics, <-chan Event) {
	sender := make(chan Event, queue)
	return &Analytics{Clock: clk, sender: sender, source: protocol.DefaultBrand().AnalyticsSource}, sender
}

// Publish 入队一个事件；payload 是它的字段，不含 schema_version，对齐上游 Analytics::publish。
func (a *Analytics) Publish(kind string, payload map[string]any) {
	if a == nil || a.sender == nil {
		return
	}
	fields := make(map[string]any, len(payload)+2)
	fields["schema_version"] = 1
	if a.region != nil {
		fields["region"] = *a.region
	}
	for key, value := range payload {
		fields[key] = value
	}
	source := a.source
	if source == "" {
		source = protocol.DefaultBrand().AnalyticsSource
	}
	event := Event{
		Source:    source,
		Type:      kind,
		Timestamp: a.Clock.ISO(),
		Payload:   fields,
	}
	select {
	case a.sender <- event:
	default:
		slog.Default().Warn("analytics event dropped", "kind", kind)
	}
}

// deliver 对齐上游 deliver：等首个事件，攒够 batchLimit 或到 flushInterval 就投递一批，
// 非 2xx 或请求失败只告警；通道关闭时先把手里这批发掉再退出。
func deliver(client *http.Client, url string, token *string, receiver <-chan Event) {
	if client == nil {
		client = http.DefaultClient
	}
	batch := make([]Event, 0, batchLimit)
	for {
		first, ok := <-receiver
		if !ok {
			return
		}
		batch = append(batch, first)
		deadline := time.NewTimer(flushInterval)
		closed := false
	window:
		for len(batch) < batchLimit {
			select {
			case event, ok := <-receiver:
				if !ok {
					closed = true
					break window
				}
				batch = append(batch, event)
			case <-deadline.C:
				break window
			}
		}
		deadline.Stop()
		send(client, url, token, batch)
		batch = batch[:0]
		if closed {
			return
		}
	}
}

// send 投递一批事件，对齐上游 deliver 里的 request.send().await 分支。
func send(client *http.Client, url string, token *string, batch []Event) {
	body, err := json.Marshal(batch)
	if err != nil {
		slog.Default().Warn("analytics events dropped", "error", err, "events", len(batch))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		slog.Default().Warn("analytics events dropped", "error", err, "events", len(batch))
		return
	}
	request.Header.Set("Content-Type", "application/json")
	if token != nil {
		request.Header.Set("Authorization", "Bearer "+*token)
	}
	response, err := client.Do(request)
	if err != nil {
		slog.Default().Warn("analytics events dropped", "error", err, "events", len(batch))
		return
	}
	_ = response.Body.Close()
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return
	}
	slog.Default().Warn("analytics events dropped", "status", response.Status, "events", len(batch))
}

// Client classifies a User-Agent using the default profile's configured names.
func Client(userAgent *string) ClientInfo {
	brand := protocol.DefaultBrand()
	return ClientWithNames(userAgent, brand.AnalyticsCLINames, brand.AnalyticsSDKNames)
}

// ClientWithNames classifies a User-Agent using the configured CLI/SDK names.
func ClientWithNames(userAgent *string, cliNames, sdkNames []string) ClientInfo {
	agent := ""
	if userAgent != nil {
		agent = *userAgent
	}
	agent = strings.TrimSpace(agent)
	first, _ := utf8.DecodeRuneInString(agent)
	if !isASCIIAlphabetic(first) {
		return ClientInfo{Client: "none"}
	}
	nameEnd := len(agent)
	for index, char := range agent {
		if index == 0 {
			continue
		}
		if !isNameChar(char) {
			nameEnd = index
			break
		}
	}
	name := lowerASCII(agent[:nameEnd])
	var version *string
	if rest, ok := strings.CutPrefix(agent[nameEnd:], "/"); ok {
		end := len(rest)
		for index, char := range rest {
			if !isVersionChar(char) {
				end = index
				break
			}
		}
		if end > 32 {
			end = 32
		}
		if trimmed := rest[:end]; trimmed != "" {
			version = &trimmed
		}
	}
	kind := ""
	switch {
	case containsName(cliNames, name):
		kind = "cli"
	case containsName(sdkNames, name):
		kind = "sdk"
	default:
		return ClientInfo{Client: "other"}
	}
	if name == "bun" {
		// 裸 Bun 的 user agent 带的是运行时版本，不是 SDK 版本。
		version = nil
	}
	return ClientInfo{Client: kind, ClientVersion: version}
}

func containsName(names []string, value string) bool {
	for _, name := range names {
		if name == value {
			return true
		}
	}
	return false
}

// CertificateFailure 把证书失败原因归类成租户可见的 bucket，对齐上游 certificate_failure。
func CertificateFailure(reason string) string {
	lower := lowerASCII(reason)
	httpStatus := false
	for offset := 0; offset < len(reason); offset++ {
		index := strings.Index(reason[offset:], "HTTP ")
		if index < 0 {
			break
		}
		index += offset
		digits := 0
		position := index + 5
		for taken := 0; taken < 3 && position < len(reason); taken++ {
			char, size := utf8.DecodeRuneInString(reason[position:])
			if char >= '0' && char <= '9' {
				digits++
			}
			position += size
		}
		if digits == 3 {
			httpStatus = true
			break
		}
		offset = index
	}
	switch {
	case strings.Contains(reason, "required") || strings.Contains(reason, "not a P-256"):
		return "config"
	case strings.Contains(lower, "http 429") || strings.Contains(lower, "ratelimited"):
		return "acme_rate_limit"
	case strings.Contains(reason, "DNS"):
		return "dns"
	case strings.Contains(reason, "authorization") || strings.Contains(reason, "dns-01"):
		return "acme_authorization"
	case strings.Contains(reason, "ACME order") || strings.Contains(reason, "finalize"):
		return "acme_order"
	case strings.Contains(reason, "persist certificate state"):
		return "persist"
	case httpStatus:
		return "acme_http"
	default:
		return "other"
	}
}

// Object 取对象载荷，非对象即空，对齐上游 object。
func Object(value any) map[string]any {
	if object, ok := value.(map[string]any); ok {
		return object
	}
	return map[string]any{}
}

// With 用基准对象和额外字段拼一个载荷，对齐上游 with。
func With(base map[string]any, extra any) map[string]any {
	merged := make(map[string]any, len(base)+len(Object(extra)))
	for key, value := range base {
		merged[key] = value
	}
	for key, value := range Object(extra) {
		merged[key] = value
	}
	return merged
}

// isASCIIAlphabetic 对齐 char::is_ascii_alphabetic。
func isASCIIAlphabetic(char rune) bool {
	return (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z')
}

// isASCIIAlphanumeric 对齐 char::is_ascii_alphanumeric。
func isASCIIAlphanumeric(char rune) bool {
	return isASCIIAlphabetic(char) || (char >= '0' && char <= '9')
}

// isNameChar 对齐客户端名称的字符集：ASCII 字母数字加 `_` / `.` / `-`。
func isNameChar(char rune) bool {
	return isASCIIAlphanumeric(char) || char == '_' || char == '.' || char == '-'
}

// isVersionChar 对齐版本号的字符集：名称字符集再加 `+`。
func isVersionChar(char rune) bool {
	return isNameChar(char) || char == '+'
}

// lowerASCII 对齐 str::to_ascii_lowercase：只折叠 ASCII 字母，非 ASCII 原样保留。
func lowerASCII(value string) string {
	lowered := []byte(value)
	for index, char := range lowered {
		if char >= 'A' && char <= 'Z' {
			lowered[index] = char + ('a' - 'A')
		}
	}
	return string(lowered)
}
