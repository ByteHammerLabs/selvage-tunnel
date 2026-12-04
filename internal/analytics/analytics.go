// Delivers product events to the platform event stream in batches, identifies clients from
// the User-Agent, and buckets certificate failure reasons.
// Boundary: events never affect tunnels: delivery runs in a background goroutine, and a full queue or failed delivery drops events with a warning.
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

// ActiveIntervalMS is the minimum interval between tunnel.active reports for each attached bridge (piggybacked on client pings).
const ActiveIntervalMS uint64 = 5 * clock.MinuteMS

// Queue capacity, batch limit, and batch window.
const (
	queue          = 10_000
	batchLimit     = 200
	flushInterval  = 2 * time.Second
	requestTimeout = 10 * time.Second
)

// Event is the platform event stream envelope; `kind` is called `type` in JSON.
type Event struct {
	Source    string         `json:"source"`
	Type      string         `json:"type"`
	Timestamp string         `json:"timestamp"`
	Payload   map[string]any `json:"payload"`
}

// Analytics holds a clock, an optional sender, and an optional region tag.
// A nil sender means disabled; a nil region means no region tag.
type Analytics struct {
	Clock  clock.Clock
	sender chan Event
	region *string
	source string
}

// ClientInfo is a client identity: `cli` / `sdk` / `other` / `none`.
type ClientInfo struct {
	Client        string
	ClientVersion *string
}

// Fields returns the client fields for an event payload.
func (info ClientInfo) Fields() map[string]any {
	fields := map[string]any{"client": info.Client}
	if info.ClientVersion != nil {
		fields["client_version"] = *info.ClientVersion
	}
	return fields
}

// Disabled discards every event.
func Disabled(clk clock.Clock) *Analytics {
	return &Analytics{Clock: clk, source: protocol.DefaultBrand().AnalyticsSource}
}

// HTTP posts events in batches to url (with an optional Bearer token).
func HTTP(clk clock.Clock, client *http.Client, url string, token *string) *Analytics {
	sender := make(chan Event, queue)
	go deliver(client, url, token, sender)
	return &Analytics{Clock: clk, sender: sender, source: protocol.DefaultBrand().AnalyticsSource}
}

// WithRegion tags every event with the sending machine's region.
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

// Channel collects events in memory (for tests).
func Channel(clk clock.Clock) (*Analytics, <-chan Event) {
	sender := make(chan Event, queue)
	return &Analytics{Clock: clk, sender: sender, source: protocol.DefaultBrand().AnalyticsSource}, sender
}

// Publish enqueues an event; payload holds its fields without schema_version.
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

// deliver waits for the first event, sends a batch when batchLimit is reached or
// flushInterval passes, warns on non-2xx responses or request failures, and flushes what it has before exiting when the channel closes.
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

// send delivers one batch of events.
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
		// A bare Bun user agent carries the runtime version, not the SDK version.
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

// CertificateFailure maps a certificate failure reason to a tenant-visible bucket.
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

// Object returns an object payload, or an empty map when the value is not an object.
func Object(value any) map[string]any {
	if object, ok := value.(map[string]any); ok {
		return object
	}
	return map[string]any{}
}

// With merges a base object with extra fields into one payload.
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

// isASCIIAlphabetic reports whether char is an ASCII letter.
func isASCIIAlphabetic(char rune) bool {
	return (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z')
}

// isASCIIAlphanumeric reports whether char is an ASCII letter or digit.
func isASCIIAlphanumeric(char rune) bool {
	return isASCIIAlphabetic(char) || (char >= '0' && char <= '9')
}

// isNameChar reports whether char belongs to the client name charset: ASCII letters, digits, `_`, `.`, and `-`.
func isNameChar(char rune) bool {
	return isASCIIAlphanumeric(char) || char == '_' || char == '.' || char == '-'
}

// isVersionChar reports whether char belongs to the version charset: the name charset plus `+`.
func isVersionChar(char rune) bool {
	return isNameChar(char) || char == '+'
}

// lowerASCII folds ASCII letters only; non-ASCII bytes are kept as-is.
func lowerASCII(value string) string {
	lowered := []byte(value)
	for index, char := range lowered {
		if char >= 'A' && char <= 'Z' {
			lowered[index] = char + ('a' - 'A')
		}
	}
	return string(lowered)
}
