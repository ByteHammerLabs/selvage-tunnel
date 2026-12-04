package analytics

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/testconfig"
)

func ptr(value string) *string {
	return &value
}

// TestIdentifiesClients maps analytics client identification cases.
func TestIdentifiesClients(t *testing.T) {
	upstream := testconfig.Get().Brand.Upstream
	cases := []struct {
		agent *string
		// When checkClient is false, only the version is asserted, like the last case.
		checkClient bool
		client      string
		version     *string
	}{
		{ptr(upstream.UserAgentPrefix + "/0.4.1"), true, "cli", ptr("0.4.1")},
		{ptr("selvage-tunnel/0.4.1"), true, "cli", ptr("0.4.1")},
		{ptr(upstream.SDKUserAgentPrefix + "/0.4.1"), true, "sdk", ptr("0.4.1")},
		{ptr("selvage-tunnel-sdk/0.4.1"), true, "sdk", ptr("0.4.1")},
		{ptr("Bun/1.4.2"), true, "sdk", nil},
		{ptr("curl/8.0"), true, "other", nil},
		{nil, true, "none", nil},
		{ptr(""), true, "none", nil},
		{ptr(upstream.DisplayName), false, "", nil},
	}
	for _, test := range cases {
		info := Client(test.agent)
		if test.checkClient && info.Client != test.client {
			t.Fatalf("client(%v).Client = %q, want %q", test.agent, info.Client, test.client)
		}
		switch {
		case test.version == nil && info.ClientVersion != nil:
			t.Fatalf("client(%v).ClientVersion = %q, want nil", test.agent, *info.ClientVersion)
		case test.version != nil && info.ClientVersion == nil:
			t.Fatalf("client(%v).ClientVersion = nil, want %q", test.agent, *test.version)
		case test.version != nil && *info.ClientVersion != *test.version:
			t.Fatalf("client(%v).ClientVersion = %q, want %q", test.agent, *info.ClientVersion, *test.version)
		}
	}
}

// TestIdentifiesClientsFields checks the ClientInfo::fields key set.
func TestIdentifiesClientsFields(t *testing.T) {
	upstream := testconfig.Get().Brand.Upstream
	fields := Client(ptr(upstream.UserAgentPrefix + "/0.4.1")).Fields()
	if fields["client"] != "cli" {
		t.Fatalf("fields[client] = %v, want cli", fields["client"])
	}
	if fields["client_version"] != "0.4.1" {
		t.Fatalf("fields[client_version] = %v, want 0.4.1", fields["client_version"])
	}
	if _, ok := Client(ptr("Bun/1.4.2")).Fields()["client_version"]; ok {
		t.Fatalf("Bun fields carried client_version")
	}
}

// TestBucketsCertificateFailures maps certificate failure buckets.
func TestBucketsCertificateFailures(t *testing.T) {
	cases := []struct {
		reason string
		bucket string
	}{
		{"ACME_EAB_KID and ACME_EAB_HMAC_KEY are required", "config"},
		{"urn:ietf:params:acme:error:rateLimited | HTTP 429", "acme_rate_limit"},
		{"DNS record creation failed", "dns"},
		{"ACME authorization ended in invalid", "acme_authorization"},
		{"ACME order ended in invalid", "acme_order"},
		{"bad request | HTTP 400", "acme_http"},
		{"something", "other"},
	}
	for _, test := range cases {
		if bucket := CertificateFailure(test.reason); bucket != test.bucket {
			t.Fatalf("certificate_failure(%q) = %q, want %q", test.reason, bucket, test.bucket)
		}
	}
}

// TestBuildsThePlatformEnvelope checks the platform event envelope.
func TestBuildsThePlatformEnvelope(t *testing.T) {
	ms, ok := clock.ParseISO("2026-10-07T12:00:00.000Z")
	if !ok {
		t.Fatalf("parse_iso failed")
	}
	manual, _ := clock.NewManual(ms)
	collector, events := Channel(manual)
	collector.Publish("connection.closed", map[string]any{
		"tunnel_id":   "abc",
		"outcome":     "closed",
		"duration_ms": 12,
		"bytes_in":    3,
		"bytes_out":   4,
	})
	select {
	case event := <-events:
		if event.Source != "selvage-tunnel" {
			t.Fatalf("source = %q, want selvage-tunnel", event.Source)
		}
		if event.Type != "connection.closed" {
			t.Fatalf("type = %q, want connection.closed", event.Type)
		}
		if event.Timestamp != "2026-10-07T12:00:00.000Z" {
			t.Fatalf("timestamp = %q, want 2026-10-07T12:00:00.000Z", event.Timestamp)
		}
		want := map[string]any{
			"schema_version": 1,
			"tunnel_id":      "abc",
			"outcome":        "closed",
			"duration_ms":    12,
			"bytes_in":       3,
			"bytes_out":      4,
		}
		if len(event.Payload) != len(want) {
			t.Fatalf("payload = %v, want %v", event.Payload, want)
		}
		for key, value := range want {
			if event.Payload[key] != value {
				t.Fatalf("payload[%q] = %v, want %v", key, event.Payload[key], value)
			}
		}
	case <-time.After(time.Second):
		t.Fatalf("no event arrived")
	}
}

// TestDisabledDiscardsEvents checks that the disabled form neither blocks nor panics.
func TestDisabledDiscardsEvents(t *testing.T) {
	manual, _ := clock.NewManual(0)
	Disabled(manual).Publish("tunnel.created", map[string]any{"tunnel_id": "abc"})
	var nilAnalytics *Analytics
	nilAnalytics.Publish("tunnel.created", map[string]any{"tunnel_id": "abc"})
}

// TestWithRegionTagsEvents checks that every event carries a region after with_region.
func TestWithRegionTagsEvents(t *testing.T) {
	manual, _ := clock.NewManual(0)
	collector, events := Channel(manual)
	collector.WithRegion("eu")
	collector.Publish("tunnel.created", map[string]any{"tunnel_id": "abc"})
	select {
	case event := <-events:
		if event.Payload["region"] != "eu" {
			t.Fatalf("payload[region] = %v, want eu", event.Payload["region"])
		}
		if event.Payload["schema_version"] != 1 {
			t.Fatalf("payload[schema_version] = %v, want 1", event.Payload["schema_version"])
		}
	case <-time.After(time.Second):
		t.Fatalf("no event arrived")
	}
}

// TestDeliversBatchesOverHTTP checks background delivery: batching within the 2 s window, the Bearer header, and the JSON array shape.
func TestDeliversBatchesOverHTTP(t *testing.T) {
	var (
		mutex    sync.Mutex
		received [][]Event
		auth     string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("content type = %q", r.Header.Get("Content-Type"))
		}
		var batch []Event
		if err := json.Unmarshal(body, &batch); err != nil {
			t.Errorf("decode batch: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mutex.Lock()
		received = append(received, batch)
		auth = r.Header.Get("Authorization")
		mutex.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	manual, _ := clock.NewManual(0)
	collector := HTTP(manual, server.Client(), server.URL, ptr("secret"))
	collector.Publish("tunnel.created", map[string]any{"tunnel_id": "abc"})
	collector.Publish("tunnel.created", map[string]any{"tunnel_id": "def"})
	deadline := time.Now().Add(flushInterval + 3*time.Second)
	for {
		mutex.Lock()
		count := len(received)
		mutex.Unlock()
		if count > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no batch delivered")
		}
		time.Sleep(10 * time.Millisecond)
	}
	mutex.Lock()
	defer mutex.Unlock()
	if auth != "Bearer secret" {
		t.Fatalf("authorization = %q, want Bearer secret", auth)
	}
	batch := received[0]
	if len(batch) != 2 {
		t.Fatalf("batch length = %d, want 2", len(batch))
	}
	if batch[0].Source != "selvage-tunnel" || batch[1].Type != "tunnel.created" {
		t.Fatalf("unexpected batch %+v", batch)
	}
	if batch[0].Payload["schema_version"] != float64(1) && batch[0].Payload["schema_version"] != 1 {
		t.Fatalf("payload[schema_version] = %v", batch[0].Payload["schema_version"])
	}
}

// TestObjectAndWith checks the payload helpers against object / with behavior.
func TestObjectAndWith(t *testing.T) {
	if got := Object("text"); len(got) != 0 {
		t.Fatalf("object(text) = %v, want empty", got)
	}
	base := map[string]any{"a": 1}
	merged := With(base, map[string]any{"b": 2})
	if len(merged) != 2 || merged["a"] != 1 || merged["b"] != 2 {
		t.Fatalf("with = %v, want a=1 b=2", merged)
	}
	if len(base) != 1 {
		t.Fatalf("base mutated: %v", base)
	}
}

// TestCertificateFailureIsASCIIOnly checks that classification folds ASCII only and ignores non-ASCII.
func TestCertificateFailureIsASCIIOnly(t *testing.T) {
	if got := CertificateFailure("ＣＡＣＨＥ DNS record creation failed"); got != "dns" {
		t.Fatalf("bucket = %q, want dns", got)
	}
	if got := CertificateFailure(""); got != "other" {
		t.Fatalf("empty bucket = %q, want other", got)
	}
	if got := CertificateFailure("HTTP 4x0 bad request"); got != "other" {
		t.Fatalf("bucket = %q, want other", got)
	}
	if got := CertificateFailure("HTTP 500 internal"); got != "acme_http" {
		t.Fatalf("bucket = %q, want acme_http", got)
	}
	if got := CertificateFailure(strings.Repeat("x", 5) + " HTTP 503"); got != "acme_http" {
		t.Fatalf("bucket = %q, want acme_http", got)
	}
}

func TestWithSourceOverridesBrand(t *testing.T) {
	upstream := testconfig.Get().Brand.Upstream
	manual, _ := clock.NewManual(0)
	publisher, events := Channel(manual)
	publisher.WithSource(upstream.AnalyticsSource).Publish("tunnel.created", nil)
	select {
	case event := <-events:
		if event.Source != upstream.AnalyticsSource {
			t.Fatalf("source = %q", event.Source)
		}
	case <-time.After(time.Second):
		t.Fatal("no event")
	}
}
