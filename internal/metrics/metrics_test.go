package metrics

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/retry"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/testconfig"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// TestClassifiesIssuanceErrors checks issuance error classification.
func TestClassifiesIssuanceErrors(t *testing.T) {
	problem := func(status uint16, kind string) error {
		kindText := kind
		if kind != "" {
			kindText = "urn:ietf:params:acme:error:" + kind
		}
		return fmt.Errorf("issuing: %w", &retry.Problem{Status: status, Kind: kindText, Message: "x"})
	}
	for _, test := range []struct {
		err  error
		want string
	}{
		{problem(400, "badNonce"), "bad_nonce"},
		{problem(429, "rateLimited"), "http_429"},
		{problem(429, ""), "http_429"},
		{problem(502, ""), "http_5xx"},
		{problem(500, "serverInternal"), "http_5xx"},
		{problem(400, "rejectedIdentifier"), "rejected"},
		{problem(400, "badCSR"), "rejected"},
		{problem(404, ""), "other"},
	} {
		if got := ErrorClass(test.err); got != test.want {
			t.Fatalf("ErrorClass(%v) = %q, want %q", test.err, got, test.want)
		}
	}
	transient := func(message string) error {
		return &retry.Transient{Message: message}
	}
	for _, test := range []struct {
		err  error
		want string
	}{
		{transient("ACME server returned no nonce (HTTP 503)"), "nonce"},
		{transient("ACME authorization ended in pending"), "authz_pending"},
		{transient("ACME order response could not be read (expected value at line 1 column 1): <html>"), "bad_body"},
	} {
		if got := ErrorClass(test.err); got != test.want {
			t.Fatalf("ErrorClass(%v) = %q, want %q", test.err, got, test.want)
		}
	}
	// Production failures recorded as plain text (with no typed cause).
	for _, test := range []struct {
		reason string
		want   string
	}{
		{"ACME server returned no nonce", "nonce"},
		{"error decoding response body for url (https://acme.zerossl.com/v2/DV90): expected value at line 1 column 1", "bad_body"},
		{"fetching the ACME directory: error sending request for url (https://acme.zerossl.com/v2/DV90): operation timed out", "timeout"},
		{"HTTP status server error (502 Bad Gateway) for url (https://acme.zerossl.com/v2/DV90)", "http_5xx"},
		{"ACME request to https://acme.zerossl.com/v2/DV90/authz/x failed | HTTP 502 | <html>", "http_5xx"},
		{"ACME authorization ended in pending", "authz_pending"},
		{"An identical record already exists.", "dns"},
		{"DNS record creation failed", "dns"},
		{"error sending request for url (https://api.cloudflare.com/client/v4/zones/z/dns_records)", "dns"},
		{"fetching the ACME directory: error sending request for url (https://acme.zerossl.com/v2/DV90)", "network"},
		{"urn:ietf:params:acme:error:rejectedIdentifier: invalid | HTTP 400 | {}", "rejected"},
		{"urn:ietf:params:acme:error:badNonce: stale | HTTP 400 | {}", "bad_nonce"},
		{"ACME authorization ended in invalid", "other"},
	} {
		if got := ErrorClass(errors.New(test.reason)); got != test.want {
			t.Fatalf("ErrorClass(%q) = %q, want %q", test.reason, got, test.want)
		}
	}
}

// TestNamesDetachReasonsAndOutcomes checks detach reasons and rejection outcome names.
func TestNamesDetachReasonsAndOutcomes(t *testing.T) {
	closeCode := func(code uint16) *uint16 { return &code }
	for _, test := range []struct {
		serverClose *uint16
		clean       bool
		want        string
	}{
		{nil, true, "client_close"},
		{nil, false, "drop"},
		{closeCode(1012), false, "drain"},
		{closeCode(1000), true, "delete"},
		{closeCode(1001), false, "idle_retire"},
		{closeCode(1008), true, "server_close"},
	} {
		if got := DetachReason(test.serverClose, test.clean); got != test.want {
			t.Fatalf("DetachReason(%v, %v) = %q, want %q", test.serverClose, test.clean, got, test.want)
		}
	}
	for _, test := range []struct {
		exists  bool
		outcome string
		want    string
	}{
		{false, "no_bridge", "rejected_unknown_tunnel"},
		{true, "no_bridge", "rejected_no_bridge"},
		{true, "certificate_not_ready", "rejected_cert_not_ready"},
		{true, "unknown_route", "rejected_unknown_route"},
		{true, "too_many_connections", "rejected_too_many_connections"},
	} {
		if got := RejectedOutcome(test.exists, test.outcome); got != test.want {
			t.Fatalf("RejectedOutcome(%v, %q) = %q, want %q", test.exists, test.outcome, got, test.want)
		}
	}
	if got := HelloOutcome(errors.New("ClientHello timeout")); got != "rejected_timeout" {
		t.Fatalf("HelloOutcome(timeout) = %q, want rejected_timeout", got)
	}
	if got := HelloOutcome(errors.New("invalid PROXY protocol header")); got != "rejected_bad_hello" {
		t.Fatalf("HelloOutcome(bad) = %q, want rejected_bad_hello", got)
	}
	for _, test := range []struct {
		open  uint64
		limit uint64
		want  uint8
	}{
		{10, 100, 0},
		{50, 100, 1},
		{85, 100, 2},
		{1, 0, 0},
	} {
		if got := fdLevel(test.open, test.limit); got != test.want {
			t.Fatalf("fdLevel(%d, %d) = %d, want %d", test.open, test.limit, got, test.want)
		}
	}
}

// TestServesMetrics checks the `/metrics` endpoint.
func TestServesMetrics(t *testing.T) {
	BridgeAttach("ok")
	APIHandshake("failed")
	BridgeDetach("drop")
	Visitor("served_local")
	VisitorFinished(1500*time.Millisecond, 10, 20)
	DBOperation("tunnel", 3*time.Millisecond, false)
	AcmeAttempt("issue", "retry", 2*time.Second)
	AcmeFailure("issue", "nonce")
	_ = VisitorOpen()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	address := listener.Addr().String()
	sampler := func() Sample {
		return Sample{Bridges: 3, PoolSize: 4, PoolIdle: 1, ExpiringCertificates: 2}
	}
	go Serve(listener, sampler)
	t.Cleanup(func() { _ = listener.Close() })

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	response, err := client.Get("http://" + address + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}
	if contentType := response.Header.Get("Content-Type"); !strings.HasPrefix(contentType, "application/openmetrics-text") {
		t.Fatalf("Content-Type = %q, want the application/openmetrics-text prefix", contentType)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("reading the response failed: %v", err)
	}
	text := string(body)
	for _, line := range []string{
		`selvage_tunnel_bridges_attached 3`,
		`selvage_tunnel_db_pool_connections{state="in_use"} 3`,
		`selvage_tunnel_certificates_expiring 2`,
		`# TYPE selvage_tunnel_bridge_attaches counter`,
		`# TYPE selvage_tunnel_visitor_connection_duration_seconds histogram`,
		`# TYPE selvage_tunnel_process_open_fds gauge`,
		`# TYPE selvage_tunnel_process_goroutines gauge`,
		`# EOF`,
	} {
		if !strings.Contains(text, line) {
			t.Fatalf("missing %q\n%s", line, text)
		}
	}
	for _, prefix := range []string{
		`selvage_tunnel_bridge_attaches_total{result="ok"} `,
		`selvage_tunnel_api_tls_handshakes_total{result="failed"} `,
		`selvage_tunnel_bridge_detaches_total{reason="drop"} `,
		`selvage_tunnel_visitor_connections_total{outcome="served_local"} `,
		`selvage_tunnel_visitor_bytes_total{direction="out"} `,
		`selvage_tunnel_db_errors_total{operation="tunnel"} `,
		`selvage_tunnel_db_query_duration_seconds_bucket{le="0.005",operation="tunnel"} `,
		`selvage_tunnel_acme_attempts_total{kind="issue",outcome="retry"} `,
		`selvage_tunnel_acme_failures_total{kind="issue",class="nonce"} `,
		`selvage_tunnel_visitor_connections_open `,
		`selvage_tunnel_process_max_fds `,
		`selvage_tunnel_process_resident_memory_bytes `,
		`selvage_tunnel_uptime_seconds `,
	} {
		if !hasLinePrefix(text, prefix) {
			t.Fatalf("missing prefix %q\n%s", prefix, text)
		}
	}

	missing, err := client.Get("http://" + address + "/other")
	if err != nil {
		t.Fatalf("GET /other failed: %v", err)
	}
	defer func() { _ = missing.Body.Close() }()
	if missing.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /other status = %d, want 404", missing.StatusCode)
	}
}

func TestHistogramBucketsEndWithInf(t *testing.T) {
	h := newHistogram("selvage_tunnel_test", "test", []float64{1.0, 5.0})
	h.observe(0.5)
	h.observe(3.0)
	var b strings.Builder
	h.emit(&b)
	text := b.String()
	if !strings.Contains(text, `selvage_tunnel_test_bucket{le="+Inf"} 2`) {
		t.Fatalf("missing +Inf bucket\n%s", text)
	}
	if !strings.Contains(text, `selvage_tunnel_test_bucket{le="5"} 2`) {
		t.Fatalf("missing le=5 bucket\n%s", text)
	}
	if !strings.Contains(text, `selvage_tunnel_test_bucket{le="1"} 1`) {
		t.Fatalf("missing le=1 bucket\n%s", text)
	}
	lines := strings.Split(text, "\n")
	sumIndex := -1
	for index, line := range lines {
		if strings.HasPrefix(line, "selvage_tunnel_test_sum ") {
			sumIndex = index
			break
		}
	}
	if sumIndex < 1 {
		t.Fatalf("missing _sum line\n%s", text)
	}
	if last := lines[sumIndex-1]; !strings.HasPrefix(last, `selvage_tunnel_test_bucket{le="+Inf"} 2`) {
		t.Fatalf("last bucket before _sum = %q, want the +Inf cumulative count\n%s", last, text)
	}
	if !strings.Contains(text, "selvage_tunnel_test_count 2") {
		t.Fatalf("missing _count 2\n%s", text)
	}
}

// TestErrorClassTreatsTimeoutsAsTimeout checks timeout classification.
func TestErrorClassTreatsTimeoutsAsTimeout(t *testing.T) {
	if got := ErrorClass(fmt.Errorf("wrapped: %w", os.ErrDeadlineExceeded)); got != "timeout" {
		t.Fatalf("ErrorClass(deadline) = %q, want timeout", got)
	}
	if got := ErrorClass(timeoutError{}); got != "timeout" {
		t.Fatalf("ErrorClass(Timeout) = %q, want timeout", got)
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func hasLinePrefix(text string, prefix string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

// Checks the four DNS record event labels.
func TestDNSRecordEventLabelsMatchUpstream(t *testing.T) {
	for _, event := range []string{"created", "deleted", "delete_failed", "swept"} {
		DNSRecord(event)
	}
	var builder strings.Builder
	get().emit(&builder)
	text := builder.String()
	for _, event := range []string{"created", "deleted", "delete_failed", "swept"} {
		want := `selvage_tunnel_acme_dns_records_total{event="` + event + `"} 1`
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q\n%s", want, text)
		}
	}
}

func TestRegistryBrandPrefixes(t *testing.T) {
	def := protocol.DefaultBrand()
	upstream, err := protocol.LoadBrand(func(key string) (string, bool) {
		if key == "BRAND_PROFILE" {
			return testconfig.Get().Brand.Upstream.Profile, true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("LoadBrand: %v", err)
	}
	cases := []struct {
		prefix string
		tasks  string
		help   string
		want   string
	}{
		{def.MetricsPrefix, def.MetricsRuntimeName, def.MetricsRuntimeHelp, def.MetricsPrefix + "_" + def.MetricsRuntimeName},
		{upstream.MetricsPrefix, upstream.MetricsRuntimeName, upstream.MetricsRuntimeHelp, upstream.MetricsPrefix + "_" + upstream.MetricsRuntimeName},
	}
	for _, test := range cases {
		var builder strings.Builder
		newRegistryWithPrefix(test.prefix, test.tasks, test.help).emit(&builder)
		text := builder.String()
		for _, line := range []string{
			test.prefix + "_bridges_attached 0",
			"# TYPE " + test.want + " gauge",
			test.prefix + "_certificates_expiring 0",
		} {
			if !strings.Contains(text, line) {
				t.Fatalf("%s: missing %q", test.prefix, line)
			}
		}
		if strings.Contains(text, upstream.MetricsPrefix+"_") && test.prefix != upstream.MetricsPrefix {
			t.Fatalf("default registry leaked compat prefix:\n%s", text)
		}
	}
}
