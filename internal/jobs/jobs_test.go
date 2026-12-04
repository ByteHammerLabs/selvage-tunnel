package jobs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/acme"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/analytics"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/csr"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/retry"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
)

// TestTenantsSeeTheKindOfFailureWithoutWhatServersAnswered checks that tenants see the failure kind, not the CA's raw answer.
func TestTenantsSeeTheKindOfFailureWithoutWhatServersAnswered(t *testing.T) {
	cases := []struct {
		full   string
		bucket string
	}{
		{"ACME_EAB_KID and ACME_EAB_HMAC_KEY are required", "config"},
		{`urn:ietf:params:acme:error:rateLimited: too many | HTTP 429 | {"secret":1}`, "acme_rate_limit"},
		{"creating the DNS record failed: <html>body</html>", "dns"},
		{"ACME authorization for x ended in invalid: dns: <body>", "acme_authorization"},
		{"ACME order ended in invalid", "acme_order"},
		{"ACME request to https://ca/x failed | HTTP 500 | internal secrets", "acme_http"},
		{"something else entirely: private", "other"},
	}
	for _, test := range cases {
		public := PublicReason(errors.New(test.full))
		if strings.Contains(public, "secret") ||
			strings.Contains(public, "body") ||
			strings.Contains(public, "private") {
			t.Fatalf("public reason leaks what the server answered: %q", public)
		}
		if bucket := analytics.CertificateFailure(public); bucket != test.bucket {
			t.Fatalf("certificate_failure(%q) = %q, want %q", public, bucket, test.bucket)
		}
	}
}

// TestPublicReasonBuckets asserts the fixed tenant text for each failure kind.
func TestPublicReasonBuckets(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{
			errors.New("ACME_EAB_KID and ACME_EAB_HMAC_KEY are required"),
			"Certificate issuance failed: the server's ACME settings are required but missing",
		},
		{
			errors.New(`urn:ietf:params:acme:error:rateLimited: too many | HTTP 429`),
			"Certificate issuance failed: the certificate authority rateLimited the request (HTTP 429)",
		},
		{
			errors.New("creating the DNS record failed"),
			"Certificate issuance failed: the DNS challenge record could not be set",
		},
		{
			errors.New("ACME request to https://ca/x failed | HTTP 500"),
			"Certificate issuance failed: the certificate authority answered HTTP 500",
		},
		{
			&retry.Problem{Status: 500, Kind: "urn:ietf:params:acme:error:serverInternal", Message: "x"},
			"Certificate issuance failed: the certificate authority could not be used (http_5xx)",
		},
		{
			&retry.Transient{Message: "ACME server returned no nonce"},
			"Certificate issuance failed: the certificate authority could not be used (nonce)",
		},
	}
	for _, test := range cases {
		if got := PublicReason(test.err); got != test.want {
			t.Fatalf("PublicReason(%v) = %q, want %q", test.err, got, test.want)
		}
	}
}

// TestTheCACoolsDownAfterFailuresAndDoublesUntilItWorks checks that the CA cools down
// after failures and doubles the cool-down until it works.
func TestTheCACoolsDownAfterFailuresAndDoublesUntilItWorks(t *testing.T) {
	cooldown := Cooldown{}
	// A bad request for one tunnel or the DNS provider does not indicate a CA problem.
	for index := 0; index < 10; index++ {
		if cooldown.Failed("rejected", nil, 0) {
			t.Fatal("a rejected name must not start a cool-down")
		}
		if cooldown.Failed("dns", nil, 0) {
			t.Fatal("a DNS failure must not start a cool-down")
		}
	}
	for index := uint32(0); index < CooldownFailures-1; index++ {
		if cooldown.Failed("http_5xx", nil, 0) {
			t.Fatalf("failure %d must not start a cool-down yet", index+1)
		}
	}
	if !cooldown.Failed("timeout", nil, 1_000) {
		t.Fatal("the fifth CA failure must start a cool-down")
	}
	if cooldown.Until != 1_000+clock.MinuteMS {
		t.Fatalf("until = %d, want %d", cooldown.Until, 1_000+clock.MinuteMS)
	}
	// A rate limit starts the next cool-down at once: double the length, or the CA-requested duration (at most one hour).
	if !cooldown.Failed("http_429", nil, 2*clock.MinuteMS) {
		t.Fatal("a rate limit must start a cool-down at once")
	}
	if cooldown.CooldownMS != 2*clock.MinuteMS {
		t.Fatalf("cooldown_ms = %d, want %d", cooldown.CooldownMS, 2*clock.MinuteMS)
	}
	if cooldown.Until != 4*clock.MinuteMS {
		t.Fatalf("until = %d, want %d", cooldown.Until, 4*clock.MinuteMS)
	}
	retryAfter := uint64(30 * clock.MinuteMS)
	if !cooldown.Failed("http_429", &retryAfter, 5*clock.MinuteMS) {
		t.Fatal("a rate limit must start a cool-down at once")
	}
	if cooldown.Until != 35*clock.MinuteMS {
		t.Fatalf("until = %d, want %d", cooldown.Until, 35*clock.MinuteMS)
	}
	for index := 0; index < 10; index++ {
		cooldown.Failed("http_429", nil, 0)
	}
	if cooldown.CooldownMS != clock.HourMS {
		t.Fatalf("cooldown_ms = %d, want %d", cooldown.CooldownMS, clock.HourMS)
	}
	if !cooldown.Succeeded() {
		t.Fatal("a success during a cool-down must report the cool-down")
	}
	if cooldown != (Cooldown{}) {
		t.Fatalf("a success must clear the cool-down, got %+v", cooldown)
	}
	if cooldown.Succeeded() {
		t.Fatal("a success without a cool-down must not report one")
	}

	other := Cooldown{}
	other.Merge("5000 60000")
	other.Merge("garbage")
	if other.Until != 5_000 || other.CooldownMS != 60_000 {
		t.Fatalf("merged = (%d, %d), want (5000, 60000)", other.Until, other.CooldownMS)
	}
}

func TestClassifiesIssuanceErrors(t *testing.T) {
	problem := func(status uint16, kind string) error {
		kindText := ""
		if kind != "" {
			kindText = "urn:ietf:params:acme:error:" + kind
		}
		return fmt.Errorf("issuing: %w", &retry.Problem{Status: status, Kind: kindText, Message: "x"})
	}
	cases := []struct {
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
		{&retry.Transient{Message: "ACME server returned no nonce (HTTP 503)"}, "nonce"},
		{&retry.Transient{Message: "ACME authorization ended in pending"}, "authz_pending"},
		{&retry.Transient{Message: "ACME order response could not be read (expected value at line 1 column 1): <html>"}, "bad_body"},
	}
	for _, test := range cases {
		if got := ErrorClass(test.err); got != test.want {
			t.Fatalf("ErrorClass(%v) = %q, want %q", test.err, got, test.want)
		}
	}
	// Production failures recorded as plain text are classified by message.
	texts := []struct {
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
	}
	for _, test := range texts {
		if got := ErrorClass(errors.New(test.reason)); got != test.want {
			t.Fatalf("ErrorClass(%q) = %q, want %q", test.reason, got, test.want)
		}
	}
}

// TestPermittedNames checks that a job can only request its allowed names.
func TestPermittedNames(t *testing.T) {
	svc := service.New("selvage-tunnel.test", nil, clock.NewSystem(), nil)
	jobs := &Jobs{Service: svc}

	tunnel := "abc123"
	hostname := tunnel + ".selvage-tunnel.test"
	csrText := requestCSR(t, hostname)
	tunnelID := tunnel
	valid := &store.Job{
		CertificateID: "cert",
		TunnelID:      &tunnelID,
		Kind:          store.JobIssue,
		Identifiers:   []string{hostname},
		CSR:           csrText,
	}
	if err := jobs.permitted(valid); err != nil {
		t.Fatalf("a tunnel's own hostname must be permitted: %v", err)
	}

	foreign := *valid
	foreign.Identifiers = []string{"other.selvage-tunnel.test"}
	if err := jobs.permitted(&foreign); err == nil {
		t.Fatal("another tunnel's hostname must be refused")
	}

	server := &store.Job{
		CertificateID: "server",
		Kind:          store.JobServer,
		Identifiers:   []string{"selvage-tunnel.test"},
		CSR:           requestCSR(t, "selvage-tunnel.test"),
	}
	if err := jobs.permitted(server); err != nil {
		t.Fatalf("the API domain's own certificate must be permitted: %v", err)
	}

	wrongServer := *server
	wrongServer.Identifiers = []string{"elsewhere.test"}
	err := jobs.permitted(&wrongServer)
	if err == nil {
		t.Fatal("a certificate for another domain must be refused")
	}
	if !strings.Contains(err.Error(), "is not for selvage-tunnel.test") {
		t.Fatalf("refusal reason = %q, want the domain named", err.Error())
	}

	brokenServer := *server
	brokenServer.CSR = "not a request"
	err = jobs.permitted(&brokenServer)
	if err == nil || err.Error() != "the CSR does not parse or verify" {
		t.Fatalf("refusal reason = %v, want the CSR parse message", err)
	}

	noTunnel := &store.Job{CertificateID: "cert", Kind: store.JobIssue}
	if err := jobs.permitted(noTunnel); err == nil || err.Error() != "a tunnel certificate without a tunnel" {
		t.Fatalf("refusal reason = %v, want the missing tunnel message", err)
	}
}

// TestIssueSlots checks that first issuance reserves one renewal slot.
func TestIssueSlots(t *testing.T) {
	cases := []struct {
		concurrency int
		slots       int
	}{
		{1, 1},
		{2, 1},
		{3, 2},
		{5, 4},
	}
	for _, test := range cases {
		jobs := &Jobs{Concurrency: test.concurrency}
		if got := jobs.IssueSlots(); got != test.slots {
			t.Fatalf("IssueSlots(%d) = %d, want %d", test.concurrency, got, test.slots)
		}
	}
}

// TestLeaseOwner checks that the lease name prefers the Fly machine ID, otherwise a random name with the `process-` prefix.
func TestLeaseOwner(t *testing.T) {
	t.Setenv("FLY_MACHINE_ID", "machine-7")
	if got := LeaseOwner(); got != "machine-7" {
		t.Fatalf("LeaseOwner() = %q, want the machine ID", got)
	}
	t.Setenv("FLY_MACHINE_ID", "")
	first := LeaseOwner()
	if !strings.HasPrefix(first, "process-") {
		t.Fatalf("LeaseOwner() = %q, want a process name", first)
	}
	if second := LeaseOwner(); second == first {
		t.Fatalf("LeaseOwner() returned the same random name twice: %q", first)
	}
}

func TestServerCertificateRequest(t *testing.T) {
	keyPEM, csrPEM, err := serverCertificateRequest("selvage-tunnel.test")
	if err != nil {
		t.Fatalf("serverCertificateRequest: %v", err)
	}
	if !strings.HasPrefix(keyPEM, "-----BEGIN EC PRIVATE KEY-----") {
		t.Fatalf("private key is not a PEM EC key: %q", keyPEM)
	}
	request, ok := csr.Parse(csrPEM)
	if !ok {
		t.Fatal("the generated CSR does not parse or verify")
	}
	if request.Hostname != "selvage-tunnel.test" {
		t.Fatalf("CSR common name = %q, want selvage-tunnel.test", request.Hostname)
	}
	if len(request.Identifiers) != 1 || request.Identifiers[0] != "selvage-tunnel.test" {
		t.Fatalf("CSR identifiers = %v, want [selvage-tunnel.test]", request.Identifiers)
	}
}

// TestCooldownSharedState checks that cool-down changes are written back to `meta` and that
// the shared-state refresh window works.
func TestCooldownSharedState(t *testing.T) {
	ctx := context.Background()
	now := uint64(1_000_000)
	manual, _ := clock.NewManual(now)
	fake := &metaStore{meta: make(map[string]*string)}
	svc := service.New("selvage-tunnel.test", fake, manual, nil)
	jobs := &Jobs{Service: svc, Owner: "test"}

	cause := &retry.Transient{Message: "ACME server returned no nonce"}
	for index := uint32(0); index < CooldownFailures-1; index++ {
		jobs.cooldownOutcome(ctx, cause)
	}
	if len(fake.set) != 0 {
		t.Fatalf("wrote the shared cool-down before it started: %v", fake.set)
	}
	jobs.cooldownOutcome(ctx, cause)
	want := fmt.Sprintf("%s=%d %d", CooldownKey, now+clock.MinuteMS, clock.MinuteMS)
	if len(fake.set) != 1 || fake.set[0] != want {
		t.Fatalf("shared cool-down = %v, want [%s]", fake.set, want)
	}

	if until := jobs.coolingUntil(ctx, now); until != now+clock.MinuteMS {
		t.Fatalf("coolingUntil = %d, want %d", until, now+clock.MinuteMS)
	}

	// The shared state is not re-read inside the refresh window.
	shared := fmt.Sprintf("%d %d", 2*now, clock.HourMS)
	fake.meta[CooldownKey] = &shared
	if until := jobs.coolingUntil(ctx, now+CooldownRefreshMS-1); until != now+clock.MinuteMS {
		t.Fatalf("coolingUntil inside the refresh window = %d, want the local value", until)
	}
	if until := jobs.coolingUntil(ctx, now+CooldownRefreshMS); until != 2*now {
		t.Fatalf("coolingUntil after the refresh window = %d, want the shared value %d", until, 2*now)
	}

	// A success clears the cool-down and shares the zero state; success without a cool-down writes nothing.
	jobs.cooldownOutcome(ctx, nil)
	if len(fake.set) != 2 || fake.set[1] != CooldownKey+"=0 0" {
		t.Fatalf("shared cool-down after a success = %v, want a zeroed entry", fake.set)
	}
	jobs.cooldownOutcome(ctx, nil)
	if len(fake.set) != 2 {
		t.Fatalf("a success without a cool-down wrote the shared state: %v", fake.set)
	}
}

// requestCSR generates a CSR whose CN and SAN are both `name`.
func requestCSR(t *testing.T, name string) string {
	t.Helper()
	_, csrPEM, err := serverCertificateRequest(name)
	if err != nil {
		t.Fatalf("serverCertificateRequest(%q): %v", name, err)
	}
	return csrPEM
}

// metaStore is a fake implementing only `meta` / `set_meta`; other methods are stubs from the embedded nil interface.
type metaStore struct {
	store.Store
	meta map[string]*string
	set  []string
}

func (m *metaStore) Meta(_ context.Context, key string) (*string, error) {
	return m.meta[key], nil
}

func (m *metaStore) SetMeta(_ context.Context, key string, value string) error {
	stored := value
	m.meta[key] = &stored
	m.set = append(m.set, key+"="+value)
	return nil
}

// TestStoppedFromACMEIsRecognized checks that acme.ErrStopped is a normal end,
// not a failure, and that isStopped recognizes it.
func TestStoppedFromACMEIsRecognized(t *testing.T) {
	if !isStopped(fmt.Errorf("issuing: %w", acme.ErrStopped)) {
		t.Fatal("acme.ErrStopped was not recognized as stopped")
	}
	if isStopped(errors.New("boom")) {
		t.Fatal("a normal failure was recognized as stopped")
	}
}

// TestRunDNSSweeperReturnsWithoutADNSProvider checks that the sweeper returns without a provider.
func TestRunDNSSweeperReturnsWithoutADNSProvider(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunDNSSweeper(context.Background(), &Jobs{})
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("RunDNSSweeper did not return without a DNS provider")
	}
}

// TestStoppingKeepsNewJobsFromStarting checks that stopping prevents new jobs from starting.
func TestStoppingKeepsNewJobsFromStarting(t *testing.T) {
	jobs := &Jobs{Concurrency: 1}
	jobs.stopping.Store(true)
	next, err := jobs.StartDue(context.Background())
	if next != nil || err != nil {
		t.Fatalf("StartDue = (%v, %v), want (nil, nil)", next, err)
	}
}
