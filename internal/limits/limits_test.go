package limits

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
)

func headers(client string) http.Header {
	result := http.Header{}
	result.Set(clientHeader, client)
	return result
}

func ip(t *testing.T, value string) netip.Addr {
	t.Helper()
	address, err := netip.ParseAddr(value)
	if err != nil {
		t.Fatalf("parse %s: %v", value, err)
	}
	return address
}

func TestBelievesTheClientHeaderOnlyFromCloudflare(t *testing.T) {
	proxies, err := ParseTrustedProxies(nil)
	if err != nil {
		t.Fatalf("parse cloudflare ranges: %v", err)
	}
	for _, edge := range []string{
		"172.68.1.2",
		"162.158.255.1",
		"104.16.0.1",
		"2606:4700:10::1",
		"2a06:98c7:ffff::1",
		"::ffff:172.68.1.2",
	} {
		if !proxies.Contains(ip(t, edge)) {
			t.Errorf("%s: Contains = false; want true", edge)
		}
		if got, want := proxies.Client(ip(t, edge), headers("203.0.113.9")), ip(t, "203.0.113.9"); got != want {
			t.Errorf("%s: Client = %v; want %v", edge, got, want)
		}
		if got, want := proxies.Client(ip(t, edge), headers("2001:db8::1")), ip(t, "2001:db8::1"); got != want {
			t.Errorf("%s: Client = %v; want %v", edge, got, want)
		}
		if got, want := proxies.Client(ip(t, edge), http.Header{}), Canonical(ip(t, edge)); got != want {
			t.Errorf("%s: Client without header = %v; want %v", edge, got, want)
		}
		if got, want := proxies.Client(ip(t, edge), headers("203.0.113.9, 10.0.0.1")), Canonical(ip(t, edge)); got != want {
			t.Errorf("%s: Client with two addresses = %v; want %v", edge, got, want)
		}
	}
	for _, source := range []string{
		"203.0.113.50",
		"172.63.255.255",
		"172.72.0.0",
		"104.32.0.1",
		"2606:4701::1",
		"fdaa::1",
		"127.0.0.1",
	} {
		if proxies.Contains(ip(t, source)) {
			t.Errorf("%s: Contains = true; want false", source)
		}
		if got, want := proxies.Client(ip(t, source), headers("198.51.100.1")), ip(t, source); got != want {
			t.Errorf("%s: Client = %v; want %v", source, got, want)
		}
	}

	none, err := ParseTrustedProxies([]string{"off"})
	if err != nil {
		t.Fatalf("parse off: %v", err)
	}
	if got, want := none.Client(ip(t, "172.68.1.2"), headers("203.0.113.9")), ip(t, "172.68.1.2"); got != want {
		t.Errorf("off: Client = %v; want %v", got, want)
	}

	custom, err := ParseTrustedProxies([]string{"10.0.0.0/8", " fd00::/8"})
	if err != nil {
		t.Fatalf("parse custom ranges: %v", err)
	}
	if got, want := custom.Client(ip(t, "10.1.2.3"), headers("203.0.113.9")), ip(t, "203.0.113.9"); got != want {
		t.Errorf("custom v4: Client = %v; want %v", got, want)
	}
	if got, want := custom.Client(ip(t, "fd12::1"), headers("203.0.113.9")), ip(t, "203.0.113.9"); got != want {
		t.Errorf("custom v6: Client = %v; want %v", got, want)
	}
	if got, want := custom.Client(ip(t, "172.68.1.2"), headers("203.0.113.9")), ip(t, "172.68.1.2"); got != want {
		t.Errorf("custom miss: Client = %v; want %v", got, want)
	}

	if _, err := ParseTrustedProxies([]string{"10.0.0.0/33"}); err == nil {
		t.Errorf("parse 10.0.0.0/33 = nil error; want error")
	}
	if _, err := ParseTrustedProxies([]string{"nonsense"}); err == nil {
		t.Errorf("parse nonsense = nil error; want error")
	}

	all, err := ParseTrustedProxies([]string{"0.0.0.0/0"})
	if err != nil {
		t.Fatalf("parse 0.0.0.0/0: %v", err)
	}
	if !all.Contains(ip(t, "1.2.3.4")) {
		t.Errorf("0.0.0.0/0: Contains = false; want true")
	}
}

func TestCountsIPv6ClientsByTheir64(t *testing.T) {
	for _, test := range []struct {
		address string
		key     string
	}{
		{"203.0.113.9", "203.0.113.9"},
		{"::ffff:203.0.113.9", "203.0.113.9"},
		{"2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::/64"},
	} {
		if got := ClientKey(ip(t, test.address)); got != test.key {
			t.Errorf("ClientKey(%s) = %q; want %q", test.address, got, test.key)
		}
	}
	if left, right := ClientKey(ip(t, "2001:db8:1:2::1")), ClientKey(ip(t, "2001:db8:1:2:ffff::")); left != right {
		t.Errorf("same /64 keys differ: %q vs %q", left, right)
	}
	if left, right := ClientKey(ip(t, "2001:db8:1:2::1")), ClientKey(ip(t, "2001:db8:1:3::1")); left == right {
		t.Errorf("different /64 keys match: %q", left)
	}
}

func TestRatesSpreadTheCountOverThePeriod(t *testing.T) {
	const (
		hourMS = 3600000
		dayMS  = 86400000
	)
	rate := NewRate(30, hourMS, 10)
	if rate == nil {
		t.Fatalf("NewRate(30, hour, 10) = nil; want a rate")
	}
	if rate.IntervalMS != 120000 || rate.ToleranceMS != 1080000 {
		t.Errorf("NewRate(30, hour, 10) = %+v; want {120000 1080000}", rate)
	}
	if got := NewRate(5, dayMS, 1); got == nil || got.ToleranceMS != 0 {
		t.Errorf("NewRate(5, day, 1) = %+v; want tolerance 0", got)
	}
	if got := NewRate(0, dayMS, 5); got != nil {
		t.Errorf("NewRate(0, day, 5) = %+v; want nil", got)
	}
}

// takeCall records the arguments of one take_rate call so wiring can be asserted.
type takeCall struct {
	key  string
	now  uint64
	rate Rate
}

// fakeStore is a programmable RateStore: it records calls and returns a fixed verdict or error.
type fakeStore struct {
	mu           sync.Mutex
	calls        []takeCall
	pendingCalls int
	pending      uint64
	verdict      Verdict
	takeErr      error
	pendingErr   error
}

func (s *fakeStore) TakeRate(_ context.Context, name string, now uint64, rate Rate) (Verdict, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, takeCall{key: name, now: now, rate: rate})
	if s.takeErr != nil {
		return Verdict{}, s.takeErr
	}
	return s.verdict, nil
}

func (s *fakeStore) PendingJobs(context.Context) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pendingCalls++
	if s.pendingErr != nil {
		return 0, s.pendingErr
	}
	return s.pending, nil
}

func (s *fakeStore) setPending(value uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = value
}

func (s *fakeStore) setPendingError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pendingErr = err
}

func (s *fakeStore) recorded() []takeCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]takeCall(nil), s.calls...)
}

func (s *fakeStore) reads() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pendingCalls
}

func TestSkipsTheStoreWithoutARate(t *testing.T) {
	store := &fakeStore{}
	clk, _ := clock.NewManual(1000)
	rateLimits := New(store, clk, TrustedProxies{}, nil, nil, 0)

	verdict, err := rateLimits.Create(context.Background(), ip(t, "203.0.113.9"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !verdict.Allowed {
		t.Errorf("Create = %+v; want allowed", verdict)
	}
	verdict, err = rateLimits.Issuance(context.Background(), "tunnel")
	if err != nil {
		t.Fatalf("Issuance: %v", err)
	}
	if !verdict.Allowed {
		t.Errorf("Issuance = %+v; want allowed", verdict)
	}
	if calls := store.recorded(); len(calls) != 0 {
		t.Errorf("take_rate calls = %d; want 0", len(calls))
	}
}

func TestKeysCreatesByClientAddress(t *testing.T) {
	store := &fakeStore{verdict: Verdict{Allowed: true}}
	clk, now := clock.NewManual(4000)
	proxies, err := ParseTrustedProxies([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatalf("parse trusted proxies: %v", err)
	}
	rate := NewRate(10, clock.HourMS, 10)
	rateLimits := New(store, clk, proxies, rate, nil, 0)

	now.Store(4100)
	behind := rateLimits.Proxies.Client(ip(t, "127.0.0.1"), headers("2001:db8:0:1::1"))
	if _, err := rateLimits.Create(context.Background(), behind); err != nil {
		t.Fatalf("Create behind a trusted proxy: %v", err)
	}
	if _, err := rateLimits.Create(context.Background(), ip(t, "203.0.113.9")); err != nil {
		t.Fatalf("Create: %v", err)
	}

	calls := store.recorded()
	if len(calls) != 2 {
		t.Fatalf("take_rate calls = %d; want 2", len(calls))
	}
	if calls[0].key != "create:2001:db8:0:1::/64" {
		t.Errorf("first key = %q; want %q", calls[0].key, "create:2001:db8:0:1::/64")
	}
	if calls[1].key != "create:203.0.113.9" {
		t.Errorf("second key = %q; want %q", calls[1].key, "create:203.0.113.9")
	}
	for index, call := range calls {
		if call.now != 4100 {
			t.Errorf("call %d now = %d; want 4100", index, call.now)
		}
		if call.rate != *rate {
			t.Errorf("call %d rate = %+v; want %+v", index, call.rate, *rate)
		}
	}
}

func TestKeysIssuanceByTunnel(t *testing.T) {
	store := &fakeStore{verdict: Verdict{Allowed: true}}
	clk, _ := clock.NewManual(7000)
	rate := NewRate(5, clock.DayMS, 5)
	rateLimits := New(store, clk, TrustedProxies{}, nil, rate, 0)

	if _, err := rateLimits.Issuance(context.Background(), "a1b2"); err != nil {
		t.Fatalf("Issuance: %v", err)
	}
	calls := store.recorded()
	if len(calls) != 1 {
		t.Fatalf("take_rate calls = %d; want 1", len(calls))
	}
	if calls[0].key != "issue:a1b2" || calls[0].now != 7000 || calls[0].rate != *rate {
		t.Errorf("call = %+v; want key issue:a1b2 at 7000", calls[0])
	}
}

func TestReportsTheLimitedVerdict(t *testing.T) {
	store := &fakeStore{verdict: Verdict{Allowed: false, RetryAfterMS: 1234}}
	clk, _ := clock.NewManual(0)
	rateLimits := New(store, clk, TrustedProxies{}, NewRate(10, clock.HourMS, 1), nil, 0)

	verdict, err := rateLimits.Create(context.Background(), ip(t, "203.0.113.9"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if verdict.Allowed || verdict.RetryAfterMS != 1234 {
		t.Errorf("Create = %+v; want {false 1234}", verdict)
	}
}

func TestCachesTheBacklogForFiveSeconds(t *testing.T) {
	store := &fakeStore{}
	clk, now := clock.NewManual(10_000)
	rateLimits := New(store, clk, TrustedProxies{}, nil, nil, 2)

	now.Store(10_000)
	if rateLimits.Backlogged(context.Background()) {
		t.Errorf("Backlogged = true; want false with an empty queue")
	}

	store.setPending(3)
	now.Store(12_000)
	if rateLimits.Backlogged(context.Background()) {
		t.Errorf("Backlogged = true; want the cached false inside the five seconds")
	}

	now.Store(15_001)
	if !rateLimits.Backlogged(context.Background()) {
		t.Errorf("Backlogged = false; want true with 3 pending jobs")
	}

	now.Store(16_000)
	if !rateLimits.Backlogged(context.Background()) {
		t.Errorf("Backlogged = false; want the cached true")
	}

	if reads := store.reads(); reads != 2 {
		t.Errorf("pending_jobs reads = %d; want 2 (one per five seconds)", reads)
	}

	store.setPending(0)
	now.Store(20_002)
	if rateLimits.Backlogged(context.Background()) {
		t.Errorf("Backlogged = true; want false after the cache expires")
	}
	if reads := store.reads(); reads != 3 {
		t.Errorf("pending_jobs reads = %d; want 3", reads)
	}
}

func TestCountsExactlyTheLimitAsNotBacklogged(t *testing.T) {
	store := &fakeStore{pending: 2}
	clk, _ := clock.NewManual(0)
	rateLimits := New(store, clk, TrustedProxies{}, nil, nil, 2)

	if rateLimits.Backlogged(context.Background()) {
		t.Errorf("Backlogged = true with pending == limit; want only strictly more to count")
	}
}

func TestNeverReadsTheBacklogWithoutALimit(t *testing.T) {
	store := &fakeStore{pending: 99}
	clk, _ := clock.NewManual(0)
	rateLimits := New(store, clk, TrustedProxies{}, nil, nil, 0)

	for index := 0; index < 3; index++ {
		if rateLimits.Backlogged(context.Background()) {
			t.Errorf("Backlogged = true; want false without a limit")
		}
	}
	if reads := store.reads(); reads != 0 {
		t.Errorf("pending_jobs reads = %d; want 0", reads)
	}
}

func TestLetsIssuanceThroughWhenTheBacklogCannotBeRead(t *testing.T) {
	store := &fakeStore{pendingErr: errors.New("database down")}
	clk, _ := clock.NewManual(0)
	rateLimits := New(store, clk, TrustedProxies{}, nil, nil, 2)

	for index := 0; index < 2; index++ {
		if rateLimits.Backlogged(context.Background()) {
			t.Errorf("Backlogged = true; want false on a read failure")
		}
	}
	if reads := store.reads(); reads != 2 {
		t.Errorf("pending_jobs reads = %d; want 2 (failures are not cached)", reads)
	}

	store.setPendingError(nil)
	store.setPending(1)
	if rateLimits.Backlogged(context.Background()) {
		t.Errorf("Backlogged = true; want false with 1 pending job")
	}
}

func TestFromConfigDerivesTheRates(t *testing.T) {
	store := &fakeStore{}
	clk, _ := clock.NewManual(0)
	rateLimits, err := FromConfig(Config{
		CreateRatePerHour:  30,
		CreateRateBurst:    10,
		IssuanceRatePerDay: 5,
		IssuanceRateBurst:  5,
	}, store, clk)
	if err != nil {
		t.Fatalf("FromConfig: %v", err)
	}
	if rateLimits.create == nil || *rateLimits.create != (Rate{IntervalMS: 120_000, ToleranceMS: 1_080_000}) {
		t.Errorf("create = %+v; want {120000 1080000}", rateLimits.create)
	}
	if rateLimits.issuance == nil || *rateLimits.issuance != (Rate{IntervalMS: 17_280_000, ToleranceMS: 69_120_000}) {
		t.Errorf("issuance = %+v; want {17280000 69120000}", rateLimits.issuance)
	}
	if rateLimits.backlogLimit != 0 {
		t.Errorf("backlog limit = %d; want 0", rateLimits.backlogLimit)
	}
}

func TestFromConfigKeepsTheDefaultsOpen(t *testing.T) {
	store := &fakeStore{}
	clk, _ := clock.NewManual(0)
	rateLimits, err := FromConfig(Config{}, store, clk)
	if err != nil {
		t.Fatalf("FromConfig: %v", err)
	}
	if rateLimits.create != nil || rateLimits.issuance != nil {
		t.Errorf("rates = %+v / %+v; want nil without a quota", rateLimits.create, rateLimits.issuance)
	}
	if !rateLimits.Proxies.Contains(ip(t, "172.68.1.2")) {
		t.Errorf("Proxies.Contains(cloudflare edge) = false; want the default Cloudflare set")
	}
	if _, err := FromConfig(Config{TrustedProxyRanges: []string{"nonsense"}}, store, clk); err == nil {
		t.Errorf("FromConfig(nonsense) = nil error; want error")
	}
}

// TestIgnoresZonedClientHeader checks that a zoned IPv6 header value falls back to source:
// a zoned address such as `fe80::1%eth0` must be rejected.
func TestIgnoresZonedClientHeader(t *testing.T) {
	proxies, err := ParseTrustedProxies(nil)
	if err != nil {
		t.Fatalf("parse cloudflare ranges: %v", err)
	}
	edge := ip(t, "172.68.1.2")
	got := proxies.Client(edge, headers("fe80::1%eth0"))
	if want := Canonical(edge); got != want {
		t.Fatalf("Client with zoned header = %v, want %v", got, want)
	}
}

// TestIgnoresNonVisibleASCIIHeader checks that a header with non-visible ASCII falls back to source:
// `HeaderMap::to_str()` rejects it, and Go parsing fails the same way.
func TestIgnoresNonVisibleASCIIHeader(t *testing.T) {
	proxies, err := ParseTrustedProxies(nil)
	if err != nil {
		t.Fatalf("parse cloudflare ranges: %v", err)
	}
	edge := ip(t, "172.68.1.2")
	got := proxies.Client(edge, headers("\xff203.0.113.9"))
	if want := Canonical(edge); got != want {
		t.Fatalf("Client with non-visible-ASCII header = %v, want %v", got, want)
	}
}

// Checks that a leading '+' is accepted in a CIDR prefix:
// a prefix such as "+8" must parse.
func TestAcceptsRustPlusCIDRPrefix(t *testing.T) {
	proxies, err := ParseTrustedProxies([]string{"10.0.0.0/+8"})
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}
	if !proxies.Contains(ip(t, "10.1.2.3")) {
		t.Fatal("10.1.2.3 should be inside 10.0.0.0/+8")
	}
	if proxies.Contains(ip(t, "11.1.2.3")) {
		t.Fatal("11.1.2.3 should be outside 10.0.0.0/+8")
	}
}

// TestRejectsZonedCIDR checks that a zoned IPv6 address is not a valid CIDR.
func TestRejectsZonedCIDR(t *testing.T) {
	for _, value := range []string{"fe80::1%eth0", "fe80::1%eth0/64"} {
		if _, err := ParseTrustedProxies([]string{value}); err == nil {
			t.Fatalf("ParseTrustedProxies(%q) accepted a zoned address", value)
		}
	}
}
