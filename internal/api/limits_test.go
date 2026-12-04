package api

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/limits"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
)

// fakeRateStore 是 `limits.RateStore` 的可编程桩：记录被问到的键，按预设答案回复。
type fakeRateStore struct {
	mu         sync.Mutex
	keys       []string
	verdict    limits.Verdict
	takeErr    error
	pending    uint64
	pendingErr error
}

func (store *fakeRateStore) TakeRate(_ context.Context, name string, _ uint64, _ limits.Rate) (limits.Verdict, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.keys = append(store.keys, name)
	return store.verdict, store.takeErr
}

func (store *fakeRateStore) PendingJobs(context.Context) (uint64, error) {
	return store.pending, store.pendingErr
}

// asked 返回目前被问到的键，便于断言限流键的命名。
func (store *fakeRateStore) asked() []string {
	store.mu.Lock()
	defer store.mu.Unlock()
	return append([]string(nil), store.keys...)
}

// limitedApp 建出带限流器的 `App`：`Store` 传 nil，用例只走限流拒绝分支，不触存储。
func limitedApp(t *testing.T, store limits.RateStore, proxies limits.TrustedProxies, create *limits.Rate, backlogLimit uint64) *App {
	t.Helper()
	manual, _ := clock.NewManual(1_000)
	tunnels := service.New("selvage-tunnel.test", nil, manual, nil)
	tunnels.SetLimits(limits.New(store, manual, proxies, create, nil, backlogLimit))
	return &App{Service: tunnels}
}

// createRequest 构造一条带来源地址与可选头的 POST /api/tunnel。
func createRequest(t *testing.T, source netip.Addr, header http.Header) *http.Request {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/api/tunnel", strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	for key, values := range header {
		for _, value := range values {
			request.Header.Add(key, value)
		}
	}
	addr := net.TCPAddrFromAddrPort(netip.AddrPortFrom(source, 443))
	request = request.WithContext(context.WithValue(request.Context(), sourceKey{}, Source{Addr: addr}))
	return request
}

// TestCreateIsRateLimitedPerClientAddress 锁定 `create` 的限流分支：按真实客户端地址的键取预算，
// 拒绝时给出上游文案与 `Retry-After`。上游证据：tests/limits.rs::limits_tunnels_per_client_address。
func TestCreateIsRateLimitedPerClientAddress(t *testing.T) {
	store := &fakeRateStore{verdict: limits.Verdict{RetryAfterMS: 1_800_000}}
	app := limitedApp(t, store, limits.TrustedProxies{}, limits.NewRate(2, clock.HourMS, 2), 0)
	response := app.Handle(httptest.NewRecorder(), createRequest(t, netip.MustParseAddr("203.0.113.5"), nil))
	if response.Status != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d", response.Status, http.StatusTooManyRequests)
	}
	if retry := response.Header.Get("Retry-After"); retry != "1800" {
		t.Fatalf("Retry-After = %q, want 1800", retry)
	}
	want := `{"_tag":"RateLimitedError","message":"Too many tunnels created from this address; try again in 30 minutes"}`
	if string(response.Body) != want {
		t.Fatalf("body = %s, want %s", response.Body, want)
	}
	if keys := store.asked(); len(keys) != 1 || keys[0] != "create:203.0.113.5" {
		t.Fatalf("rate keys = %q, want [create:203.0.113.5]", keys)
	}
}

// TestCreateBelievesTheClientHeaderOnlyFromTrustedProxies 锁定 `CF-Connecting-IP` 只在来源可信时采信：
// 不可信来源即使带该头也按自身地址计数。上游证据：tests/limits.rs::believes_the_client_header_from_trusted_proxies。
func TestCreateBelievesTheClientHeaderOnlyFromTrustedProxies(t *testing.T) {
	header := http.Header{}
	header.Set("CF-Connecting-IP", "198.51.100.7")
	for _, test := range []struct {
		name    string
		proxies []string
		source  string
		want    string
	}{
		{"trusted proxy is believed", []string{"203.0.113.0/24"}, "203.0.113.9", "create:198.51.100.7"},
		{"untrusted source is ignored", []string{"off"}, "203.0.113.9", "create:203.0.113.9"},
		{"default is cloudflare only", nil, "203.0.113.9", "create:203.0.113.9"},
	} {
		proxies, err := limits.ParseTrustedProxies(test.proxies)
		if err != nil {
			t.Fatalf("%s: parsing the trusted proxies: %v", test.name, err)
		}
		store := &fakeRateStore{verdict: limits.Verdict{RetryAfterMS: 1_800_000}}
		app := limitedApp(t, store, proxies, limits.NewRate(1, clock.HourMS, 1), 0)
		response := app.Handle(httptest.NewRecorder(), createRequest(t, netip.MustParseAddr(test.source), header))
		if response.Status != http.StatusTooManyRequests {
			t.Fatalf("%s: status = %d, want %d", test.name, response.Status, http.StatusTooManyRequests)
		}
		if keys := store.asked(); len(keys) != 1 || keys[0] != test.want {
			t.Fatalf("%s: rate keys = %q, want [%s]", test.name, keys, test.want)
		}
	}
}

// TestCreateRefusesWhileTheBacklogIsFull 锁定积压分支：先于按地址的预算，返回 503 与 30 秒重试。
// 上游证据：tests/limits.rs::refuses_new_issuance_while_the_backlog_is_full。
func TestCreateRefusesWhileTheBacklogIsFull(t *testing.T) {
	store := &fakeRateStore{pending: 3}
	app := limitedApp(t, store, limits.TrustedProxies{}, limits.NewRate(2, clock.HourMS, 2), 2)
	response := app.Handle(httptest.NewRecorder(), createRequest(t, netip.MustParseAddr("203.0.113.5"), nil))
	if response.Status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", response.Status, http.StatusServiceUnavailable)
	}
	if retry := response.Header.Get("Retry-After"); retry != "30" {
		t.Fatalf("Retry-After = %q, want 30", retry)
	}
	want := `{"_tag":"ServiceUnavailableError","message":"certificate issuance is busy; try again later"}`
	if string(response.Body) != want {
		t.Fatalf("body = %s, want %s", response.Body, want)
	}
	if keys := store.asked(); len(keys) != 0 {
		t.Fatalf("rate keys = %q, want none (the backlog check comes first)", keys)
	}
}
