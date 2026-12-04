package limits

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/logging"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
)

const (
	BacklogTTLMS   uint64 = 5000
	BacklogRetryMS uint64 = 30000
)

const clientHeader = "cf-connecting-ip"

var CloudflareRanges = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

func Canonical(ip netip.Addr) netip.Addr {
	return ip.Unmap()
}

type cidr struct {
	network netip.Addr
	prefix  int
}

func parseCIDR(value string) (cidr, error) {
	value = strings.TrimSpace(value)
	address, prefixText, hasPrefix := strings.Cut(value, "/")
	network, err := netip.ParseAddr(address)
	if err != nil || network.Zone() != "" {
		// Rust `IpAddr` 不接受带 zone 的 IPv6。
		return cidr{}, fmt.Errorf("%s is not a CIDR", value)
	}
	network = Canonical(network)
	bits := 128
	if network.Is4() {
		bits = 32
	}
	prefix := bits
	if hasPrefix {
		// Rust 的 u8::from_str 接受一个前导 '+'；strconv.ParseUint 不接受。
		parsed, err := strconv.ParseUint(strings.TrimPrefix(prefixText, "+"), 10, 8)
		if err != nil {
			return cidr{}, fmt.Errorf("%s is not a CIDR", value)
		}
		prefix = int(parsed)
	}
	if prefix > bits {
		return cidr{}, fmt.Errorf("%s is not a CIDR", value)
	}
	return cidr{network: network, prefix: prefix}, nil
}

func (entry cidr) contains(ip netip.Addr) bool {
	ip = Canonical(ip)
	if entry.network.Is4() && ip.Is4() {
		mask := uint32(0)
		if entry.prefix > 0 {
			mask = ^uint32(0) << (32 - entry.prefix)
		}
		network := toUint32(entry.network)
		return network&mask == toUint32(ip)&mask
	}
	if entry.network.Is6() && ip.Is6() {
		network := entry.network.As16()
		value := ip.As16()
		return samePrefix(network, value, entry.prefix)
	}
	return false
}

type TrustedProxies struct {
	ranges []cidr
}

func ParseTrustedProxies(ranges []string) (TrustedProxies, error) {
	trimmed := make([]string, 0, len(ranges))
	for _, value := range ranges {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		trimmed = append(trimmed, value)
	}
	switch {
	case len(trimmed) == 0:
		return parseAll(CloudflareRanges)
	case len(trimmed) == 1 && trimmed[0] == "off":
		return TrustedProxies{}, nil
	}
	return parseAll(trimmed)
}

func parseAll(ranges []string) (TrustedProxies, error) {
	parsed := make([]cidr, 0, len(ranges))
	for _, value := range ranges {
		entry, err := parseCIDR(value)
		if err != nil {
			return TrustedProxies{}, fmt.Errorf("TRUSTED_PROXY_RANGES: %w", err)
		}
		parsed = append(parsed, entry)
	}
	return TrustedProxies{ranges: parsed}, nil
}

func (proxies TrustedProxies) Contains(ip netip.Addr) bool {
	for _, entry := range proxies.ranges {
		if entry.contains(ip) {
			return true
		}
	}
	return false
}

func (proxies TrustedProxies) Client(source netip.Addr, headers http.Header) netip.Addr {
	source = Canonical(source)
	if !proxies.Contains(source) {
		return source
	}
	value := strings.TrimSpace(headers.Get(clientHeader))
	client, err := netip.ParseAddr(value)
	if err != nil || client.Zone() != "" {
		// Rust `IpAddr` 不接受带 zone 的 IPv6；Go `netip` 接受，这里退回 source。
		return source
	}
	return Canonical(client)
}

func ClientKey(ip netip.Addr) string {
	ip = Canonical(ip)
	if ip.Is4() {
		return ip.String()
	}
	bytes := ip.As16()
	for index := 8; index < 16; index++ {
		bytes[index] = 0
	}
	return netip.AddrFrom16(bytes).String() + "/64"
}

type Rate struct {
	IntervalMS  uint64
	ToleranceMS uint64
}

func NewRate(count uint32, periodMS uint64, burst uint32) *Rate {
	if count == 0 {
		return nil
	}
	interval := periodMS / uint64(count)
	if interval < 1 {
		interval = 1
	}
	if burst < 1 {
		burst = 1
	}
	return &Rate{IntervalMS: interval, ToleranceMS: interval * uint64(burst-1)}
}

type Verdict struct {
	Allowed      bool
	RetryAfterMS uint64
}

func toUint32(ip netip.Addr) uint32 {
	bytes := ip.As4()
	return uint32(bytes[0])<<24 | uint32(bytes[1])<<16 | uint32(bytes[2])<<8 | uint32(bytes[3])
}

func samePrefix(left, right [16]byte, prefix int) bool {
	index := 0
	for prefix >= 8 {
		if left[index] != right[index] {
			return false
		}
		index++
		prefix -= 8
	}
	if prefix == 0 {
		return true
	}
	mask := byte(0xff) << (8 - prefix)
	return left[index]&mask == right[index]&mask
}

// RateStore 是 Limits 需要的存储子集：GCRA 取预算与全集群待处理 job 计数，
// 对齐上游 `Store::take_rate` / `Store::pending_jobs`。用接口而非直接依赖
// internal/store，避免 store → limits 的反向依赖成环。
type RateStore interface {
	TakeRate(ctx context.Context, name string, now uint64, rate Rate) (Verdict, error)
	PendingJobs(ctx context.Context) (uint64, error)
}

// Config 是 `Limits::from_config` 读取的配置子集。上游直接读 `crate::config::Config`；
// Go 侧 config 已依赖 service → store → limits，故这里只带六个字段，由装配层映射。
type Config struct {
	TrustedProxyRanges   []string
	CreateRatePerHour    uint32
	CreateRateBurst      uint32
	IssuanceRatePerDay   uint32
	IssuanceRateBurst    uint32
	IssuanceBacklogLimit uint64
}

// backlogEntry 是待处理 job 数与读到它的时刻，对齐上游 `Mutex<Option<(u64, u64)>>`。
type backlogEntry struct {
	pending uint64
	at      uint64
}

// Limits 对齐上游 `Limits`：把共享 ACME 账号与 DNS 区域的消耗限在
// 每个客户端地址、每条 tunnel 与全集群待签发 job 数三层。
type Limits struct {
	store RateStore
	clk   clock.Clock

	// Proxies 是可信代理集合，创建 tunnel 时用它决定信不信 CF-Connecting-IP。
	Proxies TrustedProxies

	create       *Rate
	issuance     *Rate
	backlogLimit uint64

	backlogMu sync.Mutex
	backlog   *backlogEntry
}

// New 对齐上游 `Limits::new`；create / issuance 为 nil 表示不限。
func New(store RateStore, clk clock.Clock, proxies TrustedProxies, create, issuance *Rate, backlogLimit uint64) *Limits {
	return &Limits{
		store:        store,
		clk:          clk,
		Proxies:      proxies,
		create:       create,
		issuance:     issuance,
		backlogLimit: backlogLimit,
	}
}

// FromConfig 对齐上游 `Limits::from_config`：把每小时/每天的额度换成
// 一条 GCRA 的间隔与容忍度，并解析可信代理集合。
func FromConfig(config Config, store RateStore, clk clock.Clock) (*Limits, error) {
	proxies, err := ParseTrustedProxies(config.TrustedProxyRanges)
	if err != nil {
		return nil, err
	}
	return New(
		store,
		clk,
		proxies,
		NewRate(config.CreateRatePerHour, clock.HourMS, config.CreateRateBurst),
		NewRate(config.IssuanceRatePerDay, clock.DayMS, config.IssuanceRateBurst),
		config.IssuanceBacklogLimit,
	), nil
}

// Create 对齐上游 `Limits::create`：按客户端地址取一次建 tunnel 的预算。
// 调用方先用 `Proxies.Client` 解出真实客户端地址；`NewRate` 对零额度返回 nil，
// 因此不限流时直接放行、不碰存储。
func (l *Limits) Create(ctx context.Context, client netip.Addr) (Verdict, error) {
	return l.take(ctx, l.create, "create:"+ClientKey(client), "create_rate")
}

// Issuance 对齐上游 `Limits::issuance`：按 tunnel 取一次签发的预算。
func (l *Limits) Issuance(ctx context.Context, tunnel string) (Verdict, error) {
	return l.take(ctx, l.issuance, "issue:"+tunnel, "issuance_rate")
}

// take 对齐上游 `Limits::take`：取一次预算，拒绝时记指标与日志。
func (l *Limits) take(ctx context.Context, rate *Rate, key string, limit string) (Verdict, error) {
	if rate == nil {
		return Verdict{Allowed: true}, nil
	}
	verdict, err := l.store.TakeRate(ctx, key, l.clk.NowMS(), *rate)
	if err != nil {
		return Verdict{}, err
	}
	if !verdict.Allowed {
		metrics.Limited(limit)
		logging.Log("debug", "rate limited", map[string]any{
			"limit":          limit,
			"retry_after_ms": verdict.RetryAfterMS,
		})
	}
	return verdict, nil
}

// Backlogged 对齐上游 `Limits::backlogged`：待处理 job 数超过上限时拒绝新的签发。
// 计数缓存 `BacklogTTLMS` 毫秒；零上限永不查库；读库失败放行（随后真正用到库的那一步
// 会自己报错），且失败不写缓存。
func (l *Limits) Backlogged(ctx context.Context) bool {
	if l.backlogLimit == 0 {
		return false
	}
	now := l.clk.NowMS()
	l.backlogMu.Lock()
	entry := l.backlog
	l.backlogMu.Unlock()
	pending := uint64(0)
	if entry != nil && saturatingSub(now, entry.at) < BacklogTTLMS {
		pending = entry.pending
	} else {
		count, err := l.store.PendingJobs(ctx)
		if err != nil {
			logging.Log("debug", "reading the certificate job backlog failed", map[string]any{
				"error": err.Error(),
			})
			return false
		}
		l.backlogMu.Lock()
		l.backlog = &backlogEntry{pending: count, at: now}
		l.backlogMu.Unlock()
		pending = count
	}
	backlogged := pending > l.backlogLimit
	if backlogged {
		metrics.Limited("issuance_backlog")
	}
	return backlogged
}

// saturatingSub 对齐 `u64::saturating_sub`：时钟被回拨时不溢出。
func saturatingSub(left, right uint64) uint64 {
	if left < right {
		return 0
	}
	return left - right
}
