// Package metrics 对齐上游 `metrics.rs`：进程级 Prometheus 注册表、`GET /metrics` 端点、
// 错误分类器与描述符 / 内存监控循环。
//
// 计数器常驻一个进程级注册表；便宜的 Gauge（描述符、任务、内存、桥接）在 scrape 时采样，
// 证书 job 数由 `RunMonitor` 每分钟刷新。标签集固定且小：永不出现隧道、路由或地址。
package metrics

import (
	"errors"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	selvagenet "github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/retry"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// Content 是 `/metrics` 的响应类型，对齐上游 `CONTENT`。
const Content = "application/openmetrics-text; version=1.0.0; charset=utf-8"

// ExpiringWithinMS 是 `<prefix>_certificates_expiring` 计入的到期窗口，对齐上游 `EXPIRING_WITHIN_MS`。
const ExpiringWithinMS uint64 = 14 * clock.DayMS

// Sample 是 scrape 时从运行中的服务读出的值，对齐上游 `Sample`。
type Sample struct {
	Bridges              int
	PoolSize             uint32
	PoolIdle             int
	ExpiringCertificates int
}

// Sampler 对齐上游 `Sampler`：一次 scrape 采样。
type Sampler func() Sample

// PeerCount 是 mesh 对端三态计数的一项，对齐上游 `set_mesh_peers` 的 `(state, count)`。
type PeerCount struct {
	State string
	Count int
}

// label 是一对标签，顺序即输出顺序。
type label struct {
	name  string
	value string
}

type labels []label

// key 把标签集压成 map 键；用不可见分隔符避免值里含分隔符时串键。
func (l labels) key() string {
	var b strings.Builder
	for _, pair := range l {
		b.WriteString(pair.name)
		b.WriteByte(0x1f)
		b.WriteString(pair.value)
		b.WriteByte(0x1e)
	}
	return b.String()
}

// --- 指标原语 ------------------------------------------------------------------------------------------------

type counterChild struct {
	labels labels
	value  atomic.Uint64
}

type counterFamily struct {
	name     string
	help     string
	mu       sync.Mutex
	children map[string]*counterChild
}

func newCounterFamily(name string, help string) *counterFamily {
	return &counterFamily{name: name, help: help, children: map[string]*counterChild{}}
}

func (f *counterFamily) add(l labels, delta uint64) {
	f.mu.Lock()
	child, ok := f.children[l.key()]
	if !ok {
		child = &counterChild{labels: l}
		f.children[l.key()] = child
	}
	f.mu.Unlock()
	child.value.Add(delta)
}

func (f *counterFamily) inc(l labels) {
	f.add(l, 1)
}

func (f *counterFamily) snapshot() []*counterChild {
	f.mu.Lock()
	defer f.mu.Unlock()
	children := make([]*counterChild, 0, len(f.children))
	for _, child := range f.children {
		children = append(children, child)
	}
	return children
}

type gaugeChild struct {
	labels labels
	value  atomic.Int64
}

type gaugeFamily struct {
	name     string
	help     string
	mu       sync.Mutex
	children map[string]*gaugeChild
}

func newGaugeFamily(name string, help string) *gaugeFamily {
	return &gaugeFamily{name: name, help: help, children: map[string]*gaugeChild{}}
}

func (f *gaugeFamily) set(l labels, value int64) {
	f.mu.Lock()
	child, ok := f.children[l.key()]
	if !ok {
		child = &gaugeChild{labels: l}
		f.children[l.key()] = child
	}
	f.mu.Unlock()
	child.value.Store(value)
}

func (f *gaugeFamily) remove(l labels) {
	f.mu.Lock()
	delete(f.children, l.key())
	f.mu.Unlock()
}

func (f *gaugeFamily) snapshot() []*gaugeChild {
	f.mu.Lock()
	defer f.mu.Unlock()
	children := make([]*gaugeChild, 0, len(f.children))
	for _, child := range f.children {
		children = append(children, child)
	}
	return children
}

// histogram 是裸直方图（无标签），对齐上游 `Histogram`（`mesh_snapshot_*` 用）。
type histogram struct {
	name    string
	help    string
	buckets []float64
	mu      sync.Mutex
	counts  []uint64
	sum     float64
	count   uint64
}

func newHistogram(name string, help string, buckets []float64) *histogram {
	return &histogram{name: name, help: help, buckets: buckets, counts: make([]uint64, len(buckets))}
}

func (h *histogram) observe(value float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.count++
	h.sum += value
	for index, bound := range h.buckets {
		if value <= bound {
			h.counts[index]++
		}
	}
}

func (h *histogram) snapshot() ([]uint64, float64, uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	counts := make([]uint64, len(h.counts))
	copy(counts, h.counts)
	return counts, h.sum, h.count
}

// histChild 是带标签的直方图子项，桶计数按 Prometheus 语义累积。
type histChild struct {
	labels  labels
	buckets []float64
	mu      sync.Mutex
	counts  []uint64
	sum     float64
	count   uint64
}

func (c *histChild) observe(value float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.count++
	c.sum += value
	for index, bound := range c.buckets {
		if value <= bound {
			c.counts[index]++
		}
	}
}

func (c *histChild) snapshot() ([]uint64, float64, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	counts := make([]uint64, len(c.counts))
	copy(counts, c.counts)
	return counts, c.sum, c.count
}

type histFamily struct {
	name     string
	help     string
	buckets  []float64
	mu       sync.Mutex
	children map[string]*histChild
}

func newHistFamily(name string, help string, buckets []float64) *histFamily {
	return &histFamily{name: name, help: help, buckets: buckets, children: map[string]*histChild{}}
}

func (f *histFamily) observe(l labels, value float64) {
	f.mu.Lock()
	child, ok := f.children[l.key()]
	if !ok {
		child = &histChild{labels: l, buckets: f.buckets, counts: make([]uint64, len(f.buckets))}
		f.children[l.key()] = child
	}
	f.mu.Unlock()
	child.observe(value)
}

func (f *histFamily) snapshot() []*histChild {
	f.mu.Lock()
	defer f.mu.Unlock()
	children := make([]*histChild, 0, len(f.children))
	for _, child := range f.children {
		children = append(children, child)
	}
	return children
}

// counter 是裸计数器，对齐上游 `Counter`（`acme_cooldowns` 用）。
type counter struct {
	name  string
	help  string
	value atomic.Uint64
}

func (c *counter) inc() {
	c.value.Add(1)
}

// gauge 是裸 Gauge，对齐上游 `Gauge`（`i64` 版本）。
type gauge struct {
	name  string
	help  string
	value atomic.Int64
}

func (g *gauge) set(value int64) {
	g.value.Store(value)
}

func (g *gauge) add(delta int64) {
	g.value.Add(delta)
}

// floatGauge 是浮点 Gauge，对齐上游 `Gauge<f64, AtomicU64>`（`uptime_seconds` 用）。
type floatGauge struct {
	name string
	help string
	bits atomic.Uint64
}

func (g *floatGauge) set(value float64) {
	g.bits.Store(math.Float64bits(value))
}

func (g *floatGauge) load() float64 {
	return math.Float64frombits(g.bits.Load())
}

// --- 注册表 --------------------------------------------------------------------------------------------------

// registry 的字段顺序与上游 `Metrics` 一致；`emit` 按同一顺序输出。
type registry struct {
	started time.Time

	openFDs        gauge
	fdLimit        gauge
	tasks          gauge
	residentMemory gauge
	uptime         floatGauge

	acceptErrors    *counterFamily
	apiHandshakes   *counterFamily
	connectionsShed *counterFamily
	limited         *counterFamily

	bridgesAttached    gauge
	bridgeAttaches     *counterFamily
	bridgeDetaches     *counterFamily
	bridgeBackpressure *counterFamily

	visitorsOpen       gauge
	visitorConnections *counterFamily
	visitorBytes       *counterFamily
	visitorDuration    *histogram

	forwardFailures *counterFamily

	meshLookups          *counterFamily
	meshPeers            *gaugeFamily
	meshLinks            *counterFamily
	meshTableBridges     *gaugeFamily
	meshPropagation      *histFamily
	meshSnapshotBridges  *histogram
	meshSnapshotDuration *histogram

	dbDuration    *histFamily
	dbErrors      *counterFamily
	dbConnections *gaugeFamily

	acmeAttempts         *counterFamily
	acmeFailures         *counterFamily
	acmeDuration         *histFamily
	certificateJobs      *gaugeFamily
	acmeCooldowns        counter
	dnsRecords           *counterFamily
	certificatesExpiring gauge
}

func dbHistogramBuckets() []float64 {
	return []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 10.0}
}

func meshHistogramBuckets() []float64 {
	return []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0}
}

func acmeHistogramBuckets() []float64 {
	return []float64{1.0, 5.0, 15.0, 30.0, 60.0, 120.0, 300.0, 600.0}
}

func visitorHistogramBuckets() []float64 {
	return []float64{0.1, 1.0, 10.0, 60.0, 300.0, 900.0, 3600.0, 14400.0}
}

func meshSnapshotBridgeBuckets() []float64 {
	return []float64{0.0, 10.0, 100.0, 1000.0, 5000.0, 10000.0, 25000.0, 50000.0, 100000.0}
}

func defaultPrefix() string      { return protocol.DefaultBrand().MetricsPrefix }
func defaultRuntimeName() string { return protocol.DefaultBrand().MetricsRuntimeName }
func defaultRuntimeHelp() string { return protocol.DefaultBrand().MetricsRuntimeHelp }

var (
	configureMu           sync.Mutex
	configuredPrefix      = defaultPrefix()
	configuredRuntimeName = defaultRuntimeName()
	configuredRuntimeHelp = defaultRuntimeHelp()
	configuredOnce        bool
)

// Configure fixes the process-wide metric prefix before the registry is first
// used. A process serves one product brand, so changing it mid-process is a
// programming error.
func Configure(prefix, runtimeName, runtimeHelp string) {
	if prefix == "" {
		prefix = defaultPrefix()
	}
	if runtimeName == "" {
		runtimeName = defaultRuntimeName()
	}
	if runtimeHelp == "" {
		runtimeHelp = defaultRuntimeHelp()
	}
	configureMu.Lock()
	defer configureMu.Unlock()
	if !configuredOnce {
		configuredPrefix = prefix
		configuredRuntimeName = runtimeName
		configuredRuntimeHelp = runtimeHelp
		configuredOnce = true
		return
	}
	// One process serves one brand. Keep the first prefix if a test or an
	// embedding application calls Configure twice.
}

func activePrefix() string {
	configureMu.Lock()
	defer configureMu.Unlock()
	return configuredPrefix
}

func activeRuntimeName() string {
	configureMu.Lock()
	defer configureMu.Unlock()
	return configuredRuntimeName
}

func activeRuntimeHelp() string {
	configureMu.Lock()
	defer configureMu.Unlock()
	return configuredRuntimeHelp
}

// newRegistry 对齐上游 `Metrics::new`：全部指标带品牌前缀，帮助文案逐字相同。
func newRegistry() *registry {
	return newRegistryWithPrefix(activePrefix(), activeRuntimeName(), activeRuntimeHelp())
}

func newRegistryWithPrefix(prefix, runtimeName, runtimeHelp string) *registry {
	if prefix == "" {
		prefix = defaultPrefix()
	}
	if runtimeName == "" {
		runtimeName = defaultRuntimeName()
	}
	if runtimeHelp == "" {
		runtimeHelp = defaultRuntimeHelp()
	}
	return &registry{
		started: time.Now(),

		openFDs:        gauge{name: prefix + "_process_open_fds", help: "Open file descriptors"},
		fdLimit:        gauge{name: prefix + "_process_max_fds", help: "The open file descriptor soft limit"},
		tasks:          gauge{name: prefix + "_" + runtimeName, help: "Live " + runtimeHelp},
		residentMemory: gauge{name: prefix + "_process_resident_memory_bytes", help: "Resident memory"},
		uptime:         floatGauge{name: prefix + "_uptime_seconds", help: "Seconds since the process started"},

		acceptErrors: newCounterFamily(
			prefix+"_accept_errors",
			"Failed accepts on the listeners, by error (emfile: out of descriptors)",
		),
		apiHandshakes: newCounterFamily(
			prefix+"_api_tls_handshakes",
			"TLS handshakes for the API domain, by result (ok, failed, timeout); a failed one is a 525 at Cloudflare",
		),
		connectionsShed: newCounterFamily(
			prefix+"_connections_shed",
			"Public connections closed at once because the machine is saturated, by reason (handshakes: too many API TLS handshakes waiting; connections: at the connection limit)",
		),
		limited: newCounterFamily(
			prefix+"_requests_limited",
			"API requests refused by a limit, by limit (create_rate: tunnels created per client address, 429; issuance_rate: new certificates per tunnel, 429; issuance_backlog: too many certificate jobs pending, 503)",
		),

		bridgesAttached: gauge{name: prefix + "_bridges_attached", help: "Bridges attached to this machine"},
		bridgeAttaches: newCounterFamily(
			prefix+"_bridge_attaches",
			"Bridge attach attempts, by result",
		),
		bridgeDetaches: newCounterFamily(
			prefix+"_bridge_detaches",
			"Attached bridges that ended, by reason",
		),
		bridgeBackpressure: newCounterFamily(
			prefix+"_bridge_backpressure",
			"Bridge readers that waited the longest allowed for visitors to take data (stall), and connections reset because their visitor did not keep up (reset)",
		),

		visitorsOpen: gauge{name: prefix + "_visitor_connections_open", help: "Public tunnel connections open on this machine"},
		visitorConnections: newCounterFamily(
			prefix+"_visitor_connections",
			"Public tunnel connections, by outcome",
		),
		visitorBytes: newCounterFamily(
			prefix+"_visitor_bytes",
			"Bytes carried for visitors over local bridges (in: from visitors, out: to visitors)",
		),
		visitorDuration: newHistogram(
			prefix+"_visitor_connection_duration_seconds",
			"How long visitor connections carried over a local bridge lasted",
			visitorHistogramBuckets(),
		),

		// 上游把 `cluster_forward_failures` 注册在 `visitor_connection_duration_seconds` 与
		// `mesh_lookups` 之间，这里保持同一顺序。
		forwardFailures: newCounterFamily(
			prefix+"_cluster_forward_failures",
			"Forwarding attempts to another machine that failed, by reason",
		),

		meshLookups: newCounterFamily(
			prefix+"_mesh_lookups",
			"Lookups of the machine holding a route in the mesh table, for visitors without a local bridge, by result (hit, miss)",
		),
		meshPeers: newGaugeFamily(
			prefix+"_mesh_peers",
			"Other machines this one knows of, by state (up: linked; connecting, unreachable)",
		),
		meshLinks: newCounterFamily(
			prefix+"_mesh_links",
			"Mesh links to other machines that came up or went down, by event",
		),
		meshTableBridges: newGaugeFamily(
			prefix+"_mesh_table_bridges",
			"Bridges in the mesh table, by machine holding them (this one included)",
		),
		meshPropagation: newHistFamily(
			prefix+"_mesh_propagation_seconds",
			"From a peer announcing a change to this machine applying it (by the two clocks), by kind (attached, detached, event)",
			meshHistogramBuckets(),
		),
		meshSnapshotBridges: newHistogram(
			prefix+"_mesh_snapshot_bridges",
			"Bridges in snapshots received from peers when a link came up",
			meshSnapshotBridgeBuckets(),
		),
		meshSnapshotDuration: newHistogram(
			prefix+"_mesh_snapshot_duration_seconds",
			"From a peer taking a snapshot to this machine applying it",
			meshHistogramBuckets(),
		),

		dbDuration: newHistFamily(
			prefix+"_db_query_duration_seconds",
			"Storage operation duration, by operation",
			dbHistogramBuckets(),
		),
		dbErrors: newCounterFamily(
			prefix+"_db_errors",
			"Failed storage operations, by operation",
		),
		dbConnections: newGaugeFamily(
			prefix+"_db_pool_connections",
			"Database pool connections, by state (idle, in_use)",
		),

		acmeAttempts: newCounterFamily(
			prefix+"_acme_attempts",
			"Certificate issuance attempts, by kind and outcome (success, retry, failed, abandoned)",
		),
		acmeFailures: newCounterFamily(
			prefix+"_acme_failures",
			"Failed certificate issuance attempts, by kind and error class",
		),
		acmeDuration: newHistFamily(
			prefix+"_acme_issuance_duration_seconds",
			"Certificate issuance attempt duration, by kind and outcome",
			acmeHistogramBuckets(),
		),
		certificateJobs: newGaugeFamily(
			prefix+"_certificate_jobs",
			"Certificate jobs pending, and failed in the last 24 hours (refreshed every minute)",
		),
		acmeCooldowns: counter{
			name: prefix + "_acme_cooldowns",
			help: "CA cool-downs this machine started: new issuance paused after the CA kept failing or rate limited",
		},
		dnsRecords: newCounterFamily(
			prefix+"_acme_dns_records",
			"DNS-01 challenge TXT records, by event (created, deleted, delete_failed, swept: deleted by the periodic sweep of leftovers)",
		),
		certificatesExpiring: gauge{
			name: prefix + "_certificates_expiring",
			help: "Certificates of tunnels with a bridge here that expire within 14 days (or have expired)",
		},
	}
}

var (
	globalOnce sync.Once
	global     *registry
)

// get 对齐上游 `get()`：进程级单例（上游 `LazyLock`）。
func get() *registry {
	globalOnce.Do(func() {
		global = newRegistry()
	})
	return global
}

// --- 编码（OpenMetrics 文本，对齐上游 `prometheus_client` 的 `encode`） ------------------------------------------

func header(b *strings.Builder, name string, help string, kind string) {
	b.WriteString("# HELP ")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(escapeHelp(help))
	b.WriteByte('\n')
	b.WriteString("# TYPE ")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(kind)
	b.WriteByte('\n')
}

// escapeHelp 对齐上游的 HELP 转义：只转义反斜杠与换行。
func escapeHelp(text string) string {
	text = strings.ReplaceAll(text, `\`, `\\`)
	return strings.ReplaceAll(text, "\n", `\n`)
}

// escapeLabelValue 对齐上游的标签值转义：反斜杠、换行、双引号。
func escapeLabelValue(text string) string {
	text = strings.ReplaceAll(text, `\`, `\\`)
	text = strings.ReplaceAll(text, "\n", `\n`)
	return strings.ReplaceAll(text, `"`, `\"`)
}

// labelText 渲染 `{a="b",c="d"}`；无标签时返回空串。
func labelText(pairs labels) string {
	if len(pairs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for index, pair := range pairs {
		if index > 0 {
			b.WriteByte(',')
		}
		b.WriteString(pair.name)
		b.WriteString(`="`)
		b.WriteString(escapeLabelValue(pair.value))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

// formatFloat 对齐 Rust `f64::to_string()`：不用指数，最短往返表示。
func formatFloat(value float64) string {
	return strconv.FormatFloat(value, 'f', -1, 64)
}

func (c *counter) emit(b *strings.Builder) {
	header(b, c.name, c.help, "counter")
	b.WriteString(c.name)
	b.WriteString("_total ")
	b.WriteString(strconv.FormatUint(c.value.Load(), 10))
	b.WriteByte('\n')
}

func (g *gauge) emit(b *strings.Builder) {
	header(b, g.name, g.help, "gauge")
	b.WriteString(g.name)
	b.WriteByte(' ')
	b.WriteString(strconv.FormatInt(g.value.Load(), 10))
	b.WriteByte('\n')
}

func (g *floatGauge) emit(b *strings.Builder) {
	header(b, g.name, g.help, "gauge")
	b.WriteString(g.name)
	b.WriteByte(' ')
	b.WriteString(formatFloat(g.load()))
	b.WriteByte('\n')
}

func (f *counterFamily) emit(b *strings.Builder) {
	header(b, f.name, f.help, "counter")
	for _, child := range f.snapshot() {
		b.WriteString(f.name)
		b.WriteString("_total")
		b.WriteString(labelText(child.labels))
		b.WriteByte(' ')
		b.WriteString(strconv.FormatUint(child.value.Load(), 10))
		b.WriteByte('\n')
	}
}

func (f *gaugeFamily) emit(b *strings.Builder) {
	header(b, f.name, f.help, "gauge")
	for _, child := range f.snapshot() {
		b.WriteString(f.name)
		b.WriteString(labelText(child.labels))
		b.WriteByte(' ')
		b.WriteString(strconv.FormatInt(child.value.Load(), 10))
		b.WriteByte('\n')
	}
}

func (h *histogram) emit(b *strings.Builder) {
	header(b, h.name, h.help, "histogram")
	counts, sum, count := h.snapshot()
	for index, bound := range h.buckets {
		b.WriteString(h.name)
		b.WriteString("_bucket")
		b.WriteString(labelText(labels{{name: "le", value: formatFloat(bound)}}))
		b.WriteByte(' ')
		b.WriteString(strconv.FormatUint(counts[index], 10))
		b.WriteByte('\n')
	}
	// 对齐 `prometheus-client` 的桶向量：末尾固定带 `le="+Inf"`（累计到总计数）。
	b.WriteString(h.name)
	b.WriteString("_bucket")
	b.WriteString(labelText(labels{{name: "le", value: "+Inf"}}))
	b.WriteByte(' ')
	b.WriteString(strconv.FormatUint(count, 10))
	b.WriteByte('\n')
	b.WriteString(h.name)
	b.WriteString("_sum ")
	b.WriteString(formatFloat(sum))
	b.WriteByte('\n')
	b.WriteString(h.name)
	b.WriteString("_count ")
	b.WriteString(strconv.FormatUint(count, 10))
	b.WriteByte('\n')
}

func (f *histFamily) emit(b *strings.Builder) {
	header(b, f.name, f.help, "histogram")
	for _, child := range f.snapshot() {
		counts, sum, count := child.snapshot()
		for index, bound := range f.buckets {
			pairs := make(labels, 0, len(child.labels)+1)
			pairs = append(pairs, label{name: "le", value: formatFloat(bound)})
			pairs = append(pairs, child.labels...)
			b.WriteString(f.name)
			b.WriteString("_bucket")
			b.WriteString(labelText(pairs))
			b.WriteByte(' ')
			b.WriteString(strconv.FormatUint(counts[index], 10))
			b.WriteByte('\n')
		}
		// 对齐 `prometheus-client` 的桶向量：末尾固定带 `le="+Inf"`（累计到总计数）。
		pairs := make(labels, 0, len(child.labels)+1)
		pairs = append(pairs, label{name: "le", value: "+Inf"})
		pairs = append(pairs, child.labels...)
		b.WriteString(f.name)
		b.WriteString("_bucket")
		b.WriteString(labelText(pairs))
		b.WriteByte(' ')
		b.WriteString(strconv.FormatUint(count, 10))
		b.WriteByte('\n')
		b.WriteString(f.name)
		b.WriteString("_sum")
		b.WriteString(labelText(child.labels))
		b.WriteByte(' ')
		b.WriteString(formatFloat(sum))
		b.WriteByte('\n')
		b.WriteString(f.name)
		b.WriteString("_count")
		b.WriteString(labelText(child.labels))
		b.WriteByte(' ')
		b.WriteString(strconv.FormatUint(count, 10))
		b.WriteByte('\n')
	}
}

// emit 按上游注册顺序输出全部指标。
func (m *registry) emit(b *strings.Builder) {
	m.openFDs.emit(b)
	m.fdLimit.emit(b)
	m.tasks.emit(b)
	m.residentMemory.emit(b)
	m.uptime.emit(b)
	m.acceptErrors.emit(b)
	m.apiHandshakes.emit(b)
	m.connectionsShed.emit(b)
	m.limited.emit(b)
	m.bridgesAttached.emit(b)
	m.bridgeAttaches.emit(b)
	m.bridgeDetaches.emit(b)
	m.bridgeBackpressure.emit(b)
	m.visitorsOpen.emit(b)
	m.visitorConnections.emit(b)
	m.visitorBytes.emit(b)
	m.visitorDuration.emit(b)
	m.forwardFailures.emit(b)
	m.meshLookups.emit(b)
	m.meshPeers.emit(b)
	m.meshLinks.emit(b)
	m.meshTableBridges.emit(b)
	m.meshPropagation.emit(b)
	m.meshSnapshotBridges.emit(b)
	m.meshSnapshotDuration.emit(b)
	m.dbDuration.emit(b)
	m.dbErrors.emit(b)
	m.dbConnections.emit(b)
	m.acmeAttempts.emit(b)
	m.acmeFailures.emit(b)
	m.acmeDuration.emit(b)
	m.certificateJobs.emit(b)
	m.acmeCooldowns.emit(b)
	m.dnsRecords.emit(b)
	m.certificatesExpiring.emit(b)
}

// --- 采样与渲染 ------------------------------------------------------------------------------------------------

// asInt64 对齐上游 `as_i64`：越界取 `i64::MAX`。
func asInt64(value uint64) int64 {
	if value > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(value)
}

// Render 对齐上游 `render`：先刷新采样 Gauge，再编码全部指标，末尾 `# EOF`。
func Render(sample Sample) string {
	m := get()
	if fds, ok := selvagenet.OpenFDs(); ok {
		m.openFDs.set(asInt64(uint64(fds)))
	}
	if limit, ok := fdLimit(); ok {
		m.fdLimit.set(asInt64(limit))
	}
	m.tasks.set(int64(runtime.NumGoroutine()))
	if resident, ok := residentMemory(); ok {
		m.residentMemory.set(asInt64(resident))
	}
	m.uptime.set(time.Since(m.started).Seconds())
	m.bridgesAttached.set(asInt64(uint64(sample.Bridges)))
	idle := asInt64(uint64(sample.PoolIdle))
	m.dbConnections.set(labels{{name: "state", value: "idle"}}, idle)
	inUse := int64(sample.PoolSize) - idle
	if inUse < 0 {
		inUse = 0
	}
	m.dbConnections.set(labels{{name: "state", value: "in_use"}}, inUse)
	m.certificatesExpiring.set(asInt64(uint64(sample.ExpiringCertificates)))
	var text strings.Builder
	m.emit(&text)
	text.WriteString("# EOF\n")
	return text.String()
}

// --- 打点 ------------------------------------------------------------------------------------------------------

// AcceptError 对齐上游 `accept_error`：`emfile`（描述符耗尽）或 `other`。
func AcceptError(err error) {
	class := "other"
	if exhausted(err) {
		class = "emfile"
	}
	get().acceptErrors.inc(labels{{name: "error", value: class}})
}

// ConnectionShed 对齐上游 `connection_shed`：机器饱和时一次性关掉的公共连接（`handshakes` / `connections`）。
func ConnectionShed(reason string) {
	get().connectionsShed.inc(labels{{name: "reason", value: reason}})
}

// Limited 对齐上游 `limited`：被限流拒掉的 API 请求（`create_rate` / `issuance_rate` / `issuance_backlog`）。
func Limited(limit string) {
	get().limited.inc(labels{{name: "limit", value: limit}})
}

// APIHandshake 对齐上游 `api_handshake`：API 域名的 TLS 握手结果（`ok` / `failed` / `timeout`）。
func APIHandshake(result string) {
	get().apiHandshakes.inc(labels{{name: "result", value: result}})
}

// BridgeAttach 对齐上游 `bridge_attach`：一次 attach 的结果。
func BridgeAttach(result string) {
	get().bridgeAttaches.inc(labels{{name: "result", value: result}})
}

// BridgeDetach 对齐上游 `bridge_detach`：一条已附着的桥接结束的原因。
func BridgeDetach(reason string) {
	get().bridgeDetaches.inc(labels{{name: "reason", value: reason}})
}

// BridgeBackpressure 对齐上游 `bridge_backpressure`：`stall` 或 `reset`。
func BridgeBackpressure(event string) {
	get().bridgeBackpressure.inc(labels{{name: "event", value: event}})
}

// DetachReason 对齐上游 `detach_reason`：由服务端发出的关闭码与客户端是否完成关闭握手决定。
func DetachReason(serverClose *uint16, clean bool) string {
	if serverClose == nil {
		if clean {
			return "client_close"
		}
		return "drop"
	}
	switch *serverClose {
	case 1012:
		return "drain"
	case 1000:
		return "delete"
	case 1001:
		return "idle_retire"
	}
	return "server_close"
}

// Visitor 对齐上游 `visitor`：一条公共连接的结果。
func Visitor(outcome string) {
	get().visitorConnections.inc(labels{{name: "outcome", value: outcome}})
}

// RejectedOutcome 对齐上游 `rejected_outcome`：`service.route` 拒掉一条连接时用的结果名。
func RejectedOutcome(tunnelExists bool, outcome string) string {
	if !tunnelExists {
		return "rejected_unknown_tunnel"
	}
	switch outcome {
	case "certificate_not_ready":
		return "rejected_cert_not_ready"
	case "unknown_route":
		return "rejected_unknown_route"
	case "too_many_connections":
		return "rejected_too_many_connections"
	}
	return "rejected_no_bridge"
}

// HelloOutcome 对齐上游 `hello_outcome`：ClientHello 读不出来时的结果名。
func HelloOutcome(err error) string {
	if err != nil && strings.Contains(err.Error(), "timeout") {
		return "rejected_timeout"
	}
	return "rejected_bad_hello"
}

// VisitorFinished 对齐上游 `visitor_finished`：一条本地桥接承载的访客连接结束。
func VisitorFinished(duration time.Duration, bytesIn uint64, bytesOut uint64) {
	m := get()
	m.visitorDuration.observe(duration.Seconds())
	m.visitorBytes.add(labels{{name: "direction", value: "in"}}, bytesIn)
	m.visitorBytes.add(labels{{name: "direction", value: "out"}}, bytesOut)
}

// VisitorOpen 对齐上游 `visitor_open`：计数一条打开的访客连接，返回的闭包即 guard。
func VisitorOpen() func() {
	open := &get().visitorsOpen
	open.add(1)
	var once sync.Once
	return func() {
		once.Do(func() {
			open.add(-1)
		})
	}
}

// ForwardFailure 对齐上游 `forward_failure`：转发到另一台机器失败的原因。
func ForwardFailure(reason string) {
	get().forwardFailures.inc(labels{{name: "reason", value: reason}})
}

// ForwardErrorReason 对齐上游 `forward_error_reason`：`timeout` / `connect` / `io`。
func ForwardErrorReason(err error) string {
	text := chainText(err)
	if strings.Contains(text, "timed out") || strings.Contains(text, "no answer") {
		return "timeout"
	}
	if refused(err) {
		return "connect"
	}
	return "io"
}

// MeshLookup 对齐上游 `mesh_lookup`：`hit` 或 `miss`。
func MeshLookup(result string) {
	get().meshLookups.inc(labels{{name: "result", value: result}})
}

// SetMeshPeers 对齐上游 `set_mesh_peers`：按状态写入对端数。
func SetMeshPeers(counts []PeerCount) {
	peers := get().meshPeers
	for _, count := range counts {
		peers.set(labels{{name: "state", value: count.State}}, asInt64(uint64(count.Count)))
	}
}

// MeshLink 对齐上游 `mesh_link`：`up` 或 `down`。
func MeshLink(event string) {
	get().meshLinks.inc(labels{{name: "event", value: event}})
}

// SetMeshTable 对齐上游 `set_mesh_table`：`machine` 持有的 bridge 数；`nil` 表示移除该机器。
func SetMeshTable(machine string, bridges *int) {
	table := get().meshTableBridges
	pairs := labels{{name: "machine", value: machine}}
	if bridges == nil {
		table.remove(pairs)
		return
	}
	table.set(pairs, asInt64(uint64(*bridges)))
}

// MeshPropagation 对齐上游 `mesh_propagation`：从对端宣告变更到本机应用的耗时。
func MeshPropagation(kind string, elapsed time.Duration) {
	get().meshPropagation.observe(labels{{name: "kind", value: kind}}, elapsed.Seconds())
}

// MeshSnapshot 对齐上游 `mesh_snapshot`：收到对端快照的 bridge 数与耗时。
func MeshSnapshot(bridges int, elapsed time.Duration) {
	m := get()
	m.meshSnapshotBridges.observe(float64(bridges))
	m.meshSnapshotDuration.observe(elapsed.Seconds())
}

// DBOperation 对齐上游 `db_operation`：一次存储操作的耗时，失败时另记 `db_errors`。
func DBOperation(operation string, elapsed time.Duration, ok bool) {
	m := get()
	m.dbDuration.observe(labels{{name: "operation", value: operation}}, elapsed.Seconds())
	if !ok {
		m.dbErrors.inc(labels{{name: "operation", value: operation}})
	}
}

// AcmeAttempt 对齐上游 `acme_attempt`：一次签发尝试的耗时与结果。
func AcmeAttempt(kind string, outcome string, elapsed time.Duration) {
	m := get()
	pairs := labels{{name: "kind", value: kind}, {name: "outcome", value: outcome}}
	m.acmeAttempts.inc(pairs)
	m.acmeDuration.observe(pairs, elapsed.Seconds())
}

// AcmeFailure 对齐上游 `acme_failure`：一次签发失败的错误分类。
func AcmeFailure(kind string, class string) {
	get().acmeFailures.inc(labels{{name: "kind", value: kind}, {name: "class", value: class}})
}

// DNSRecord 对齐上游 `dns_record`：挑战 TXT 记录的 `created` / `deleted` / `delete_failed` / `swept`。
func DNSRecord(event string) {
	get().dnsRecords.inc(labels{{name: "event", value: event}})
}

// AcmeCooldown 对齐上游 `acme_cooldown`：本机启动的一次 CA 冷却。
func AcmeCooldown() {
	get().acmeCooldowns.inc()
}

// SetCertificateJobs 对齐上游 `set_certificate_jobs`：pending 与最近 24 小时失败的 job 数。
func SetCertificateJobs(pending uint64, failed uint64) {
	jobs := get().certificateJobs
	jobs.set(labels{{name: "status", value: "pending"}}, asInt64(pending))
	jobs.set(labels{{name: "status", value: "failed"}}, asInt64(failed))
}

// --- 错误分类 --------------------------------------------------------------------------------------------------

// rejectedProblems 对齐上游 `REJECTED_PROBLEMS`（15 项，顺序一致）。
var rejectedProblems = []string{
	"rejectedIdentifier",
	"unsupportedIdentifier",
	"badCSR",
	"caa",
	"badSignatureAlgorithm",
	"badPublicKey",
	"externalAccountRequired",
	"accountDoesNotExist",
	"invalidContact",
	"unsupportedContact",
	"malformed",
	"unauthorized",
	"incorrectResponse",
	"connection",
	"dns",
}

// ErrorClass 对齐上游 `error_class`：把签发失败归到固定标签集合。
//
// 与 `retry` 的 `classify` 回答不同的问题：那个决定要不要重试，这个说明出了什么事。
func ErrorClass(err error) string {
	text := chainText(err)
	// DNS 提供方的失败排在通用 HTTP 之前（它的请求也是 HTTP）。
	if strings.Contains(text, "DNS record") ||
		strings.Contains(text, "identical record already exists") ||
		strings.Contains(text, "api.cloudflare.com") ||
		strings.Contains(text, "DNS challenge") {
		return "dns"
	}
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		switch typed := cause.(type) {
		case *retry.Problem:
			return problemClass(typed.Status, typed.Kind)
		case *retry.Transient:
			return MessageClass(typed.Message)
		case *retry.HTTPError:
			if typed.Timeout {
				return "timeout"
			}
			if typed.Status != 0 {
				return statusClass(typed.Status)
			}
			if typed.Decode || typed.Body {
				return "bad_body"
			}
			if typed.Connect || typed.Request {
				return "network"
			}
		}
		if errors.Is(cause, os.ErrDeadlineExceeded) {
			return "timeout"
		}
		if timeout, ok := cause.(interface{ Timeout() bool }); ok && timeout.Timeout() {
			return "timeout"
		}
	}
	return MessageClass(text)
}

// problemClass 对齐上游 `problem_class`：先按 ACME problem 种类，再按状态码。
func problemClass(status uint16, kind string) string {
	if index := strings.LastIndex(kind, ":"); index >= 0 {
		kind = kind[index+1:]
	}
	switch kind {
	case "badNonce":
		return "bad_nonce"
	case "rateLimited":
		return "http_429"
	case "serverInternal":
		return "http_5xx"
	}
	for _, rejected := range rejectedProblems {
		if rejected == kind {
			return "rejected"
		}
	}
	return statusClass(status)
}

// statusClass 对齐上游 `status_class`。
func statusClass(status uint16) string {
	switch {
	case status == 429:
		return "http_429"
	case status >= 500 && status <= 599:
		return "http_5xx"
	case status == 408:
		return "timeout"
	}
	return "other"
}

// MessageClass 对齐上游 `message_class`：按文案子串归类（顺序即优先级）。
func MessageClass(text string) string {
	switch {
	case strings.Contains(text, "DNS record"),
		strings.Contains(text, "identical record already exists"):
		return "dns"
	case strings.Contains(text, "no nonce"):
		return "nonce"
	case strings.Contains(text, "badNonce"):
		return "bad_nonce"
	case strings.Contains(text, "authorization ended in pending"),
		strings.Contains(text, "order ended in"):
		return "authz_pending"
	case strings.Contains(text, "timed out"),
		strings.Contains(text, "timeout"):
		return "timeout"
	case strings.Contains(text, "error decoding response body"),
		strings.Contains(text, "could not be read"),
		strings.Contains(text, "expected value at line"):
		return "bad_body"
	case strings.Contains(text, "rateLimited"),
		strings.Contains(text, "| HTTP 429"),
		strings.Contains(text, "(429 "):
		return "http_429"
	case strings.Contains(text, "status server error"),
		strings.Contains(text, "| HTTP 5"):
		return "http_5xx"
	case strings.Contains(text, "acme:error:"):
		return "rejected"
	case strings.Contains(text, "error sending request"),
		strings.Contains(text, "connection closed"),
		strings.Contains(text, "connection reset"):
		return "network"
	}
	return "other"
}

// chainText 对齐上游 `Display` 链拼接：各层文案以 `": "` 连接。
func chainText(err error) string {
	var parts []string
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		parts = append(parts, cause.Error())
	}
	return strings.Join(parts, ": ")
}
