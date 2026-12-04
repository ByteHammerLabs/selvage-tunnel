// 负责 tunnel 记录、证书 job、服务端证书、meta 与限流的持久化。
//
// 边界：本包只做持久化，不含签发编排（internal/jobs）、HTTP 处理（internal/api）与 mesh。
// Store 是接口，gorm 类型只出现在 adapter 内部（ADR-004 第 6 条）。
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/limits"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// SchemaVersion 是本服务器写入的 schema 版本，对齐上游 SCHEMA_VERSION。
// 数据库版本更高时拒绝启动，因此「上一版本服务器不依赖」的表可在不加版本的情况下增删。
const SchemaVersion int64 = 2

// 超时与连接池参数，对齐上游同名常量。
const (
	QueryTimeout   = 10 * time.Second
	CountsTimeout  = 60 * time.Second
	ConnectTimeout = 20 * time.Second
	ProbeTimeout   = 5 * time.Second
	WarmInterval   = 10 * time.Second
	MinConnections = 8
)

// LeaseMS 是一个 job 租约的时长（2 分钟），runner 在运行期间续租。
const LeaseMS uint64 = 2 * 60 * 1000

// 单次批量读的上限与同时在途的批数。
const (
	ReadBatch   = 200
	ReadBatches = 8
)

// maxIdentifier 是标识符长度上限，沿用上游 VARCHAR(191)（MySQL 索引字节限制），在写入前校验。
const maxIdentifier = 191

// ErrConflict 表示 tunnel 记录在读取后被导入或另一台服务器改过。
var ErrConflict = errors.New("the tunnel changed concurrently; try again")

// NewerSchemaError 表示数据库已被更新的服务器迁移过，对齐上游 NewerSchema。
type NewerSchemaError struct {
	Version int64
}

func (e *NewerSchemaError) Error() string {
	return fmt.Sprintf("database schema %d is newer than this server (%d)", e.Version, SchemaVersion)
}

// Loaded 是一条记录与读取时的 revision。
type Loaded struct {
	Record   record.StoredTunnel
	Revision uint64
}

// AttachSnapshot 是一次读到的 attach 所需数据：记录与续期 alarm。
type AttachSnapshot struct {
	Loaded Loaded
	Alarm  *uint64
}

// JobKind 是证书 job 的种类，JSON 形状与上游 serde 的 lowercase 一致。
type JobKind uint8

const (
	// JobIssue 是某个 CSR 的首张证书。
	JobIssue JobKind = iota
	// JobRenew 是与当前证书并行的续期。
	JobRenew
	// JobServer 是 API 域名的服务器自身证书。
	JobServer
)

// String 返回数据库与 JSON 中的小写取值。
func (k JobKind) String() string {
	switch k {
	case JobRenew:
		return "renew"
	case JobServer:
		return "server"
	default:
		return "issue"
	}
}

// MarshalJSON 对齐上游 serde 的 lowercase 序列化。
func (k JobKind) MarshalJSON() ([]byte, error) {
	return json.Marshal(k.String())
}

// UnmarshalJSON 对齐上游 serde 的反序列化；未知取值按 issue 处理。
func (k *JobKind) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*k = parseJobKind(value)
	return nil
}

// parseJobKind 把数据库里的字符串还原为 JobKind，未知取值按 issue 处理（对齐上游）。
func parseJobKind(value string) JobKind {
	switch value {
	case "renew":
		return JobRenew
	case "server":
		return JobServer
	default:
		return JobIssue
	}
}

// Job 是一个待签发的证书任务。
type Job struct {
	CertificateID string
	TunnelID      *string
	Kind          JobKind
	Identifiers   []string
	CSR           string
	Attempts      uint32
	CreatedAt     uint64
}

// FailedJob 是失败（或仍在重试）的 job，用于把瞬时失败者重新排队。
type FailedJob struct {
	CertificateID string
	TunnelID      *string
	Status        string
	LastError     string
	CreatedAt     uint64
	UpdatedAt     uint64
}

// ServerCertificate 是服务器自身的证书材料。
type ServerCertificate struct {
	PrivateKey  string
	CSR         string
	Certificate *string
	Chain       *string
	Expiry      *string
}

// ImportOutcome 是导入一条记录的结果。
type ImportOutcome uint8

const (
	// ImportInserted 表示数据库原本没有这条记录。
	ImportInserted ImportOutcome = iota
	// ImportUpdated 表示记录被导入覆盖。
	ImportUpdated
	// ImportUnchanged 表示记录与上次导入完全一致。
	ImportUnchanged
	// ImportKeptLocal 表示记录在本服务器上已被改过，本地是更新的副本。
	ImportKeptLocal
)

// String 返回导入结果的可读名，便于日志与测试断言。
func (o ImportOutcome) String() string {
	switch o {
	case ImportUpdated:
		return "updated"
	case ImportUnchanged:
		return "unchanged"
	case ImportKeptLocal:
		return "kept-local"
	default:
		return "inserted"
	}
}

// ExportRow 是导出一页中的一条记录及其续期 alarm。
type ExportRow struct {
	ID     string
	Record record.StoredTunnel
	Alarm  *uint64
}

// ScheduleEntry 是一个 pending job 最早可被某进程取走的时间与种类。
type ScheduleEntry struct {
	CertificateID string
	ReadyAt       uint64
	Kind          JobKind
}

// Counts 是 counts() 的六个计数，字段序与上游插入序一致，序列化后的 JSON 键序相同。
type Counts struct {
	Tunnels           int64 `json:"tunnels"`
	Deleted           int64 `json:"deleted"`
	ImportedUnchanged int64 `json:"imported_unchanged"`
	Alarms            int64 `json:"alarms"`
	JobsPending       int64 `json:"jobs_pending"`
	JobsFailed        int64 `json:"jobs_failed"`
}

// Store 是上游 impl Store 的 Go 接口：tunnel 记录、证书 job、服务端证书、meta 与限流的全部存储操作。
// 接口只出现标准库、internal/record、internal/limits 与 pkg/protocol 类型，不暴露任何数据库驱动类型。
type Store interface {
	Migrate(ctx context.Context) error
	WaitReady(ctx context.Context, limit *time.Duration) error
	PoolConnections() (open uint32, idle int)
	Close() error

	Tunnel(ctx context.Context, id string) (*Loaded, error)
	TunnelWithAlarm(ctx context.Context, id string) (*AttachSnapshot, error)
	AttachSnapshot(ctx context.Context, id string, limit time.Duration) (*AttachSnapshot, error)
	SaveTunnel(ctx context.Context, tunnel *record.StoredTunnel, revision uint64, now uint64) (uint64, error)
	PutTunnel(ctx context.Context, tunnel *record.StoredTunnel, now uint64) error
	Alarm(ctx context.Context, id string) (*uint64, error)
	SetAlarm(ctx context.Context, id string, at *uint64) error
	TakeDueAlarms(ctx context.Context, now uint64) ([]string, error)
	TakeDueAlarmsAndNext(ctx context.Context, now uint64) ([]string, *uint64, error)
	NextAlarm(ctx context.Context) (*uint64, error)
	IssuingTunnels(ctx context.Context) ([]record.StoredTunnel, error)
	ImportTunnel(ctx context.Context, tunnel record.StoredTunnel, alarm *uint64, force bool, now uint64) (ImportOutcome, error)
	ExportPage(ctx context.Context, after *string, limit int) ([]ExportRow, error)
	DeletedTunnels(ctx context.Context, ids []string) ([]string, error)

	AddJob(ctx context.Context, job Job, runAt uint64) (bool, error)
	JobExists(ctx context.Context, certificateID string) (bool, error)
	JobPending(ctx context.Context, certificateID string) (bool, error)
	Counts(ctx context.Context) (Counts, error)
	JobCounts(ctx context.Context, since uint64) (pending uint64, failed uint64, err error)
	LeasedJobIdentifiers(ctx context.Context, now uint64) ([]string, error)
	PendingJobs(ctx context.Context) (uint64, error)
	TakeRate(ctx context.Context, name string, now uint64, rate limits.Rate) (limits.Verdict, error)
	PruneRateLimits(ctx context.Context, now uint64) (uint64, error)
	DueJobIDs(ctx context.Context, owner string, now uint64, limit int) ([]string, error)
	ClaimJob(ctx context.Context, certificateID string, owner string, now uint64) (*Job, error)
	ClaimDueJobs(ctx context.Context, owner string, now uint64, limit int) ([]Job, error)
	ExtendLease(ctx context.Context, certificateID string, owner string, now uint64) (bool, error)
	ReleaseLeases(ctx context.Context, owner string) error
	FinishJob(ctx context.Context, certificateID string, owner string, status string, lastError *string, now uint64) (bool, error)
	RetryJob(ctx context.Context, certificateID string, owner string, attempts uint32, runAt uint64, lastError string, now uint64) (bool, error)
	FailedIssueJobs(ctx context.Context, since uint64) ([]FailedJob, error)
	AuthzPendingIssueJobs(ctx context.Context, before uint64, since uint64) ([]FailedJob, error)
	RequeueJobQueuedBefore(ctx context.Context, certificateID string, before uint64, now uint64) (bool, error)
	RequeueFailedJob(ctx context.Context, certificateID string, now uint64) (bool, error)
	JobSchedule(ctx context.Context, owner string, now uint64, limit int) ([]ScheduleEntry, error)

	ServerCertificate(ctx context.Context, name string) (*ServerCertificate, error)
	CreateServerCertificate(ctx context.Context, name string, certificate ServerCertificate, now uint64) (ServerCertificate, error)
	SaveServerCertificate(ctx context.Context, name string, certificate ServerCertificate, now uint64) error
	Meta(ctx context.Context, key string) (*string, error)
	SetMeta(ctx context.Context, key string, value string) error
	SwapMeta(ctx context.Context, key string, expected *string, value string) (bool, error)
}

// Options 是解析后的 DATABASE_URL：连接串与诊断所需的主机信息。
type Options struct {
	// DSN 是交给 pgx 的连接串（已按 TLS 规则规范化）。
	DSN string
	// Host 与 Port 用于启动失败后的诊断探测。
	Host string
	Port uint16
	// Socket 非空表示走 Unix socket。
	Socket string
	// TLSMode 是规范化后的 sslmode。
	TLSMode string
	// Local 表示环回或 socket 连接，可免 TLS。
	Local bool
}

// mysqlTLSModes 把上游 MySQL 的 ssl-mode 拼写映射为 PostgreSQL 的 sslmode。
var mysqlTLSModes = map[string]string{
	"disabled":        "disable",
	"preferred":       "prefer",
	"required":        "require",
	"verify_ca":       "verify-ca",
	"verify_identity": "verify-full",
	"verify-ca":       "verify-ca",
	"verify-identity": "verify-full",
}

// ConnectOptions 解析 DATABASE_URL 并强制 TLS：远程数据库必须使用 sslmode
// require / verify-ca / verify-full（未设置时默认 verify-full）；只有环回主机或 socket 可以免 TLS。
// 私网 IP 字面量（RFC1918 / IPv6 ULA / 链路本地）额外允许显式 sslmode=disable，
// 供自建内网数据库使用（差异 D85）；主机名与公网地址一律不允许明文。
// 对齐上游 connect_options，scheme 由 mysql 改为 postgres。
func ConnectOptions(raw string) (Options, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return Options{}, fmt.Errorf("DATABASE_URL is not a URL: %w", err)
	}
	switch parsed.Scheme {
	case "postgres", "postgresql":
	default:
		return Options{}, errors.New("DATABASE_URL must be a postgres:// URL")
	}
	query := parsed.Query()
	explicit := false
	mode := ""
	if value := query.Get("sslmode"); value != "" {
		explicit, mode = true, strings.ToLower(value)
	} else if value := query.Get("ssl-mode"); value != "" {
		explicit, mode = true, strings.ToLower(value)
	}
	if mapped, ok := mysqlTLSModes[mode]; ok {
		mode = mapped
	}
	socket := query.Get("host")
	host := parsed.Hostname()
	local := socket != "" || strings.EqualFold(host, "localhost") || isLoopback(host)
	if !local {
		if !explicit {
			mode = "verify-full"
		}
		switch mode {
		case "require", "verify-ca", "verify-full":
		case "":
			mode = "verify-full"
		case "disable":
			if !isPrivateHost(host) {
				return Options{}, errors.New(
					"DATABASE_URL must use TLS for a remote database: set sslmode=verify-full (or leave it unset); " +
						"sslmode=disable is only accepted for a private-network IP literal")
			}
		default:
			return Options{}, errors.New(
				"DATABASE_URL must use TLS for a remote database: set sslmode=verify-full (or leave it unset)")
		}
	}
	query.Del("ssl-mode")
	if mode != "" {
		query.Set("sslmode", mode)
	}
	parsed.RawQuery = query.Encode()
	port := uint16(5432)
	if value := parsed.Port(); value != "" {
		parsedPort, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return Options{}, fmt.Errorf("DATABASE_URL port is not a number: %w", err)
		}
		port = uint16(parsedPort)
	}
	return Options{
		DSN:     parsed.String(),
		Host:    strings.Trim(host, "[]"),
		Port:    port,
		Socket:  socket,
		TLSMode: mode,
		Local:   local,
	}, nil
}

// isLoopback 报告主机是否为环回地址。
func isLoopback(host string) bool {
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

// isPrivateHost 报告主机是否为私网 IP 字面量：RFC1918、IPv6 ULA（fc00::/7）与链路本地。
// 只认 IP 字面量，主机名不享受免 TLS 豁免，避免把 DNS 解析结果当作信任依据（差异 D85）。
func isPrivateHost(host string) bool {
	address := net.ParseIP(host)
	if address == nil {
		return false
	}
	return address.IsPrivate() || address.IsLinkLocalUnicast()
}

// literal 把 value 渲染成无需转义的 SQL 字面量，仅当它由本服务器生成并校验的字符组成。
// 用字面量的语句走纯文本查询，在任何连接上都是一次往返；其余值仍按参数绑定。
func literal(value string) (string, bool) {
	if value == "" || len(value) > maxIdentifier {
		return "", false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		if isPlainByte(character) {
			continue
		}
		switch character {
		case '-', '_', '.', '@':
		default:
			return "", false
		}
	}
	return "'" + value + "'", true
}

// isPlainByte 报告字节是否为 ASCII 字母或数字。
func isPlainByte(character byte) bool {
	return character >= 'a' && character <= 'z' ||
		character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9'
}

// validateIdentifier 在写入前校验标识符长度，补偿 PostgreSQL 无 VARCHAR(191) 强制力（差异 D80）。
func validateIdentifier(field, value string) error {
	if len(value) > maxIdentifier {
		return fmt.Errorf("%s exceeds %d bytes: %w", field, maxIdentifier, ErrTooLong)
	}
	return nil
}

// ErrTooLong 表示标识符超出上游 VARCHAR(191) 的长度上限。
var ErrTooLong = errors.New("identifier too long")

// recordFlags 从记录派生查询用标志：已删除与正在签发，返回 0/1 以写入 smallint 列。
func recordFlags(tunnel *record.StoredTunnel) (deleted bool, issuing bool) {
	if tunnel.Renewal != nil {
		issuing = true
	}
	if tunnel.Certificate != nil {
		state := tunnel.Certificate.State.Type
		if state == protocol.CertificateIssuing || state == protocol.CertificateChallenge {
			issuing = true
		}
	}
	deleted = tunnel.IsDeleted()
	return deleted, issuing
}

// flag 把布尔标记转为数据库里的 0/1 整数列值。
func flag(value bool) int16 {
	if value {
		return 1
	}
	return 0
}

// storageError 把驱动错误包装为「存储不可用」，对齐上游 db()。
func storageError(err error) error {
	if err == nil {
		return nil
	}
	return &Unavailable{detail: err}
}

// Unavailable 是「存储不可用」错误，对齐上游 db() 的 anyhow 上下文。
// Error() 带上底层原因供日志使用（对应上游 `{error:#}` 的完整链），
// APIMessage() 只返回最外层文案，对应 anyhow::Error 的 Display。
type Unavailable struct {
	detail error
}

func (e *Unavailable) Error() string {
	return "storage unavailable: " + e.detail.Error()
}

func (e *Unavailable) Unwrap() error {
	return e.detail
}

// APIMessage 返回 HTTP 503 响应体里的 message，对齐上游 unavailable(error)。
func (e *Unavailable) APIMessage() string {
	return "storage unavailable"
}

// sqlState 取 PostgreSQL 的 SQLSTATE；驱动错误未暴露时返回空。
func sqlState(err error) string {
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		return state.SQLState()
	}
	return ""
}

// isRetryable 报告错误是否为可重试的唯一冲突、锁等待超时或死锁，
// 对齐上游 retryable（MySQL 1062 / 1205 / 1213 → SQLSTATE 23505 / 55P03 / 40P01）。
func isRetryable(err error) bool {
	switch sqlState(err) {
	case "23505", "55P03", "40P01":
		return true
	default:
		return false
	}
}

// isDuplicate 报告错误是否为唯一约束冲突（对齐上游 ER_DUP_ENTRY）。
func isDuplicate(err error) bool {
	return sqlState(err) == "23505"
}

// timed 以 QueryTimeout 执行一次存储操作，并记录耗时与成败。
func timed[T any](ctx context.Context, s *Postgres, operation string, fn func(context.Context) (T, error)) (T, error) {
	return timedWithin(ctx, s, operation, QueryTimeout, fn)
}

// timedWithin 是 timed 的限时可调版本，用于客户端等待的操作（如 attach）。
func timedWithin[T any](ctx context.Context, s *Postgres, operation string, limit time.Duration, fn func(context.Context) (T, error)) (T, error) {
	started := time.Now()
	callCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	value, err := fn(callCtx)
	if callCtx.Err() == context.DeadlineExceeded && err != nil {
		var zero T
		if s != nil && s.onOperation != nil {
			s.onOperation(operation, time.Since(started), false)
		}
		return zero, fmt.Errorf("storage timed out: %w", storageError(err))
	}
	if s != nil && s.onOperation != nil {
		s.onOperation(operation, time.Since(started), err == nil)
	}
	return value, err
}
