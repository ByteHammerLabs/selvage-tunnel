// Persists tunnel records, certificate jobs, server certificates, meta, and rate limits.
//
// Boundary: this package only persists; it does not orchestrate issuance (internal/jobs),
// handle HTTP (internal/api), or implement mesh. Store is an interface, and gorm types
// only appear inside adapters.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/limits"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// SchemaVersion is the schema version written by this server.
// A database with a newer version refuses to start, so tables that the previous version
// does not depend on can be added or removed without a version bump.
const SchemaVersion int64 = 2

// Timeouts and connection pool settings.
const (
	QueryTimeout   = 10 * time.Second
	CountsTimeout  = 60 * time.Second
	ConnectTimeout = 20 * time.Second
	// ReleaseTimeout bounds the health check before a pooled connection is reused;
	// a connection that stops answering is discarded instead of holding its slot.
	ReleaseTimeout = 5 * time.Second
	ProbeTimeout   = 5 * time.Second
	WarmInterval   = 10 * time.Second
	MinConnections = 8
)

// LeaseMS is the duration of a job lease (2 minutes); the runner renews it while running.
const LeaseMS uint64 = 2 * 60 * 1000

// Limits for one batch read and for batches in flight.
const (
	ReadBatch   = 200
	ReadBatches = 8
)

// maxIdentifier is the maximum identifier length (191 bytes), enforced before writes.
const maxIdentifier = 191

// ErrConflict means a tunnel record was imported or changed by another server after it was read.
var ErrConflict = errors.New("the tunnel changed concurrently; try again")

// ErrLeaseLost means another worker took over the certificate job lease; the old worker must not write a result.
var ErrLeaseLost = errors.New("the certificate job lease was lost")

// NewerSchemaError means the database was migrated by a newer server.
type NewerSchemaError struct {
	Version int64
}

func (e *NewerSchemaError) Error() string {
	return fmt.Sprintf("database schema %d is newer than this server (%d)", e.Version, SchemaVersion)
}

// Loaded is a record and the revision it was read at.
type Loaded struct {
	Record   record.StoredTunnel
	Revision uint64
}

// AttachSnapshot is the data needed for one attach read: the record and the renewal alarm.
type AttachSnapshot struct {
	Loaded Loaded
	Alarm  *uint64
}

// JobKind is the kind of certificate job; its JSON shape is lowercase.
type JobKind uint8

const (
	// JobIssue is the first certificate for a CSR.
	JobIssue JobKind = iota
	// JobRenew is a renewal in parallel with the current certificate.
	JobRenew
	// JobServer is the server's own certificate for the API domain.
	JobServer
)

// String returns the lowercase value used in the database and JSON.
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

// MarshalJSON serializes the lowercase string form.
func (k JobKind) MarshalJSON() ([]byte, error) {
	return json.Marshal(k.String())
}

// UnmarshalJSON decodes the lowercase string form; unknown values are treated as issue.
func (k *JobKind) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*k = parseJobKind(value)
	return nil
}

// parseJobKind converts a stored string back to a JobKind; unknown values are treated as issue.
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

// Job is a certificate task waiting to be issued.
type Job struct {
	CertificateID string
	TunnelID      *string
	Kind          JobKind
	Identifiers   []string
	CSR           string
	Attempts      uint32
	CreatedAt     uint64
}

// FailedJob is a failed (or still retrying) job, used to requeue transient failures.
type FailedJob struct {
	CertificateID string
	TunnelID      *string
	Status        string
	LastError     string
	CreatedAt     uint64
	UpdatedAt     uint64
}

// ServerCertificate is the server's own certificate material.
type ServerCertificate struct {
	PrivateKey  string
	CSR         string
	Certificate *string
	Chain       *string
	Expiry      *string
}

// ImportOutcome is the result of importing one record.
type ImportOutcome uint8

const (
	// ImportInserted means the database did not have the record.
	ImportInserted ImportOutcome = iota
	// ImportUpdated means the record was overwritten by the import.
	ImportUpdated
	// ImportUnchanged means the record is identical to the last import.
	ImportUnchanged
	// ImportKeptLocal means the record was changed on this server, so the local copy is newer.
	ImportKeptLocal
)

// String returns a readable import result name for logs and test assertions.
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

// ExportRow is one record in an export page and its renewal alarm.
type ExportRow struct {
	ID     string
	Record record.StoredTunnel
	Alarm  *uint64
}

// ScheduleEntry is the earliest time a pending job may be taken by a process, plus its kind.
type ScheduleEntry struct {
	CertificateID string
	ReadyAt       uint64
	Kind          JobKind
}

// Counts holds the six counts returned by counts().
type Counts struct {
	Tunnels           int64 `json:"tunnels"`
	Deleted           int64 `json:"deleted"`
	ImportedUnchanged int64 `json:"imported_unchanged"`
	Alarms            int64 `json:"alarms"`
	JobsPending       int64 `json:"jobs_pending"`
	JobsFailed        int64 `json:"jobs_failed"`
}

// Store is the persistence interface: all storage operations for tunnel records, certificate jobs,
// server certificates, meta, and rate limits. The interface exposes only standard library,
// internal/record, internal/limits, and pkg/protocol types, never a database driver type.
type Store interface {
	Migrate(ctx context.Context) error
	WaitReady(ctx context.Context, limit *time.Duration) error
	PoolConnections() (open uint32, idle int)
	Close() error

	Tunnel(ctx context.Context, id string) (*Loaded, error)
	TunnelWithAlarm(ctx context.Context, id string) (*AttachSnapshot, error)
	AttachSnapshot(ctx context.Context, id string, limit time.Duration) (*AttachSnapshot, error)
	SaveTunnel(ctx context.Context, tunnel *record.StoredTunnel, revision uint64, now uint64) (uint64, error)
	SaveTunnelOwned(ctx context.Context, tunnel *record.StoredTunnel, revision uint64, now uint64, certificateID string, owner string) (uint64, error)
	SaveTunnelWithAlarm(ctx context.Context, tunnel *record.StoredTunnel, revision uint64, now uint64, alarm *uint64, certificateID string, owner string) (uint64, error)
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

// Options is a parsed DATABASE_URL: the connection string and host details used for diagnostics.
type Options struct {
	// DSN is the connection string passed to pgx (normalized according to the TLS rules).
	DSN string
	// Host and Port are used to probe diagnostics after a startup failure.
	Host string
	Port uint16
	// Socket is non-empty when using a Unix socket.
	Socket string
	// TLSMode is the normalized sslmode.
	TLSMode string
	// Local means a loopback or socket connection, which may skip TLS.
	Local bool
}

// mysqlTLSModes maps alternate ssl-mode spellings to PostgreSQL sslmode.
var mysqlTLSModes = map[string]string{
	"disabled":        "disable",
	"preferred":       "prefer",
	"required":        "require",
	"verify_ca":       "verify-ca",
	"verify_identity": "verify-full",
	"verify-ca":       "verify-ca",
	"verify-identity": "verify-full",
}

// absoluteSocketHost reports whether pgx will treat value as a Unix socket path.
// pgx only recognizes absolute filesystem paths; "@name" is a TCP host.
func absoluteSocketHost(value string) bool {
	if strings.HasPrefix(value, "/") {
		return true
	}
	return runtime.GOOS == "windows" && filepath.IsAbs(value)
}

// ConnectOptions parses DATABASE_URL and enforces TLS: a remote database must use
// sslmode require / verify-ca / verify-full (verify-full when unset); only a loopback
// host or socket may skip TLS. A private-network IP literal (RFC1918 / IPv6 ULA /
// link-local) may additionally set sslmode=disable for a self-hosted internal database;
// host names and public addresses are never allowed in plaintext.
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
	hostValues := query["host"]
	if len(hostValues) > 1 {
		return Options{}, errors.New("DATABASE_URL must not repeat host=")
	}
	socket := ""
	if len(hostValues) == 1 {
		socket = hostValues[0]
	}
	socketLocal := socket != ""
	if socket != "" {
		for _, value := range strings.Split(socket, ",") {
			host := strings.TrimSpace(value)
			if host == "" || !absoluteSocketHost(host) {
				return Options{}, errors.New("DATABASE_URL host= must contain only absolute Unix socket paths")
			}
		}
	}
	host := parsed.Hostname()
	local := socketLocal || strings.EqualFold(host, "localhost") || isLoopback(host)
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

// isLoopback reports whether the host is a loopback address.
func isLoopback(host string) bool {
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

// isPrivateHost reports whether the host is a private-network IP literal: RFC1918, IPv6 ULA (fc00::/7), and link-local.
// Only IP literals qualify; host names never get the plaintext exemption, so DNS results are not treated as a trust signal.
func isPrivateHost(host string) bool {
	address := net.ParseIP(host)
	if address == nil {
		return false
	}
	return address.IsPrivate() || address.IsLinkLocalUnicast()
}

// literal renders value as an SQL literal that needs no escaping, but only when it consists of characters generated and validated by this server.
// Statements using literals run as plain-text queries and cost one round trip on any connection; other values are still bound as parameters.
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

// isPlainByte reports whether a byte is an ASCII letter or digit.
func isPlainByte(character byte) bool {
	return character >= 'a' && character <= 'z' ||
		character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9'
}

// validateIdentifier checks an identifier's length before writing.
func validateIdentifier(field, value string) error {
	if len(value) > maxIdentifier {
		return fmt.Errorf("%s exceeds %d bytes: %w", field, maxIdentifier, ErrTooLong)
	}
	return nil
}

// ErrTooLong means an identifier exceeds the 191-byte limit.
var ErrTooLong = errors.New("identifier too long")

// recordFlags derives query flags from a record: deleted and issuing, returned as 0/1 for smallint columns.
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

// flag converts a boolean flag to the 0/1 integer stored in the database.
func flag(value bool) int16 {
	if value {
		return 1
	}
	return 0
}

// storageError wraps a driver error as storage unavailable.
func storageError(err error) error {
	if err == nil {
		return nil
	}
	return &Unavailable{detail: err}
}

// Unavailable is a storage-unavailable error.
// Error includes the underlying cause for logs, while APIMessage returns only the outermost
// text for API responses.
type Unavailable struct {
	detail error
}

func (e *Unavailable) Error() string {
	return "storage unavailable: " + e.detail.Error()
}

func (e *Unavailable) Unwrap() error {
	return e.detail
}

// APIMessage returns the message used in an HTTP 503 response body.
func (e *Unavailable) APIMessage() string {
	return "storage unavailable"
}

// sqlState returns the PostgreSQL SQLSTATE, or an empty string when the driver does not expose it.
func sqlState(err error) string {
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		return state.SQLState()
	}
	return ""
}

// isRetryable reports whether an error is a retryable unique conflict, lock timeout, or deadlock.
func isRetryable(err error) bool {
	switch sqlState(err) {
	case "23505", "55P03", "40P01":
		return true
	default:
		return false
	}
}

// isDuplicate reports whether an error is a unique constraint conflict.
func isDuplicate(err error) bool {
	return sqlState(err) == "23505"
}

// timed runs one storage operation with QueryTimeout and records its duration and outcome.
func timed[T any](ctx context.Context, s *Postgres, operation string, fn func(context.Context) (T, error)) (T, error) {
	return timedWithin(ctx, s, operation, QueryTimeout, fn)
}

// timedWithin is timed with a custom limit, used for operations a client waits on (such as attach).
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
