package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
)

var _ Store = (*Postgres)(nil)

// Postgres is the PostgreSQL storage implementation satisfying Store.
type Postgres struct {
	gorm   *gorm.DB
	sql    *sql.DB
	opts   Options
	maxCon int
	// reads merges individual reads during attach.
	reads readBatcher
	now   func() uint64
	logf  func(ctx context.Context, level slog.Level, msg string, args ...any)
	// onOperation is an injected metrics hook.
	onOperation func(operation string, elapsed time.Duration, ok bool)
	closed      chan struct{}
	closeOnce   sync.Once
	warmOnce    sync.Once
}

// Option configures Connect, for injecting a clock, logger, and metrics hook (used by tests and wiring).
type Option func(*Postgres)

// WithClock injects a millisecond clock; the system clock is the default.
func WithClock(now func() uint64) Option {
	return func(s *Postgres) { s.now = now }
}

// WithLogger injects a logging function; slog.Default is the default.
func WithLogger(logf func(ctx context.Context, level slog.Level, msg string, args ...any)) Option {
	return func(s *Postgres) { s.logf = logf }
}

// WithOperationHook injects a storage operation metrics hook.
func WithOperationHook(hook func(operation string, elapsed time.Duration, ok bool)) Option {
	return func(s *Postgres) { s.onOperation = hook }
}

// openGorm opens the pgx pool behind gorm with a bounded release check. Every
// connection reused from the pool is pinged within ReleaseTimeout; a connection
// that stopped answering returns driver.ErrBadConn, so database/sql drops it and
// the next acquisition opens a fresh one instead of holding the slot forever.
func openGorm(dsn string, logf func(context.Context, slog.Level, string, ...any)) (*gorm.DB, error) {
	if logf == nil {
		logf = func(ctx context.Context, level slog.Level, msg string, args ...any) {
			slog.Default().Log(ctx, level, msg, args...)
		}
	}
	return gorm.Open(postgres.New(postgres.Config{
		DSN: dsn,
		OptionOpenDB: []stdlib.OptionOpenDB{
			// The release check below always pings, so the driver's idle-only
			// ping would only duplicate the round trip.
			stdlib.OptionShouldPing(func(context.Context, stdlib.ShouldPingParams) bool { return false }),
			stdlib.OptionResetSession(func(ctx context.Context, conn *pgx.Conn) error {
				pingCtx, cancel := context.WithTimeout(ctx, ReleaseTimeout)
				defer cancel()
				if err := conn.Ping(pingCtx); err != nil {
					logf(ctx, slog.LevelWarn, "replaced a database connection that stopped answering", "error", err)
					return driver.ErrBadConn
				}
				return nil
			}),
		},
	}), &gorm.Config{
		Logger:               logger.Discard,
		DisableAutomaticPing: true,
	})
}

// Connect returns a lazily connected pool; an unavailable database at startup only delays connection.
func Connect(url string, maxConnections uint32, options ...Option) (*Postgres, error) {
	opts, err := ConnectOptions(url)
	if err != nil {
		return nil, err
	}
	if maxConnections == 0 {
		maxConnections = 1
	}
	minConnections := MinConnections
	if int(maxConnections) < minConnections {
		minConnections = int(maxConnections)
	}
	s := &Postgres{
		opts:   opts,
		maxCon: int(maxConnections),
		now:    clock.NewSystem().NowMS,
		logf: func(ctx context.Context, level slog.Level, msg string, args ...any) {
			slog.Default().Log(ctx, level, msg, args...)
		},
		closed: make(chan struct{}),
	}
	for _, option := range options {
		option(s)
	}
	handle, err := openGorm(opts.DSN, s.logf)
	if err != nil {
		return nil, storageError(err)
	}
	sqlDB, err := handle.DB()
	if err != nil {
		return nil, storageError(err)
	}
	sqlDB.SetMaxOpenConns(int(maxConnections))
	sqlDB.SetMaxIdleConns(minConnections)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(60 * time.Second)
	s.gorm = handle
	s.sql = sqlDB
	return s, nil
}

// Open connects and migrates immediately, failing when the database is unavailable (used by CLI import / export).
func Open(ctx context.Context, url string, options ...Option) (*Postgres, error) {
	s, err := Connect(url, 2, options...)
	if err != nil {
		return nil, err
	}
	if err := s.Migrate(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// WaitReady connects and migrates using a dedicated connection (not the pool, with ConnectTimeout), retrying with backoff
// until the database is available, then fills idle connections in the background. An incompatible schema fails immediately;
// exceeding limit also fails (a nil limit waits forever).
func (s *Postgres) WaitReady(ctx context.Context, limit *time.Duration) error {
	started := time.Now()
	delay := 500 * time.Millisecond
	for {
		err := s.ready(ctx)
		if err == nil {
			s.keepWarm()
			return nil
		}
		var newer *NewerSchemaError
		if errors.As(err, &newer) {
			return err
		}
		waited := time.Since(started)
		var sleep time.Duration
		if limit != nil {
			if waited >= *limit {
				return fmt.Errorf("%w: the database was unreachable for %ds at startup", err, int(waited.Seconds()))
			}
			sleep = minDuration(delay, *limit-waited)
		} else {
			sleep = delay
		}
		s.logf(ctx, slog.LevelWarn, "the database is not ready", "error", err, "retry_in", sleep)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(sleep):
		}
		delay = minDuration(delay*2, 15*time.Second)
	}
}

// ready connects once and migrates; on failure it logs host resolution and TCP connection diagnostics.
func (s *Postgres) ready(ctx context.Context) error {
	started := time.Now()
	connectCtx, cancel := context.WithTimeout(ctx, ConnectTimeout)
	defer cancel()
	handle, err := openGorm(s.opts.DSN, s.logf)
	if err != nil {
		return storageError(err)
	}
	sqlDB, err := handle.DB()
	if err != nil {
		return storageError(err)
	}
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	pingErr := sqlDB.PingContext(connectCtx)
	connectMS := time.Since(started).Milliseconds()
	if pingErr != nil {
		s.logf(ctx, slog.LevelWarn, "connecting to the database failed",
			"error", storageError(pingErr), "connect_ms", connectMS)
		s.probe(ctx)
		closeWithin(sqlDB)
		return storageError(pingErr)
	}
	s.logf(ctx, slog.LevelInfo, "connected to the database", "connect_ms", connectMS)
	probeStore := &Postgres{gorm: handle, now: s.now, logf: s.logf, onOperation: s.onOperation, closed: s.closed}
	_, migrateErr := timed(ctx, probeStore, "migrate", func(ctx context.Context) (struct{}, error) {
		return struct{}{}, migrate(ctx, probeStore)
	})
	closeWithin(sqlDB)
	return migrateErr
}

// closeWithin closes a temporary connection pool within 1 second.
func closeWithin(db *sql.DB) {
	done := make(chan struct{})
	go func() {
		_ = db.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

// probe logs database host resolution and TCP connect timings for each address, to distinguish slow resolution, unreachable addresses, and slow handshakes.
func (s *Postgres) probe(ctx context.Context) {
	if s.opts.Socket != "" {
		return
	}
	started := time.Now()
	resolveCtx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	var addresses []string
	resolved, err := net.DefaultResolver.LookupHost(resolveCtx, s.opts.Host)
	resolveMS := time.Since(started).Milliseconds()
	if err != nil {
		s.logf(ctx, slog.LevelWarn, "database probe: resolving failed",
			"host", s.opts.Host, "resolve_ms", resolveMS, "error", err)
		return
	}
	addresses = resolved
	s.logf(ctx, slog.LevelInfo, "database probe: resolved",
		"host", s.opts.Host, "resolve_ms", resolveMS, "addresses", addresses)
	for _, address := range addresses {
		started := time.Now()
		dialCtx, cancel := context.WithTimeout(ctx, ProbeTimeout)
		dialer := net.Dialer{}
		conn, dialErr := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(address, fmt.Sprint(s.opts.Port)))
		cancel()
		outcome := "ok"
		if dialErr != nil {
			outcome = dialErr.Error()
		} else {
			_ = conn.Close()
		}
		s.logf(ctx, slog.LevelInfo, "database probe: TCP connect",
			"address", address, "connect_ms", time.Since(started).Milliseconds(), "outcome", outcome)
	}
}

// keepWarm opens the pool's idle connections immediately and tops them up every WarmInterval.
func (s *Postgres) keepWarm() {
	s.warmOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(WarmInterval)
			defer ticker.Stop()
			for {
				s.warm(context.Background())
				select {
				case <-s.closed:
					return
				case <-ticker.C:
				}
			}
		}()
	})
}

// warm fills the pool's idle connections to MinConnections (not above max_connections), returning each connection immediately after use.
func (s *Postgres) warm(ctx context.Context) {
	target := MinConnections
	if s.maxCon < target {
		target = s.maxCon
	}
	missing := target - s.sql.Stats().OpenConnections
	if missing <= 0 {
		return
	}
	started := time.Now()
	var wait sync.WaitGroup
	var lock sync.Mutex
	opened := 0
	var firstErr error
	for index := 0; index < missing; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			conn, err := s.sql.Conn(ctx)
			if err != nil {
				lock.Lock()
				if firstErr == nil {
					firstErr = err
				}
				lock.Unlock()
				return
			}
			_ = conn.Close()
			lock.Lock()
			opened++
			lock.Unlock()
		}()
	}
	wait.Wait()
	elapsedMS := time.Since(started).Milliseconds()
	if firstErr != nil {
		s.logf(ctx, slog.LevelWarn, "opening idle database connections failed",
			"opened", opened, "missing", missing, "elapsed_ms", elapsedMS, "error", firstErr)
		return
	}
	s.logf(ctx, slog.LevelInfo, "opened idle database connections",
		"opened", opened, "elapsed_ms", elapsedMS)
}

// Migrate creates tables when the database has not reached this version and is safe to run concurrently on several servers.
func (s *Postgres) Migrate(ctx context.Context) error {
	_, err := timed(ctx, s, "migrate", func(ctx context.Context) (struct{}, error) {
		return struct{}{}, migrate(ctx, s)
	})
	return err
}

// PoolConnections returns the number of open and idle connections in the pool.
func (s *Postgres) PoolConnections() (uint32, int) {
	stats := s.sql.Stats()
	return uint32(stats.OpenConnections), stats.Idle
}

// Close closes the connection pool.
func (s *Postgres) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return s.sql.Close()
}

// minDuration returns the smaller of two durations.
func minDuration(left, right time.Duration) time.Duration {
	if left < right {
		return left
	}
	return right
}
