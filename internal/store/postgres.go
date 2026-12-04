package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
)

var _ Store = (*Postgres)(nil)

// Postgres 是 PostgreSQL 上的存储实现，满足 Store 接口（ADR-004 第 6 条）。
type Postgres struct {
	gorm   *gorm.DB
	sql    *sql.DB
	opts   Options
	maxCon int
	// reads 合并 attach 时的单条读，对齐上游 Store::reads。
	reads readBatcher
	now   func() uint64
	logf  func(ctx context.Context, level slog.Level, msg string, args ...any)
	// onOperation 是注入的指标钩子，对齐上游 metrics::db_operation。
	onOperation func(operation string, elapsed time.Duration, ok bool)
	closed      chan struct{}
	closeOnce   sync.Once
	warmOnce    sync.Once
}

// Option 是 Connect 的可选项，用于注入时钟、日志与指标钩子（测试与上层装配用）。
type Option func(*Postgres)

// WithClock 注入毫秒时钟，默认系统时钟。
func WithClock(now func() uint64) Option {
	return func(s *Postgres) { s.now = now }
}

// WithLogger 注入日志函数，默认 slog.Default。
func WithLogger(logf func(ctx context.Context, level slog.Level, msg string, args ...any)) Option {
	return func(s *Postgres) { s.logf = logf }
}

// WithOperationHook 注入存储操作指标钩子。
func WithOperationHook(hook func(operation string, elapsed time.Duration, ok bool)) Option {
	return func(s *Postgres) { s.onOperation = hook }
}

// Connect 返回一个按需连接（惰性）的池，数据库在启动时不可用只会推迟连接，对齐上游 connect。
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
	handle, err := gorm.Open(postgres.Open(opts.DSN), &gorm.Config{
		Logger:               logger.Discard,
		DisableAutomaticPing: true,
	})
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
	s := &Postgres{
		gorm:   handle,
		sql:    sqlDB,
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
	return s, nil
}

// Open 连接并迁移，数据库不可用即报错（CLI 的 import / export 用），对齐上游 open。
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

// WaitReady 用一个独立连接（不走池，超时为 ConnectTimeout）连接并迁移，失败则退避重试，
// 直到数据库可用，随后在后台补齐空闲连接。schema 不兼容立即报错；
// 超过 limit 仍不可用也报错（limit 为 nil 时一直等），对齐上游 wait_ready。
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

// ready 连接一次并迁移，失败时打印主机解析与 TCP 连接诊断，对齐上游 ready。
func (s *Postgres) ready(ctx context.Context) error {
	started := time.Now()
	connectCtx, cancel := context.WithTimeout(ctx, ConnectTimeout)
	defer cancel()
	handle, err := gorm.Open(postgres.Open(s.opts.DSN), &gorm.Config{
		Logger:               logger.Discard,
		DisableAutomaticPing: true,
	})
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

// closeWithin 在 1 秒内关闭临时连接池，对齐上游 connection.close() 的超时。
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

// probe 打印解析数据库主机与各地址 TCP 连接耗时，用于区分慢解析、不可达地址与慢握手，对齐上游 probe。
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

// keepWarm 立刻打开池的空闲连接，并每 WarmInterval 补齐，对齐上游 keep_warm。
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

// warm 把池的空闲连接补齐到 MinConnections（不超过 max_connections），每个连接用完立即归还。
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

// Migrate 在数据库尚未达到本版本时建表，多台服务器并发执行安全，对齐上游 migrate。
func (s *Postgres) Migrate(ctx context.Context) error {
	_, err := timed(ctx, s, "migrate", func(ctx context.Context) (struct{}, error) {
		return struct{}{}, migrate(ctx, s)
	})
	return err
}

// PoolConnections 返回池中已打开的连接数与空闲连接数，对齐上游 pool_connections。
func (s *Postgres) PoolConnections() (uint32, int) {
	stats := s.sql.Stats()
	return uint32(stats.OpenConnections), stats.Idle
}

// Close 关闭连接池，对齐上游 close。
func (s *Postgres) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return s.sql.Close()
}

// minDuration 返回两者中较小的时长。
func minDuration(left, right time.Duration) time.Duration {
	if left < right {
		return left
	}
	return right
}
