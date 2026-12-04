package store

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
)

// schemaStatements 是版本 2 的全量建表语句，逐条对齐上游 SCHEMA（MySQL DDL 改写为 PostgreSQL）。
// 每表都有主键，无外键、触发器与存储过程；全部幂等，可在多台服务器上并发执行。
func schemaStatements() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS schema_migrations (
  version bigint NOT NULL PRIMARY KEY,
  applied_at bigint NOT NULL
)`,
		`CREATE TABLE IF NOT EXISTS tunnels (
  id text NOT NULL PRIMARY KEY,
  record text NOT NULL,
  revision bigint NOT NULL,
  deleted smallint NOT NULL DEFAULT 0,
  issuing smallint NOT NULL DEFAULT 0,
  alarm_at bigint,
  updated_at bigint NOT NULL,
  imported_at bigint,
  local_update smallint NOT NULL DEFAULT 1
)`,
		`CREATE INDEX IF NOT EXISTS tunnels_alarm ON tunnels (alarm_at)`,
		`CREATE INDEX IF NOT EXISTS tunnels_issuing ON tunnels (issuing, deleted)`,
		`CREATE TABLE IF NOT EXISTS jobs (
  certificate_id text NOT NULL PRIMARY KEY,
  tunnel_id text,
  kind text NOT NULL,
  identifiers text NOT NULL,
  csr text NOT NULL,
  status text NOT NULL,
  attempts integer NOT NULL DEFAULT 0,
  run_at bigint NOT NULL,
  lease_owner text,
  lease_until bigint,
  last_error text,
  created_at bigint NOT NULL,
  updated_at bigint NOT NULL
)`,
		`CREATE INDEX IF NOT EXISTS jobs_due ON jobs (status, run_at)`,
		`CREATE TABLE IF NOT EXISTS server_certificates (
  name text NOT NULL PRIMARY KEY,
  private_key text NOT NULL,
  csr text NOT NULL,
  certificate text,
  chain text,
  expiry text,
  updated_at bigint NOT NULL
)`,
		`CREATE TABLE IF NOT EXISTS meta (
  name text NOT NULL PRIMARY KEY,
  value text NOT NULL
)`,
		rateLimitsStatement(),
	}
}

// rateLimitsStatement 是限流表（internal/limits）。它不随 schema 版本变化，
// 因此 migrate 在版本已是 2 时「缺则补建」。
func rateLimitsStatement() string {
	return `CREATE TABLE IF NOT EXISTS rate_limits (
  name text NOT NULL PRIMARY KEY,
  tat bigint NOT NULL
)`
}

// rateLimitsIndex 是限流表 tat 上的索引，单独建以保持与建表语句分开幂等。
const rateLimitsIndex = `CREATE INDEX IF NOT EXISTS rate_limits_tat ON rate_limits (tat)`

// undefinedTable 是 PostgreSQL 的 SQLSTATE：表不存在（对齐 MySQL 1146）。
const undefinedTable = "42P01"

// migrate 在数据库尚未达到本版本时建表，对齐上游 migrate。
// 版本更高 → NewerSchemaError；版本相同 → 只补建 rate_limits 并尝试删除 bridges；
// 否则执行全量 SCHEMA 并写入版本。
func migrate(ctx context.Context, s *Postgres) error {
	var version sql.NullInt64
	row := s.gorm.WithContext(ctx).Raw("SELECT MAX(version) FROM schema_migrations").Row()
	if err := row.Scan(&version); err != nil {
		if sqlState(err) != undefinedTable {
			return storageError(err)
		}
		version = sql.NullInt64{}
	}
	if version.Valid {
		if version.Int64 > SchemaVersion {
			return &NewerSchemaError{Version: version.Int64}
		}
		if version.Int64 == SchemaVersion {
			if err := ensureRateLimits(ctx, s); err != nil {
				return err
			}
			dropBridges(ctx, s)
			return nil
		}
	}
	for _, statement := range schemaStatements() {
		if err := s.gorm.WithContext(ctx).Exec(statement).Error; err != nil {
			return storageError(err)
		}
	}
	insert := `INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2) ON CONFLICT (version) DO NOTHING`
	if err := s.gorm.WithContext(ctx).Exec(insert, SchemaVersion, int64(s.now())).Error; err != nil {
		return storageError(err)
	}
	return nil
}

// ensureRateLimits 在表已存在时不做 DDL，只在缺失时补建（对齐上游版本 2 分支）。
func ensureRateLimits(ctx context.Context, s *Postgres) error {
	row := s.gorm.WithContext(ctx).Raw("SELECT 1 FROM rate_limits LIMIT 0").Row()
	err := row.Scan(new(sql.NullInt64))
	// LIMIT 0 在 PostgreSQL 上返回零行，因此 ErrNoRows 表示「表存在」（MySQL 同样只按错误判断）。
	if err == nil || errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if sqlState(err) != undefinedTable {
		return storageError(err)
	}
	if err := s.gorm.WithContext(ctx).Exec(rateLimitsStatement()).Error; err != nil {
		return storageError(err)
	}
	if err := s.gorm.WithContext(ctx).Exec(rateLimitsIndex).Error; err != nil {
		return storageError(err)
	}
	s.logf(ctx, slog.LevelInfo, "created the rate_limits table")
	return nil
}

// dropBridges 删除 mesh 之前的服务器注册表（schema 2 遗留，已无人读取）：
// 只在它存在时执行，失败只告警，对齐上游 drop_bridges。
func dropBridges(ctx context.Context, s *Postgres) {
	row := s.gorm.WithContext(ctx).Raw("SELECT 1 FROM bridges LIMIT 0").Row()
	err := row.Scan(new(sql.NullInt64))
	// ErrNoRows 表示 bridges 存在（LIMIT 0 恒返回零行），只有其它错误才是探测失败。
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		if sqlState(err) != undefinedTable {
			s.logf(ctx, slog.LevelWarn, "could not check for the unused bridges table", "error", err)
		}
		return
	}
	if err := s.gorm.WithContext(ctx).Exec("DROP TABLE IF EXISTS bridges").Error; err != nil {
		s.logf(ctx, slog.LevelWarn, "could not drop the unused bridges table", "error", err)
		return
	}
	s.logf(ctx, slog.LevelInfo, "dropped the unused bridges table")
}
