package store

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
)

// schemaStatements returns the full set of table statements for version 2.
// Every table has a primary key and there are no foreign keys, triggers, or stored procedures; every statement is idempotent and safe to run concurrently on several servers.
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
		rateLimitsIndex,
	}
}

// rateLimitsStatement creates the rate-limit table (internal/limits). It does not change with the schema version,
// so migrate creates it when missing even at version 2.
func rateLimitsStatement() string {
	return `CREATE TABLE IF NOT EXISTS rate_limits (
  name text NOT NULL PRIMARY KEY,
  tat bigint NOT NULL
)`
}

// rateLimitsIndex is the index on the rate-limit table's tat column, created separately so it stays idempotent with the table statement.
const rateLimitsIndex = `CREATE INDEX IF NOT EXISTS rate_limits_tat ON rate_limits (tat)`

// undefinedTable is the PostgreSQL SQLSTATE for a missing table.
const undefinedTable = "42P01"

// migrate creates tables when the database has not reached this version.
// A newer version returns NewerSchemaError; the same version only ensures rate_limits and tries to drop bridges;
// otherwise it runs the full schema and records the version.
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

// ensureRateLimits performs no DDL when the table exists and creates it only when missing.
func ensureRateLimits(ctx context.Context, s *Postgres) error {
	row := s.gorm.WithContext(ctx).Raw("SELECT 1 FROM rate_limits LIMIT 0").Row()
	err := row.Scan(new(sql.NullInt64))
	// LIMIT 0 returns no rows on PostgreSQL, so ErrNoRows means the table exists.
	if err == nil || errors.Is(err, sql.ErrNoRows) {
		if err := s.gorm.WithContext(ctx).Exec(rateLimitsIndex).Error; err != nil {
			return storageError(err)
		}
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

// dropBridges removes the server registry used before mesh (a schema 2 leftover that nothing reads):
// it runs only when the table exists and only logs a warning on failure.
func dropBridges(ctx context.Context, s *Postgres) {
	row := s.gorm.WithContext(ctx).Raw("SELECT 1 FROM bridges LIMIT 0").Row()
	err := row.Scan(new(sql.NullInt64))
	// ErrNoRows means bridges exists (LIMIT 0 always returns no rows); any other error means the probe failed.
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
