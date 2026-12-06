package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
)

// readResult is the result for one ID in a batch read: a snapshot or the reason it could not be decoded.
type readResult struct {
	snapshot *AttachSnapshot
	err      error
}

// readRequest is a pending read request; the channel is buffered so a caller can safely deliver after giving up on timeout.
type readRequest struct {
	id     string
	result chan readResult
}

// readBatcher merges individual reads during attach.
// One round trip reads at most READ_BATCH rows, and at most READ_BATCHES batches run concurrently.
type readBatcher struct {
	mu      sync.Mutex
	waiting []*readRequest
	running int
}

// Tunnel reads one record.
func (s *Postgres) Tunnel(ctx context.Context, id string) (*Loaded, error) {
	snapshot, err := s.TunnelWithAlarm(ctx, id)
	if err != nil || snapshot == nil {
		return nil, err
	}
	loaded := snapshot.Loaded
	return &loaded, nil
}

// TunnelWithAlarm reads a record together with its alarm.
func (s *Postgres) TunnelWithAlarm(ctx context.Context, id string) (*AttachSnapshot, error) {
	return timed(ctx, s, "tunnel", func(ctx context.Context) (*AttachSnapshot, error) {
		return s.read(ctx, id)
	})
}

// AttachSnapshot is the read used for attach; it gives up after limit.
func (s *Postgres) AttachSnapshot(ctx context.Context, id string, limit time.Duration) (*AttachSnapshot, error) {
	return timedWithin(ctx, s, "attach_snapshot", limit, func(ctx context.Context) (*AttachSnapshot, error) {
		return s.read(ctx, id)
	})
}

// read queues a read request, starts a batch when necessary, and waits for the result.
func (s *Postgres) read(ctx context.Context, id string) (*AttachSnapshot, error) {
	request := &readRequest{id: id, result: make(chan readResult, 1)}
	s.reads.mu.Lock()
	s.reads.waiting = append(s.reads.waiting, request)
	start := s.reads.running < ReadBatches
	if start {
		s.reads.running++
	}
	s.reads.mu.Unlock()
	if start {
		go s.readBatches()
	}
	select {
	case result := <-request.result:
		return result.snapshot, result.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// readBatches repeatedly takes waiting reads until the queue is empty.
func (s *Postgres) readBatches() {
	for {
		s.reads.mu.Lock()
		if len(s.reads.waiting) == 0 {
			s.reads.running--
			s.reads.mu.Unlock()
			return
		}
		take := len(s.reads.waiting)
		if take > ReadBatch {
			take = ReadBatch
		}
		batch := make([]*readRequest, take)
		copy(batch, s.reads.waiting[:take])
		s.reads.waiting = s.reads.waiting[take:]
		s.reads.mu.Unlock()

		ids := make([]string, len(batch))
		for index, request := range batch {
			ids[index] = request.id
		}
		found, err := timed(context.Background(), s, "tunnel_batch", func(ctx context.Context) (map[string]readResult, error) {
			return s.readTunnels(ctx, ids)
		})
		if err != nil {
			message := strings.TrimPrefix(err.Error(), "storage unavailable: ")
			for _, request := range batch {
				request.result <- readResult{err: storageError(errors.New(message))}
			}
			continue
		}
		for _, request := range batch {
			if result, ok := found[request.id]; ok {
				request.result <- result
				continue
			}
			request.result <- readResult{}
		}
	}
}

// readTunnels reads the records for the given IDs, each either decoded or carrying the decode error.
// IDs that need no escaping are combined into one IN query (plain text, one round trip); others are bound individually.
func (s *Postgres) readTunnels(ctx context.Context, ids []string) (map[string]readResult, error) {
	const query = "SELECT id, record, revision, alarm_at FROM tunnels WHERE id "
	db := s.gorm.WithContext(ctx)
	found := make(map[string]readResult, len(ids))
	var literals []string
	for _, id := range ids {
		rendered, ok := literal(id)
		if !ok {
			row := db.Raw(query+"= $1", id).Row()
			if err := scanTunnelRow(row, found, id); err != nil {
				return nil, storageError(err)
			}
			continue
		}
		literals = append(literals, rendered)
	}
	if len(literals) == 0 {
		return found, nil
	}
	sort.Strings(literals)
	literals = slicesCompact(literals)
	rows, err := db.Raw(query + "IN (" + strings.Join(literals, ",") + ")").Rows()
	if err != nil {
		return nil, storageError(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, stored string
		var revision int64
		var alarm sql.NullInt64
		if err := rows.Scan(&id, &stored, &revision, &alarm); err != nil {
			return nil, storageError(err)
		}
		found[id] = decodeSnapshot(stored, revision, alarm)
	}
	if err := rows.Err(); err != nil {
		return nil, storageError(err)
	}
	return found, nil
}

// scanTunnelRow scans one row; when the row is missing it leaves an empty result in found (meaning absent).
func scanTunnelRow(row *sql.Row, found map[string]readResult, id string) error {
	var scannedID, stored string
	var revision int64
	var alarm sql.NullInt64
	switch err := row.Scan(&scannedID, &stored, &revision, &alarm); {
	case errors.Is(err, sql.ErrNoRows):
		found[id] = readResult{}
		return nil
	case err != nil:
		return err
	default:
		found[scannedID] = decodeSnapshot(stored, revision, alarm)
		return nil
	}
}

// decodeSnapshot decodes one row's columns into a snapshot, recording the cause in the result on failure.
func decodeSnapshot(stored string, revision int64, alarm sql.NullInt64) readResult {
	var tunnel record.StoredTunnel
	if err := json.Unmarshal([]byte(stored), &tunnel); err != nil {
		return readResult{err: fmt.Errorf("decoding a stored tunnel: %w", err)}
	}
	return readResult{snapshot: &AttachSnapshot{
		Loaded: Loaded{Record: tunnel, Revision: uint64(revision)},
		Alarm:  nullableUint64(alarm),
	}}
}

// SaveTunnel writes the record read at revision and returns the new revision; if it changed in between, it returns ErrConflict.
func (s *Postgres) SaveTunnel(ctx context.Context, tunnel *record.StoredTunnel, revision uint64, now uint64) (uint64, error) {
	if err := validateIdentifier("tunnel id", tunnel.ID); err != nil {
		return 0, err
	}
	stored, err := json.Marshal(tunnel)
	if err != nil {
		return 0, fmt.Errorf("encoding a tunnel: %w", err)
	}
	deleted, issuing := recordFlags(tunnel)
	return timed(ctx, s, "save_tunnel", func(ctx context.Context) (uint64, error) {
		return saveTunnelRow(s.gorm.WithContext(ctx), tunnel, stored, revision, now, deleted, issuing)
	})
}

// SaveTunnelOwned writes a tunnel record only while owner still holds the
// certificate job lease. The lease extension and record write share one SQL
// transaction, so a worker that lost ownership cannot overwrite the new one.
func (s *Postgres) SaveTunnelOwned(ctx context.Context, tunnel *record.StoredTunnel, revision uint64, now uint64, certificateID string, owner string) (uint64, error) {
	if err := validateIdentifier("tunnel id", tunnel.ID); err != nil {
		return 0, err
	}
	if err := validateIdentifier("certificate id", certificateID); err != nil {
		return 0, err
	}
	stored, err := json.Marshal(tunnel)
	if err != nil {
		return 0, fmt.Errorf("encoding a tunnel: %w", err)
	}
	deleted, issuing := recordFlags(tunnel)
	return timed(ctx, s, "save_tunnel_owned", func(ctx context.Context) (uint64, error) {
		var saved uint64
		err := s.gorm.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			lease := tx.Exec(
				`UPDATE jobs SET lease_until = $1
				 WHERE certificate_id = $2 AND lease_owner = $3 AND status = 'pending'`,
				int64(now)+int64(LeaseMS), certificateID, owner)
			if lease.Error != nil {
				return storageError(lease.Error)
			}
			if lease.RowsAffected != 1 {
				return ErrLeaseLost
			}
			revision, writeErr := saveTunnelRow(tx, tunnel, stored, revision, now, deleted, issuing)
			if writeErr != nil {
				return writeErr
			}
			saved = revision
			return nil
		})
		return saved, err
	})
}

// SaveTunnelWithAlarm writes a tunnel record and its renewal alarm atomically.
// A non-empty owner fences the write on the certificate job lease.
func (s *Postgres) SaveTunnelWithAlarm(ctx context.Context, tunnel *record.StoredTunnel, revision uint64, now uint64, alarm *uint64, certificateID string, owner string) (uint64, error) {
	if err := validateIdentifier("tunnel id", tunnel.ID); err != nil {
		return 0, err
	}
	if owner != "" {
		if err := validateIdentifier("certificate id", certificateID); err != nil {
			return 0, err
		}
	}
	stored, err := json.Marshal(tunnel)
	if err != nil {
		return 0, fmt.Errorf("encoding a tunnel: %w", err)
	}
	deleted, issuing := recordFlags(tunnel)
	return timed(ctx, s, "save_tunnel_with_alarm", func(ctx context.Context) (uint64, error) {
		var saved uint64
		err := s.gorm.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if owner != "" {
				lease := tx.Exec(
					`UPDATE jobs SET lease_until = $1
					 WHERE certificate_id = $2 AND lease_owner = $3 AND status = 'pending'`,
					int64(now)+int64(LeaseMS), certificateID, owner)
				if lease.Error != nil {
					return storageError(lease.Error)
				}
				if lease.RowsAffected != 1 {
					return ErrLeaseLost
				}
			}
			value := nullableValue(alarm)
			if revision == 0 {
				result := tx.Exec(
					`INSERT INTO tunnels (id, record, revision, deleted, issuing, alarm_at, updated_at, local_update)
					 VALUES ($1, $2, 1, $3, $4, $5, $6, 1)`,
					tunnel.ID, string(stored), flag(deleted), flag(issuing), value, int64(now))
				if result.Error != nil {
					if isDuplicate(result.Error) {
						return ErrConflict
					}
					return storageError(result.Error)
				}
				saved = 1
				return nil
			}
			result := tx.Exec(
				`UPDATE tunnels SET record = $1, revision = revision + 1, deleted = $2, issuing = $3,
				   alarm_at = $4, updated_at = $5, local_update = 1
				 WHERE id = $6 AND revision = $7`,
				string(stored), flag(deleted), flag(issuing), value, int64(now), tunnel.ID, int64(revision))
			if result.Error != nil {
				return storageError(result.Error)
			}
			if result.RowsAffected == 0 {
				return ErrConflict
			}
			saved = revision + 1
			return nil
		})
		return saved, err
	})
}

// saveTunnelRow performs the revision-checked insert/update on db.
func saveTunnelRow(db *gorm.DB, tunnel *record.StoredTunnel, stored []byte, revision uint64, now uint64, deleted, issuing bool) (uint64, error) {
	if revision == 0 {
		result := db.Exec(
			`INSERT INTO tunnels (id, record, revision, deleted, issuing, updated_at, local_update)
			 VALUES ($1, $2, 1, $3, $4, $5, 1)`,
			tunnel.ID, string(stored), flag(deleted), flag(issuing), int64(now))
		if result.Error != nil {
			if isDuplicate(result.Error) {
				return 0, ErrConflict
			}
			return 0, storageError(result.Error)
		}
		return 1, nil
	}
	result := db.Exec(
		`UPDATE tunnels SET record = $1, revision = revision + 1, deleted = $2, issuing = $3,
		   updated_at = $4, local_update = 1
		 WHERE id = $5 AND revision = $6`,
		string(stored), flag(deleted), flag(issuing), int64(now), tunnel.ID, int64(revision))
	if result.Error != nil {
		return 0, storageError(result.Error)
	}
	if result.RowsAffected == 0 {
		return 0, ErrConflict
	}
	return revision + 1, nil
}

// PutTunnel writes a record regardless of revision, for test seeding.
func (s *Postgres) PutTunnel(ctx context.Context, tunnel *record.StoredTunnel, now uint64) error {
	if err := validateIdentifier("tunnel id", tunnel.ID); err != nil {
		return err
	}
	stored, err := json.Marshal(tunnel)
	if err != nil {
		return fmt.Errorf("encoding a tunnel: %w", err)
	}
	deleted, issuing := recordFlags(tunnel)
	_, err = timed(ctx, s, "put_tunnel", func(ctx context.Context) (struct{}, error) {
		result := s.gorm.WithContext(ctx).Exec(
			`INSERT INTO tunnels (id, record, revision, deleted, issuing, updated_at, local_update)
			 VALUES ($1, $2, 1, $3, $4, $5, 1)
			 ON CONFLICT (id) DO UPDATE SET record = EXCLUDED.record, revision = tunnels.revision + 1,
			   deleted = EXCLUDED.deleted, issuing = EXCLUDED.issuing, updated_at = EXCLUDED.updated_at,
			   local_update = 1`,
			tunnel.ID, string(stored), flag(deleted), flag(issuing), int64(now))
		if result.Error != nil {
			return struct{}{}, storageError(result.Error)
		}
		return struct{}{}, nil
	})
	return err
}

// Alarm reads a record's renewal alarm.
func (s *Postgres) Alarm(ctx context.Context, id string) (*uint64, error) {
	return timed(ctx, s, "alarm", func(ctx context.Context) (*uint64, error) {
		var alarm sql.NullInt64
		row := s.gorm.WithContext(ctx).Raw("SELECT alarm_at FROM tunnels WHERE id = $1", id).Row()
		switch err := row.Scan(&alarm); {
		case errors.Is(err, sql.ErrNoRows):
			return nil, nil
		case err != nil:
			return nil, storageError(err)
		default:
			return nullableUint64(alarm), nil
		}
	})
}

// SetAlarm sets a record's renewal alarm (clears it when at is nil).
func (s *Postgres) SetAlarm(ctx context.Context, id string, at *uint64) error {
	_, err := timed(ctx, s, "set_alarm", func(ctx context.Context) (struct{}, error) {
		value := sql.NullInt64{}
		if at != nil {
			value = sql.NullInt64{Int64: int64(*at), Valid: true}
		}
		result := s.gorm.WithContext(ctx).Exec("UPDATE tunnels SET alarm_at = $1 WHERE id = $2", value, id)
		if result.Error != nil {
			return struct{}{}, storageError(result.Error)
		}
		return struct{}{}, nil
	})
	return err
}

// TakeDueAlarms clears and returns the alarms due at now.
func (s *Postgres) TakeDueAlarms(ctx context.Context, now uint64) ([]string, error) {
	taken, _, err := s.TakeDueAlarmsAndNext(ctx, now)
	return taken, err
}

// TakeDueAlarmsAndNext both takes due alarms and reports the next due time in one query;
// each alarm is cleared only while it still matches what was read, so concurrent callers do not take it twice.
func (s *Postgres) TakeDueAlarmsAndNext(ctx context.Context, now uint64) ([]string, *uint64, error) {
	const limit = 500
	type dueResult struct {
		taken []string
		next  *uint64
	}
	result, err := timed(ctx, s, "take_due_alarms", func(ctx context.Context) (dueResult, error) {
		var output dueResult
		db := s.gorm.WithContext(ctx)
		rows, err := db.Raw(
			`SELECT id, alarm_at FROM tunnels WHERE alarm_at IS NOT NULL ORDER BY alarm_at LIMIT $1`,
			int64(limit+1)).Rows()
		if err != nil {
			return output, storageError(err)
		}
		type dueAlarm struct {
			id    string
			alarm int64
		}
		var due []dueAlarm
		for rows.Next() {
			var entry dueAlarm
			if err := rows.Scan(&entry.id, &entry.alarm); err != nil {
				_ = rows.Close()
				return output, storageError(err)
			}
			due = append(due, entry)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return output, storageError(err)
		}
		_ = rows.Close()
		later := len(due)
		for index, entry := range due {
			if uint64(entry.alarm) > now {
				later = index
				break
			}
		}
		if later > limit {
			later = limit
		}
		if later < len(due) {
			next := uint64(due[later].alarm)
			if next < now {
				next = now
			}
			output.next = &next
		}
		due = due[:later]
		output.taken = make([]string, 0, len(due))
		for _, entry := range due {
			cleared := db.Exec("UPDATE tunnels SET alarm_at = NULL WHERE id = $1 AND alarm_at = $2",
				entry.id, entry.alarm)
			if cleared.Error != nil {
				return output, storageError(cleared.Error)
			}
			if cleared.RowsAffected == 1 {
				output.taken = append(output.taken, entry.id)
			}
		}
		return output, nil
	})
	return result.taken, result.next, err
}

// NextAlarm returns the earliest alarm in the table, or nil when there is none.
func (s *Postgres) NextAlarm(ctx context.Context) (*uint64, error) {
	return timed(ctx, s, "next_alarm", func(ctx context.Context) (*uint64, error) {
		var next sql.NullInt64
		row := s.gorm.WithContext(ctx).Raw("SELECT MIN(alarm_at) FROM tunnels").Row()
		if err := row.Scan(&next); err != nil {
			return nil, storageError(err)
		}
		return nullableUint64(next), nil
	})
}

// IssuingTunnels returns records whose certificate is still being issued or renewed, used to recover issuance without a job.
func (s *Postgres) IssuingTunnels(ctx context.Context) ([]record.StoredTunnel, error) {
	return timed(ctx, s, "issuing_tunnels", func(ctx context.Context) ([]record.StoredTunnel, error) {
		rows, err := s.gorm.WithContext(ctx).
			Raw("SELECT record FROM tunnels WHERE issuing = 1 AND deleted = 0").Rows()
		if err != nil {
			return nil, storageError(err)
		}
		defer func() { _ = rows.Close() }()
		var tunnels []record.StoredTunnel
		for rows.Next() {
			var stored string
			if err := rows.Scan(&stored); err != nil {
				return nil, storageError(err)
			}
			var tunnel record.StoredTunnel
			if err := json.Unmarshal([]byte(stored), &tunnel); err != nil {
				return nil, fmt.Errorf("decoding a stored tunnel: %w", err)
			}
			tunnels = append(tunnels, tunnel)
		}
		if err := rows.Err(); err != nil {
			return nil, storageError(err)
		}
		return tunnels, nil
	})
}

// ImportTunnel imports a record exported from a worker (or another server); rows written by this server since the last import
// are kept when force is false (retryable errors are retried up to 5 times with 20ms * attempt backoff).
func (s *Postgres) ImportTunnel(ctx context.Context, tunnel record.StoredTunnel, alarm *uint64, force bool, now uint64) (ImportOutcome, error) {
	if err := validateIdentifier("tunnel id", tunnel.ID); err != nil {
		return ImportInserted, err
	}
	stored, err := json.Marshal(&tunnel)
	if err != nil {
		return ImportInserted, fmt.Errorf("encoding a tunnel: %w", err)
	}
	for attempt := 0; ; {
		outcome, err := timed(ctx, s, "import_tunnel", func(ctx context.Context) (ImportOutcome, error) {
			return s.tryImport(ctx, &tunnel, string(stored), alarm, force, now)
		})
		if err == nil || attempt >= 5 || !isRetryable(err) {
			return outcome, err
		}
		attempt++
		select {
		case <-ctx.Done():
			return outcome, err
		case <-time.After(time.Duration(20*attempt) * time.Millisecond):
		}
	}
}

// tryImport inserts first and compares on conflict: a successful insert is a new record; otherwise it locks the row and compares, avoiding gap locks on missing rows during concurrent imports.
func (s *Postgres) tryImport(ctx context.Context, tunnel *record.StoredTunnel, stored string, alarm *uint64, force bool, now uint64) (ImportOutcome, error) {
	deleted, issuing := recordFlags(tunnel)
	db := s.gorm.WithContext(ctx)
	inserted := db.Exec(
		`INSERT INTO tunnels (id, record, revision, deleted, issuing, alarm_at, updated_at, imported_at,
		   local_update)
		 VALUES ($1, $2, 1, $3, $4, $5, $6, $6, 0)`,
		tunnel.ID, stored, flag(deleted), flag(issuing), nullableValue(alarm), int64(now))
	switch {
	case inserted.Error == nil:
		return ImportInserted, nil
	case isDuplicate(inserted.Error):
	default:
		return ImportInserted, storageError(inserted.Error)
	}
	outcome := ImportInserted
	err := db.Transaction(func(tx *gorm.DB) error {
		var existing string
		var localUpdate int16
		var existingAlarm sql.NullInt64
		row := tx.Raw("SELECT record, local_update, alarm_at FROM tunnels WHERE id = $1 FOR UPDATE", tunnel.ID).Row()
		if err := row.Scan(&existing, &localUpdate, &existingAlarm); err != nil {
			return storageError(err)
		}
		switch {
		case localUpdate == 1 && !force:
			outcome = ImportKeptLocal
			return nil
		case existing == stored:
			if sameAlarm(existingAlarm, alarm) {
				outcome = ImportUnchanged
				return nil
			}
			result := tx.Exec(
				`UPDATE tunnels SET alarm_at = $1, updated_at = $2, imported_at = $2, local_update = 0
				 WHERE id = $3`,
				nullableValue(alarm), int64(now), tunnel.ID)
			if result.Error != nil {
				return storageError(result.Error)
			}
			outcome = ImportUpdated
			return nil
		}
		result := tx.Exec(
			`UPDATE tunnels SET record = $1, revision = revision + 1, deleted = $2, issuing = $3,
			   alarm_at = $4, updated_at = $5, imported_at = $5, local_update = 0
			 WHERE id = $6`,
			stored, flag(deleted), flag(issuing), nullableValue(alarm), int64(now), tunnel.ID)
		if result.Error != nil {
			return storageError(result.Error)
		}
		outcome = ImportUpdated
		return nil
	})
	if err != nil {
		return ImportInserted, err
	}
	return outcome, nil
}

func sameAlarm(stored sql.NullInt64, alarm *uint64) bool {
	if alarm == nil {
		return !stored.Valid
	}
	return stored.Valid && uint64(stored.Int64) == *alarm
}

// ExportPage returns up to limit records with IDs greater than after, plus their renewal alarms, ordered by ID.
func (s *Postgres) ExportPage(ctx context.Context, after *string, limit int) ([]ExportRow, error) {
	start := ""
	if after != nil {
		start = *after
	}
	return timed(ctx, s, "export_page", func(ctx context.Context) ([]ExportRow, error) {
		rows, err := s.gorm.WithContext(ctx).
			Raw("SELECT id, record, alarm_at FROM tunnels WHERE id > $1 ORDER BY id LIMIT $2", start, int64(limit)).Rows()
		if err != nil {
			return nil, storageError(err)
		}
		defer func() { _ = rows.Close() }()
		var exported []ExportRow
		for rows.Next() {
			var id, stored string
			var alarm sql.NullInt64
			if err := rows.Scan(&id, &stored, &alarm); err != nil {
				return nil, storageError(err)
			}
			var tunnel record.StoredTunnel
			if err := json.Unmarshal([]byte(stored), &tunnel); err != nil {
				return nil, fmt.Errorf("the record of %s: %w", id, err)
			}
			exported = append(exported, ExportRow{ID: id, Record: tunnel, Alarm: nullableUint64(alarm)})
		}
		if err := rows.Err(); err != nil {
			return nil, storageError(err)
		}
		return exported, nil
	})
}

// DeletedTunnels returns which of ids are deleted, querying in chunks of 500.
func (s *Postgres) DeletedTunnels(ctx context.Context, ids []string) ([]string, error) {
	var deleted []string
	for start := 0; start < len(ids); start += 500 {
		end := start + 500
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[start:end]
		found, err := timed(ctx, s, "deleted_tunnels", func(ctx context.Context) ([]string, error) {
			placeholders := make([]string, len(chunk))
			arguments := make([]any, len(chunk))
			for index, id := range chunk {
				placeholders[index] = fmt.Sprintf("$%d", index+1)
				arguments[index] = id
			}
			rows, err := s.gorm.WithContext(ctx).Raw(
				"SELECT id FROM tunnels WHERE deleted = 1 AND id IN ("+strings.Join(placeholders, ", ")+")",
				arguments...).Rows()
			if err != nil {
				return nil, storageError(err)
			}
			defer func() { _ = rows.Close() }()
			var found []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					return nil, storageError(err)
				}
				found = append(found, id)
			}
			if err := rows.Err(); err != nil {
				return nil, storageError(err)
			}
			return found, nil
		})
		if err != nil {
			return nil, err
		}
		deleted = append(deleted, found...)
	}
	return deleted, nil
}

// nullableUint64 converts a nullable integer column to a pointer, with NULL as nil.
func nullableUint64(value sql.NullInt64) *uint64 {
	if !value.Valid {
		return nil
	}
	converted := uint64(value.Int64)
	return &converted
}

// nullableValue converts a pointer to a nullable integer argument, writing NULL for nil.
func nullableValue(value *uint64) sql.NullInt64 {
	if value == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*value), Valid: true}
}

// slicesCompact removes adjacent duplicates in place, used to deduplicate literal lists.
func slicesCompact(values []string) []string {
	if len(values) == 0 {
		return values
	}
	kept := values[:1]
	for _, value := range values[1:] {
		if value == kept[len(kept)-1] {
			continue
		}
		kept = append(kept, value)
	}
	return kept
}
