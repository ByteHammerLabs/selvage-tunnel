package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/limits"
)

// AddJob enqueues an issuance task unless a job already exists for the same certificate, and reports whether it was added.
func (s *Postgres) AddJob(ctx context.Context, job Job, runAt uint64) (bool, error) {
	if err := validateIdentifier("certificate id", job.CertificateID); err != nil {
		return false, err
	}
	identifiers := job.Identifiers
	if identifiers == nil {
		identifiers = []string{}
	}
	encoded, err := json.Marshal(identifiers)
	if err != nil {
		return false, fmt.Errorf("encoding job identifiers: %w", err)
	}
	return timed(ctx, s, "add_job", func(ctx context.Context) (bool, error) {
		result := s.gorm.WithContext(ctx).Exec(
			`INSERT INTO jobs (certificate_id, tunnel_id, kind, identifiers, csr, status, attempts, run_at,
			                   created_at, updated_at)
			 VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7, $8, $8)`,
			job.CertificateID, job.TunnelID, job.Kind.String(), string(encoded), job.CSR,
			int32(job.Attempts), int64(runAt), int64(job.CreatedAt))
		switch {
		case result.Error == nil:
			return true, nil
		case isDuplicate(result.Error):
			return false, nil
		default:
			return false, storageError(result.Error)
		}
	})
}

// JobExists reports whether a job already exists for the certificate.
func (s *Postgres) JobExists(ctx context.Context, certificateID string) (bool, error) {
	status, err := s.jobStatus(ctx, certificateID)
	if err != nil {
		return false, err
	}
	return status != nil, nil
}

// JobPending reports whether the certificate's job is still pending.
func (s *Postgres) JobPending(ctx context.Context, certificateID string) (bool, error) {
	status, err := s.jobStatus(ctx, certificateID)
	if err != nil {
		return false, err
	}
	return status != nil && *status == "pending", nil
}

// jobStatus reads a job's status, or nil when the job does not exist.
func (s *Postgres) jobStatus(ctx context.Context, certificateID string) (*string, error) {
	return timed(ctx, s, "job_status", func(ctx context.Context) (*string, error) {
		var status string
		row := s.gorm.WithContext(ctx).Raw("SELECT status FROM jobs WHERE certificate_id = $1", certificateID).Row()
		switch err := row.Scan(&status); {
		case errors.Is(err, sql.ErrNoRows):
			return nil, nil
		case err != nil:
			return nil, storageError(err)
		default:
			return &status, nil
		}
	})
}

// Counts aggregates the six storage counts.
func (s *Postgres) Counts(ctx context.Context) (Counts, error) {
	return timedWithin(ctx, s, "counts", CountsTimeout, func(ctx context.Context) (Counts, error) {
		var counts Counts
		type countQuery struct {
			destination *int64
			query       string
		}
		queries := []countQuery{
			{&counts.Tunnels, "SELECT COUNT(*) FROM tunnels WHERE deleted = 0"},
			{&counts.Deleted, "SELECT COUNT(*) FROM tunnels WHERE deleted = 1"},
			{&counts.ImportedUnchanged, "SELECT COUNT(*) FROM tunnels WHERE local_update = 0"},
			{&counts.Alarms, "SELECT COUNT(*) FROM tunnels WHERE alarm_at IS NOT NULL"},
			{&counts.JobsPending, "SELECT COUNT(*) FROM jobs WHERE status = 'pending'"},
			{&counts.JobsFailed, "SELECT COUNT(*) FROM jobs WHERE status = 'failed'"},
		}
		// Run the six counts in parallel; any failure returns the first error.
		var wait sync.WaitGroup
		failures := make(chan error, len(queries))
		for _, entry := range queries {
			wait.Add(1)
			go func(entry countQuery) {
				defer wait.Done()
				row := s.gorm.WithContext(ctx).Raw(entry.query).Row()
				if err := row.Scan(entry.destination); err != nil {
					failures <- storageError(err)
				}
			}(entry)
		}
		wait.Wait()
		close(failures)
		if err := <-failures; err != nil {
			return counts, err
		}
		return counts, nil
	})
}

// JobCounts returns the number of pending jobs and the number of jobs that failed since `since`, for metrics.
func (s *Postgres) JobCounts(ctx context.Context, since uint64) (uint64, uint64, error) {
	type jobCounts struct {
		pending int64
		failed  int64
	}
	value, err := timed(ctx, s, "job_counts", func(ctx context.Context) (jobCounts, error) {
		var output jobCounts
		row := s.gorm.WithContext(ctx).Raw(
			`SELECT
			   (SELECT COUNT(*) FROM jobs WHERE status = 'pending'),
			   (SELECT COUNT(*) FROM jobs WHERE status = 'failed' AND updated_at >= $1)`,
			int64(since)).Row()
		if err := row.Scan(&output.pending, &output.failed); err != nil {
			return output, storageError(err)
		}
		return output, nil
	})
	if err != nil {
		return 0, 0, err
	}
	pending, failed := value.pending, value.failed
	if pending < 0 {
		pending = 0
	}
	if failed < 0 {
		failed = 0
	}
	return uint64(pending), uint64(failed), nil
}

// LeasedJobIdentifiers returns the identifiers of all jobs with an unexpired lease,
// whose challenges are in use.
func (s *Postgres) LeasedJobIdentifiers(ctx context.Context, now uint64) ([]string, error) {
	return timed(ctx, s, "leased_job_identifiers", func(ctx context.Context) ([]string, error) {
		rows, err := s.gorm.WithContext(ctx).Raw(
			"SELECT identifiers FROM jobs WHERE status = 'pending' AND lease_until >= $1",
			int64(now)).Rows()
		if err != nil {
			return nil, storageError(err)
		}
		defer func() { _ = rows.Close() }()
		var identifiers []string
		for rows.Next() {
			var stored string
			if err := rows.Scan(&stored); err != nil {
				return nil, storageError(err)
			}
			var decoded []string
			if err := json.Unmarshal([]byte(stored), &decoded); err != nil {
				continue
			}
			identifiers = append(identifiers, decoded...)
		}
		if err := rows.Err(); err != nil {
			return nil, storageError(err)
		}
		return identifiers, nil
	})
}

// PendingJobs returns the cluster-wide number of pending jobs, used for the issuance backlog limit.
func (s *Postgres) PendingJobs(ctx context.Context) (uint64, error) {
	return timed(ctx, s, "pending_jobs", func(ctx context.Context) (uint64, error) {
		var pending int64
		row := s.gorm.WithContext(ctx).Raw("SELECT COUNT(*) FROM jobs WHERE status = 'pending'").Row()
		if err := row.Scan(&pending); err != nil {
			return 0, storageError(err)
		}
		if pending < 0 {
			pending = 0
		}
		return uint64(pending), nil
	})
}

// TakeRate takes one unit from name's budget (GCRA, see internal/limits) at `now`:
// usually a single statement updates only while within budget; an unseen key is inserted.
func (s *Postgres) TakeRate(ctx context.Context, name string, now uint64, rate limits.Rate) (limits.Verdict, error) {
	if err := validateIdentifier("rate limit name", name); err != nil {
		return limits.Verdict{}, err
	}
	nowValue := int64(now)
	interval := int64(rate.IntervalMS)
	tolerance := int64(rate.ToleranceMS)
	return timed(ctx, s, "take_rate", func(ctx context.Context) (limits.Verdict, error) {
		db := s.gorm.WithContext(ctx)
		for attempt := 0; attempt < 2; attempt++ {
			taken := db.Exec(
				`UPDATE rate_limits SET tat = GREATEST(tat, $1) + $2
				 WHERE name = $3 AND GREATEST(tat, $1) <= $4`,
				nowValue, interval, name, nowValue+tolerance)
			if taken.Error != nil {
				return limits.Verdict{}, storageError(taken.Error)
			}
			if taken.RowsAffected == 1 {
				return limits.Verdict{Allowed: true}, nil
			}
			inserted := db.Exec("INSERT INTO rate_limits (name, tat) VALUES ($1, $2)", name, nowValue+interval)
			switch {
			case inserted.Error == nil:
				return limits.Verdict{Allowed: true}, nil
			case isDuplicate(inserted.Error):
				// The row already exists: over budget, or inserted concurrently (retry once).
			default:
				return limits.Verdict{}, storageError(inserted.Error)
			}
		}
		var tat sql.NullInt64
		row := db.Raw("SELECT tat FROM rate_limits WHERE name = $1", name).Row()
		if err := row.Scan(&tat); err != nil {
			return limits.Verdict{}, storageError(err)
		}
		retryAfter := uint64(0)
		if tat.Valid {
			if value := tat.Int64 - tolerance - nowValue; value > 0 {
				retryAfter = uint64(value)
			}
		}
		if retryAfter < 1 {
			retryAfter = 1
		}
		return limits.Verdict{Allowed: false, RetryAfterMS: retryAfter}, nil
	})
}

// PruneRateLimits deletes rate-limit rows whose budget has fully recovered (equivalent to no row)
// and returns the number deleted. PostgreSQL DELETE does not support LIMIT, so limit by primary-key subquery.
func (s *Postgres) PruneRateLimits(ctx context.Context, now uint64) (uint64, error) {
	return timed(ctx, s, "prune_rate_limits", func(ctx context.Context) (uint64, error) {
		result := s.gorm.WithContext(ctx).Exec(
			`DELETE FROM rate_limits WHERE name IN (
			   SELECT name FROM rate_limits WHERE tat < $1 LIMIT 10000
			 )`, int64(now))
		if result.Error != nil {
			return 0, storageError(result.Error)
		}
		return uint64(result.RowsAffected), nil
	})
}

// DueJobIDs returns pending jobs due at now that nobody holds (without claiming them).
func (s *Postgres) DueJobIDs(ctx context.Context, owner string, now uint64, limit int) ([]string, error) {
	return timed(ctx, s, "due_job_ids", func(ctx context.Context) ([]string, error) {
		rows, err := s.gorm.WithContext(ctx).Raw(
			`SELECT certificate_id FROM jobs
			 WHERE status = 'pending' AND run_at <= $1
			   AND (lease_until IS NULL OR lease_until < $1 OR lease_owner = $2)
			 ORDER BY run_at LIMIT $3`,
			int64(now), owner, int64(limit)).Rows()
		if err != nil {
			return nil, storageError(err)
		}
		defer func() { _ = rows.Close() }()
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return nil, storageError(err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			return nil, storageError(err)
		}
		return ids, nil
	})
}

// ClaimJob claims one due job for the caller (lease until now + LeaseMS) unless another process
// holds an unexpired lease; it returns the job's current content after claiming.
func (s *Postgres) ClaimJob(ctx context.Context, certificateID string, owner string, now uint64) (*Job, error) {
	return timed(ctx, s, "claim_job", func(ctx context.Context) (*Job, error) {
		db := s.gorm.WithContext(ctx)
		claimed := db.Exec(
			`UPDATE jobs SET lease_owner = $1, lease_until = $2
			 WHERE certificate_id = $3 AND status = 'pending' AND run_at <= $4
			   AND (lease_until IS NULL OR lease_until < $4 OR lease_owner = $1)`,
			owner, int64(now)+int64(LeaseMS), certificateID, int64(now))
		if claimed.Error != nil {
			return nil, storageError(claimed.Error)
		}
		if claimed.RowsAffected == 0 {
			return nil, nil
		}
		var certificate, kind, identifiers, csr string
		var tunnelID sql.NullString
		var attempts int32
		var createdAt int64
		row := db.Raw(
			`SELECT certificate_id, tunnel_id, kind, identifiers, csr, attempts, created_at FROM jobs
			 WHERE certificate_id = $1 AND lease_owner = $2`,
			certificateID, owner).Row()
		switch err := row.Scan(&certificate, &tunnelID, &kind, &identifiers, &csr, &attempts, &createdAt); {
		case errors.Is(err, sql.ErrNoRows):
			return nil, nil
		case err != nil:
			return nil, storageError(err)
		}
		job, err := jobFromRow(certificate, tunnelID, kind, identifiers, csr, attempts, createdAt)
		if err != nil {
			return nil, err
		}
		return job, nil
	})
}

// ClaimDueJobs claims up to limit due jobs for the caller.
func (s *Postgres) ClaimDueJobs(ctx context.Context, owner string, now uint64, limit int) ([]Job, error) {
	ids, err := s.DueJobIDs(ctx, owner, now, limit)
	if err != nil {
		return nil, err
	}
	var claimed []Job
	for _, id := range ids {
		job, err := s.ClaimJob(ctx, id, owner, now)
		if err != nil {
			return nil, err
		}
		if job != nil {
			claimed = append(claimed, *job)
		}
	}
	return claimed, nil
}

// ExtendLease renews a job still held by the caller; it returns false once the lease is lost.
func (s *Postgres) ExtendLease(ctx context.Context, certificateID string, owner string, now uint64) (bool, error) {
	return timed(ctx, s, "extend_lease", func(ctx context.Context) (bool, error) {
		result := s.gorm.WithContext(ctx).Exec(
			`UPDATE jobs SET lease_until = $1
			 WHERE certificate_id = $2 AND lease_owner = $3 AND status = 'pending'`,
			int64(now)+int64(LeaseMS), certificateID, owner)
		if result.Error != nil {
			return false, storageError(result.Error)
		}
		return result.RowsAffected == 1, nil
	})
}

// ReleaseLeases drops every lease held by the caller at shutdown so a restarted server can take over immediately.
func (s *Postgres) ReleaseLeases(ctx context.Context, owner string) error {
	_, err := timed(ctx, s, "release_leases", func(ctx context.Context) (struct{}, error) {
		result := s.gorm.WithContext(ctx).Exec(
			"UPDATE jobs SET lease_owner = NULL, lease_until = NULL WHERE lease_owner = $1", owner)
		if result.Error != nil {
			return struct{}{}, storageError(result.Error)
		}
		return struct{}{}, nil
	})
	return err
}

// FinishJob records a job's final status and releases the lease; it returns false when the lease holder no longer holds it.
func (s *Postgres) FinishJob(ctx context.Context, certificateID string, owner string, status string, lastError *string, now uint64) (bool, error) {
	return timed(ctx, s, "finish_job", func(ctx context.Context) (bool, error) {
		result := s.gorm.WithContext(ctx).Exec(
			`UPDATE jobs SET status = $1, last_error = $2, updated_at = $3, lease_owner = NULL,
			   lease_until = NULL
			 WHERE certificate_id = $4 AND lease_owner = $5`,
			status, lastError, int64(now), certificateID, owner)
		if result.Error != nil {
			return false, storageError(result.Error)
		}
		return result.RowsAffected == 1, nil
	})
}

// RetryJob schedules the next attempt and releases the lease; it returns false when the lease holder no longer holds it.
func (s *Postgres) RetryJob(ctx context.Context, certificateID string, owner string, attempts uint32, runAt uint64, lastError string, now uint64) (bool, error) {
	return timed(ctx, s, "retry_job", func(ctx context.Context) (bool, error) {
		result := s.gorm.WithContext(ctx).Exec(
			`UPDATE jobs SET attempts = $1, run_at = $2, last_error = $3, updated_at = $4, lease_owner = NULL,
			   lease_until = NULL
			 WHERE certificate_id = $5 AND lease_owner = $6`,
			int32(attempts), int64(runAt), lastError, int64(now), certificateID, owner)
		if result.Error != nil {
			return false, storageError(result.Error)
		}
		return result.RowsAffected == 1, nil
	})
}

// FailedIssueJobs returns failed first-issuance jobs last changed since `since`.
func (s *Postgres) FailedIssueJobs(ctx context.Context, since uint64) ([]FailedJob, error) {
	return s.failedJobs(ctx, "failed_issue_jobs",
		`SELECT certificate_id, tunnel_id, status, last_error, created_at, updated_at FROM jobs
		 WHERE status = 'failed' AND kind = 'issue' AND updated_at >= $1`, int64(since))
}

// AuthzPendingIssueJobs returns first-issuance jobs enqueued before `before` that failed or are still retrying since `since`,
// and whose last attempt ended with an ACME authorization still pending.
func (s *Postgres) AuthzPendingIssueJobs(ctx context.Context, before uint64, since uint64) ([]FailedJob, error) {
	return s.failedJobs(ctx, "authz_pending_issue_jobs",
		`SELECT certificate_id, tunnel_id, status, last_error, created_at, updated_at FROM jobs
		 WHERE kind = 'issue' AND status IN ('failed', 'pending') AND created_at < $1 AND updated_at >= $2
		   AND last_error LIKE '%authorization ended in pending%'`,
		int64(before), int64(since))
}

// failedJobs runs a failed-job query and decodes it for the two failure readers.
func (s *Postgres) failedJobs(ctx context.Context, operation, query string, arguments ...any) ([]FailedJob, error) {
	return timed(ctx, s, operation, func(ctx context.Context) ([]FailedJob, error) {
		rows, err := s.gorm.WithContext(ctx).Raw(query, arguments...).Rows()
		if err != nil {
			return nil, storageError(err)
		}
		defer func() { _ = rows.Close() }()
		var failed []FailedJob
		for rows.Next() {
			var certificate, status string
			var tunnelID, lastError sql.NullString
			var createdAt, updatedAt int64
			if err := rows.Scan(&certificate, &tunnelID, &status, &lastError, &createdAt, &updatedAt); err != nil {
				return nil, storageError(err)
			}
			entry := FailedJob{
				CertificateID: certificate,
				TunnelID:      nullableString(tunnelID),
				Status:        status,
				LastError:     lastError.String,
				CreatedAt:     uint64(createdAt),
				UpdatedAt:     uint64(updatedAt),
			}
			failed = append(failed, entry)
		}
		if err := rows.Err(); err != nil {
			return nil, storageError(err)
		}
		return failed, nil
	})
}

// RequeueJobQueuedBefore requeues a failed or retrying job enqueued before `before` as a new task (unless a server is running it);
// it can be requeued this way at most once, and only one caller succeeds.
func (s *Postgres) RequeueJobQueuedBefore(ctx context.Context, certificateID string, before uint64, now uint64) (bool, error) {
	createdAt := now
	if before > createdAt {
		createdAt = before
	}
	return timed(ctx, s, "requeue_job_queued_before", func(ctx context.Context) (bool, error) {
		result := s.gorm.WithContext(ctx).Exec(
			`UPDATE jobs SET status = 'pending', attempts = 0, run_at = $1, created_at = $2, updated_at = $3,
			   lease_owner = NULL, lease_until = NULL
			 WHERE certificate_id = $4 AND status IN ('failed', 'pending') AND created_at < $5
			   AND (lease_until IS NULL OR lease_until < $3)`,
			int64(now), int64(createdAt), int64(now), certificateID, int64(before))
		if result.Error != nil {
			return false, storageError(result.Error)
		}
		return result.RowsAffected == 1, nil
	})
}

// RequeueFailedJob requeues a failed job as a new task (keeping the last error); only one caller succeeds.
func (s *Postgres) RequeueFailedJob(ctx context.Context, certificateID string, now uint64) (bool, error) {
	return timed(ctx, s, "requeue_failed_job", func(ctx context.Context) (bool, error) {
		result := s.gorm.WithContext(ctx).Exec(
			`UPDATE jobs SET status = 'pending', attempts = 0, run_at = $1, created_at = $2, updated_at = $3,
			   lease_owner = NULL, lease_until = NULL
			 WHERE certificate_id = $4 AND status = 'failed'`,
			int64(now), int64(now), int64(now), certificateID)
		if result.Error != nil {
			return false, storageError(result.Error)
		}
		return result.RowsAffected == 1, nil
	})
}

// JobSchedule returns the time each of up to limit pending jobs may be taken by the caller, plus its kind:
// jobs ready now first, renewals and server certificates before first issuance, then the earliest ready time.
func (s *Postgres) JobSchedule(ctx context.Context, owner string, now uint64, limit int) ([]ScheduleEntry, error) {
	return timed(ctx, s, "job_schedule", func(ctx context.Context) ([]ScheduleEntry, error) {
		rows, err := s.gorm.WithContext(ctx).Raw(
			`SELECT certificate_id, ready_at, kind FROM (
			   SELECT certificate_id,
			     GREATEST(run_at,
			       CASE WHEN lease_until IS NULL OR lease_owner = $1 THEN 0 ELSE lease_until + 1 END)
			       AS ready_at,
			     kind
			   FROM jobs WHERE status = 'pending'
			 ) AS scheduled
			 ORDER BY ready_at > $2, kind = 'issue', ready_at LIMIT $3`,
			owner, int64(now), int64(limit)).Rows()
		if err != nil {
			return nil, storageError(err)
		}
		defer func() { _ = rows.Close() }()
		var schedule []ScheduleEntry
		for rows.Next() {
			var id, kind string
			var readyAt int64
			if err := rows.Scan(&id, &readyAt, &kind); err != nil {
				return nil, storageError(err)
			}
			if readyAt < 0 {
				readyAt = 0
			}
			schedule = append(schedule, ScheduleEntry{
				CertificateID: id,
				ReadyAt:       uint64(readyAt),
				Kind:          parseJobKind(kind),
			})
		}
		if err := rows.Err(); err != nil {
			return nil, storageError(err)
		}
		return schedule, nil
	})
}

// jobFromRow decodes one jobs row into a Job and errors when identifiers is not valid JSON.
func jobFromRow(certificate string, tunnelID sql.NullString, kind, identifiers, csr string, attempts int32, createdAt int64) (*Job, error) {
	var decoded []string
	if err := json.Unmarshal([]byte(identifiers), &decoded); err != nil {
		return nil, fmt.Errorf("decoding job identifiers: %w", err)
	}
	if attempts < 0 {
		attempts = 0
	}
	return &Job{
		CertificateID: certificate,
		TunnelID:      nullableString(tunnelID),
		Kind:          parseJobKind(kind),
		Identifiers:   decoded,
		CSR:           csr,
		Attempts:      uint32(attempts),
		CreatedAt:     uint64(createdAt),
	}, nil
}

// nullableString converts a nullable text column to a pointer, with NULL as nil.
func nullableString(value sql.NullString) *string {
	if !value.Valid {
		return nil
	}
	converted := value.String
	return &converted
}
