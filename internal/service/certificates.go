package service

import (
	"context"
	"errors"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/analytics"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/retry"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// UpdateCertificate records issuance progress; it returns false when the tunnel or certificate no longer matches.
func (s *Service) UpdateCertificate(
	ctx context.Context,
	tunnelID string,
	certificateID string,
	input protocol.CertificateState,
) (bool, error) {
	return s.updateCertificate(ctx, tunnelID, certificateID, input, "")
}

// UpdateCertificateOwned is the job-runner variant: the tunnel update is
// committed only while owner still holds the certificate job lease.
func (s *Service) UpdateCertificateOwned(
	ctx context.Context,
	tunnelID string,
	certificateID string,
	owner string,
	input protocol.CertificateState,
) (bool, error) {
	return s.updateCertificate(ctx, tunnelID, certificateID, input, owner)
}

func (s *Service) updateCertificate(
	ctx context.Context,
	tunnelID string,
	certificateID string,
	input protocol.CertificateState,
	owner string,
) (bool, error) {
	entry := s.Entry(tunnelID)
	state, err := s.LockFresh(ctx, entry)
	if err != nil {
		return false, err
	}
	defer entry.Unlock()
	rec := state.Record()
	if rec == nil {
		return false, nil
	}
	current := *rec
	now := s.Now()
	if current.Renewal != nil && current.Renewal.CertificateID == certificateID {
		duration := uint64(0)
		if started, ok := clock.ParseISO(current.Renewal.StartedAt); ok {
			duration = saturatingSub(now, started)
		}
		switch input.Type {
		case protocol.CertificateReady:
			renewed := current
			renewed.CertificateID = &current.Renewal.CertificateID
			renewed.Certificate = &protocol.CertificateInfo{
				ID:    current.Renewal.CertificateID,
				State: input,
			}
			renewed.Renewal = nil
			if err := s.saveCertificateWithAlarm(ctx, state, renewed, s.scheduledAlarm(&renewed), certificateID, owner); err != nil {
				return false, err
			}
			s.announce("certificate_changed", tunnelID)
			s.alarmSet()
			s.publish("certificate.renewed", map[string]any{
				"tunnel_id":      current.ID,
				"certificate_id": certificateID,
				"duration_ms":    duration,
			})
		case protocol.CertificateFailed:
			s.logError(ctx, "certificate renewal failed",
				"tunnel", current.ID, "reason", input.Reason)
			s.publish("certificate.failed", map[string]any{
				"tunnel_id":      current.ID,
				"certificate_id": certificateID,
				"renewal":        true,
				"reason":         analytics.CertificateFailure(input.Reason),
				"duration_ms":    duration,
			})
			cleared := current
			cleared.Renewal = nil
			retryAt := now + RenewalRetryMS
			if err := s.saveCertificateWithAlarm(ctx, state, cleared, &retryAt, certificateID, owner); err != nil {
				return false, err
			}
			s.alarmSet()
		default:
		}
		return true, nil
	}
	if current.CertificateID == nil || *current.CertificateID != certificateID {
		return false, nil
	}
	updated := current
	updated.Certificate = &protocol.CertificateInfo{ID: certificateID, State: input}
	if err := s.saveCertificate(ctx, state, updated, certificateID, owner); err != nil {
		return false, err
	}
	if input.Type == protocol.CertificateReady {
		s.announce("certificate_changed", tunnelID)
	}
	if err := s.ScheduleRenewal(ctx, &updated); err != nil {
		return false, err
	}
	var previous *protocol.CertificateState
	if current.Certificate != nil {
		value := current.Certificate.State
		previous = &value
	}
	payload := map[string]any{"tunnel_id": current.ID, "certificate_id": certificateID}
	if current.CertificateStartedAt != nil {
		if started, ok := clock.ParseISO(*current.CertificateStartedAt); ok {
			payload["duration_ms"] = saturatingSub(now, started)
		}
	}
	switch input.Type {
	case protocol.CertificateReady:
		if previous == nil || previous.Type != protocol.CertificateReady {
			s.publish("certificate.issued", payload)
		}
	case protocol.CertificateFailed:
		if previous == nil || previous.Type != protocol.CertificateFailed {
			payload["renewal"] = false
			payload["reason"] = analytics.CertificateFailure(input.Reason)
			s.publish("certificate.failed", payload)
		}
	}
	return true, nil
}

func (s *Service) saveCertificate(ctx context.Context, state *EntryState, rec record.StoredTunnel, certificateID, owner string) error {
	if owner == "" {
		return s.save(ctx, state, rec)
	}
	revision, err := s.Store.SaveTunnelOwned(ctx, &rec, state.revision, s.Now(), certificateID, owner)
	if err != nil {
		if errors.Is(err, store.ErrLeaseLost) || errors.Is(err, store.ErrConflict) {
			state.loaded = false
			state.record = nil
			state.revision = 0
		}
		return err
	}
	state.revision = revision
	state.record = &rec
	return nil
}

func (s *Service) saveCertificateWithAlarm(ctx context.Context, state *EntryState, rec record.StoredTunnel, alarm *uint64, certificateID, owner string) error {
	revision, err := s.Store.SaveTunnelWithAlarm(ctx, &rec, state.revision, s.Now(), alarm, certificateID, owner)
	if err != nil {
		if errors.Is(err, store.ErrLeaseLost) || errors.Is(err, store.ErrConflict) {
			state.loaded = false
			state.record = nil
			state.revision = 0
		}
		return err
	}
	state.revision = revision
	state.record = &rec
	return nil
}

// WantsCertificate reports whether the tunnel is still waiting for this certificate: it exists, is not deleted,
// and the certificate is current or is its renewal.
func (s *Service) WantsCertificate(ctx context.Context, tunnelID string, certificateID string) (bool, error) {
	entry := s.Entry(tunnelID)
	state, err := s.LockFresh(ctx, entry)
	if err != nil {
		return false, err
	}
	defer entry.Unlock()
	rec := state.Record()
	if rec == nil {
		return false, nil
	}
	if rec.CertificateID != nil && *rec.CertificateID == certificateID {
		return true, nil
	}
	return rec.Renewal != nil && rec.Renewal.CertificateID == certificateID, nil
}

// setAlarm writes the renewal alarm and wakes the alarm loop.
func (s *Service) setAlarm(ctx context.Context, id string, at *uint64) error {
	if err := s.Store.SetAlarm(ctx, id, at); err != nil {
		return err
	}
	s.alarmSet()
	return nil
}

// ScheduleRenewal schedules the renewal alarm from the current certificate's expiry.
func (s *Service) ScheduleRenewal(ctx context.Context, rec *record.StoredTunnel) error {
	at := s.scheduledAlarm(rec)
	if at == nil {
		return nil
	}
	return s.setAlarm(ctx, rec.ID, at)
}

func (s *Service) scheduledAlarm(rec *record.StoredTunnel) *uint64 {
	if rec == nil || rec.IsDeleted() {
		return nil
	}
	expiryText, ready := rec.ReadyExpiry()
	if !ready {
		return nil
	}
	expiry, ok := clock.ParseISO(expiryText)
	if !ok {
		return nil
	}
	renewAt := uint64(0)
	if expiry > RenewBeforeMS {
		renewAt = expiry - RenewBeforeMS
	}
	at := renewAt
	if minimum := s.Now() + clock.MinuteMS; at < minimum {
		at = minimum
	}
	return &at
}

// isActive reports whether a tunnel is active: it has a local bridge or connected within ActiveWindowMS.
func (s *Service) isActive(state *EntryState, rec *record.StoredTunnel) bool {
	if state.Attached() {
		return true
	}
	if rec.LastConnectedAt == nil {
		return false
	}
	connected, ok := clock.ParseISO(*rec.LastConnectedAt)
	if !ok {
		return false
	}
	return saturatingSub(s.Now(), connected) < ActiveWindowMS
}

// Alarm is the renewal alarm: start renewal shortly before an active tunnel's certificate expires.
func (s *Service) Alarm(ctx context.Context, id string) error {
	entry := s.Entry(id)
	state, err := s.LockFresh(ctx, entry)
	if err != nil {
		return err
	}
	defer entry.Unlock()
	rec := state.Record()
	if rec == nil {
		return nil
	}
	current := *rec
	expiryText, ready := current.ReadyExpiry()
	if !ready {
		return nil
	}
	expiry, ok := clock.ParseISO(expiryText)
	if !ok {
		return nil
	}
	now := s.Now()
	if current.Renewal != nil {
		if started, ok := clock.ParseISO(current.Renewal.StartedAt); ok && saturatingSub(now, started) < RenewalStaleMS {
			return nil
		}
	}
	if expiry > RenewBeforeMS && expiry-RenewBeforeMS > now {
		return s.ScheduleRenewal(ctx, &current)
	}
	if !s.isActive(state, &current) {
		return nil
	}
	return s.startRenewal(ctx, state, current)
}

// startRenewal issues another certificate with the stored CSR; the current certificate keeps serving until it is ready.
func (s *Service) startRenewal(ctx context.Context, state *EntryState, rec record.StoredTunnel) error {
	if rec.CertificateCSR == nil {
		return nil
	}
	certificateID := "cert_" + crypto.UUID()
	renewing := rec
	renewing.Renewal = &record.Renewal{
		CertificateID: certificateID,
		StartedAt:     s.Clock.ISO(),
	}
	if err := s.save(ctx, state, renewing); err != nil {
		return err
	}
	if err := s.ensureIssuance(ctx, &renewing, store.JobRenew); err != nil {
		s.logWarn(ctx, "failed to start certificate renewal", "tunnel", rec.ID, "error", err.Error())
		s.publish("certificate.failed", map[string]any{
			"tunnel_id":      rec.ID,
			"certificate_id": certificateID,
			"renewal":        true,
			"reason":         "workflow_start",
		})
		retryAt := s.Now() + RenewalRetryMS
		if err := s.saveCertificateWithAlarm(ctx, state, rec, &retryAt, "", ""); err != nil {
			return err
		}
		s.alarmSet()
		return nil
	}
	return nil
}

// onAttached renews based on expiry when a connection arrives (covering tunnels that were idle and came back)
// and adds an alarm for tunnels that have none.
func (s *Service) onAttached(ctx context.Context, state *EntryState, rec record.StoredTunnel, alarm *uint64, alarmKnown bool) error {
	expiryText, ready := rec.ReadyExpiry()
	if !ready {
		return nil
	}
	expiry, ok := clock.ParseISO(expiryText)
	if !ok {
		return nil
	}
	now := s.Now()
	stale := false
	if rec.Renewal != nil {
		started, ok := clock.ParseISO(rec.Renewal.StartedAt)
		stale = !ok || saturatingSub(now, started) >= RenewalStaleMS
	}
	if (rec.Renewal == nil || stale) && expiry <= RenewBeforeMS+now {
		return s.startRenewal(ctx, state, rec)
	}
	if alarmKnown {
		if alarm != nil {
			return nil
		}
		return s.ScheduleRenewal(ctx, &rec)
	}
	stored, err := s.Store.Alarm(ctx, rec.ID)
	if err != nil {
		return err
	}
	if stored != nil {
		return nil
	}
	return s.ScheduleRenewal(ctx, &rec)
}

// ResumeOrphanedIssuance recovers issuance without a job (records restored from an export that did not include jobs);
// it only recovers attempts started earlier than graceMS so it does not collide with a job being added.
func (s *Service) ResumeOrphanedIssuance(ctx context.Context, graceMS uint64) (int, error) {
	now := s.Now()
	resumed := 0
	candidates, err := s.Store.IssuingTunnels(ctx)
	if err != nil {
		return 0, err
	}
	for index := range candidates {
		candidate := &candidates[index]
		entry := s.Entry(candidate.ID)
		state, err := s.LockFresh(ctx, entry)
		if err != nil {
			return resumed, err
		}
		rec := state.Record()
		if rec == nil {
			entry.Unlock()
			continue
		}
		current := *rec
		// Issuance abandoned earlier is left to the client to bind again, which adds a job; it is not worth a separate ACME order for each.
		old := func(started *string) bool {
			if started == nil {
				return false
			}
			value, ok := clock.ParseISO(*started)
			if !ok {
				return false
			}
			age := saturatingSub(now, value)
			return age >= graceMS && age < OrphanMaxAgeMS
		}
		issuing := current.Certificate != nil &&
			(current.Certificate.State.Type == protocol.CertificateIssuing ||
				current.Certificate.State.Type == protocol.CertificateChallenge)
		if issuing && old(current.CertificateStartedAt) && current.CertificateID != nil {
			exists, err := s.Store.JobExists(ctx, *current.CertificateID)
			if err != nil {
				entry.Unlock()
				return resumed, err
			}
			if !exists {
				if err := s.ensureIssuance(ctx, &current, store.JobIssue); err != nil {
					entry.Unlock()
					return resumed, err
				}
				resumed++
			}
		}
		if current.Renewal != nil {
			startedAt := current.Renewal.StartedAt
			if old(&startedAt) {
				exists, err := s.Store.JobExists(ctx, current.Renewal.CertificateID)
				if err != nil {
					entry.Unlock()
					return resumed, err
				}
				if !exists {
					if err := s.ensureIssuance(ctx, &current, store.JobRenew); err != nil {
						entry.Unlock()
						return resumed, err
					}
					resumed++
				}
			}
		}
		entry.Unlock()
	}
	return resumed, nil
}

// RetryFailedIssuance requeues first issuance that was abandoned too early on a transient error and handles
// pre-existing jobs stuck on a pending authorization.
//
// Requeued jobs start a new retry window, so they are requeued only once.
func (s *Service) RetryFailedIssuance(ctx context.Context) (int, error) {
	now := s.Now()
	requeued := 0
	seen := make(map[string]struct{})
	window := retry.RetryWindowMS / 2
	failed, err := s.Store.FailedIssueJobs(ctx, now-retryFailedMaxAge(now))
	if err != nil {
		return 0, err
	}
	for index := range failed {
		job := &failed[index]
		gaveUpEarly := job.UpdatedAt-job.CreatedAt < window
		if !gaveUpEarly {
			continue
		}
		if retry.ClassifyReason(job.LastError).Kind != retry.KindTransient {
			continue
		}
		if job.TunnelID == nil {
			continue
		}
		entry := s.Entry(*job.TunnelID)
		state, err := s.LockFresh(ctx, entry)
		if err != nil {
			return requeued, err
		}
		rec := state.Record()
		if rec == nil {
			entry.Unlock()
			continue
		}
		current := *rec
		waiting := !current.IsDeleted() &&
			current.CertificateID != nil && *current.CertificateID == job.CertificateID &&
			current.Certificate != nil && current.Certificate.ID == job.CertificateID &&
			current.Certificate.State.Type == protocol.CertificateFailed
		if !waiting {
			entry.Unlock()
			continue
		}
		requeuedJob, err := s.Store.RequeueFailedJob(ctx, job.CertificateID, now)
		if err != nil {
			entry.Unlock()
			return requeued, err
		}
		if !requeuedJob {
			entry.Unlock()
			continue
		}
		s.logInfo(ctx, "retrying certificate issuance that failed transiently",
			"tunnel", *job.TunnelID, "certificate", job.CertificateID, "reason", job.LastError)
		issuing := current
		issuing.Certificate = &protocol.CertificateInfo{
			ID:    job.CertificateID,
			State: protocol.CertificateState{Type: protocol.CertificateIssuing},
		}
		// If this fails, the job still runs and writes back when the certificate is ready.
		if err := s.save(ctx, state, issuing); err != nil {
			s.logWarn(ctx, "failed to show requeued issuance as issuing", "tunnel", *job.TunnelID, "error", err.Error())
		}
		seen[job.CertificateID] = struct{}{}
		requeued++
		entry.Unlock()
	}
	stuck, err := s.Store.AuthzPendingIssueJobs(ctx, AuthzPendingFixMS, now-retryFailedMaxAge(now))
	if err != nil {
		return requeued, err
	}
	for index := range stuck {
		job := &stuck[index]
		if _, ok := seen[job.CertificateID]; ok {
			continue
		}
		if job.TunnelID == nil {
			continue
		}
		entry := s.Entry(*job.TunnelID)
		state, err := s.LockFresh(ctx, entry)
		if err != nil {
			return requeued, err
		}
		rec := state.Record()
		if rec == nil {
			entry.Unlock()
			continue
		}
		current := *rec
		waiting := current.CertificateID != nil && *current.CertificateID == job.CertificateID &&
			current.Certificate != nil && current.Certificate.ID == job.CertificateID &&
			current.Certificate.State.Type != protocol.CertificateReady
		if !waiting {
			entry.Unlock()
			continue
		}
		requeuedJob, err := s.Store.RequeueJobQueuedBefore(ctx, job.CertificateID, AuthzPendingFixMS, now)
		if err != nil {
			entry.Unlock()
			return requeued, err
		}
		if !requeuedJob {
			entry.Unlock()
			continue
		}
		s.logInfo(ctx, "retrying certificate issuance stuck on a pending authorization",
			"tunnel", *job.TunnelID, "certificate", job.CertificateID, "status", job.Status, "reason", job.LastError)
		if current.Certificate.State.Type == protocol.CertificateFailed {
			issuing := current
			issuing.Certificate = &protocol.CertificateInfo{
				ID:    job.CertificateID,
				State: protocol.CertificateState{Type: protocol.CertificateIssuing},
			}
			if err := s.save(ctx, state, issuing); err != nil {
				s.logWarn(ctx, "failed to show requeued issuance as issuing", "tunnel", *job.TunnelID, "error", err.Error())
			}
		}
		requeued++
		entry.Unlock()
	}
	if requeued > 0 {
		s.jobAdded()
	}
	return requeued, nil
}

// retryFailedMaxAge returns now minus RetryFailedMaxAgeMS, saturating at zero.
func retryFailedMaxAge(now uint64) uint64 {
	if now <= RetryFailedMaxAgeMS {
		return 0
	}
	return now - RetryFailedMaxAgeMS
}

// pointer returns a pointer to value, for passing nullable arguments.
func pointer[T any](value T) *T {
	return &value
}
