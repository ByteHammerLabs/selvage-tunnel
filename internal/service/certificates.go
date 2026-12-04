package service

import (
	"context"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/analytics"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/retry"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// UpdateCertificate 记录一次签发的进度；tunnel 或证书已经对不上时返回 false，
// 对齐上游 update_certificate（Durable Object 的 updateCertificate）。
func (s *Service) UpdateCertificate(
	ctx context.Context,
	tunnelID string,
	certificateID string,
	input protocol.CertificateState,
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
			if err := s.save(ctx, state, renewed); err != nil {
				return false, err
			}
			s.announce("certificate_changed", tunnelID)
			if err := s.ScheduleRenewal(ctx, &renewed); err != nil {
				return false, err
			}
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
			if err := s.save(ctx, state, cleared); err != nil {
				return false, err
			}
			if err := s.setAlarm(ctx, tunnelID, pointer(now+RenewalRetryMS)); err != nil {
				return false, err
			}
		default:
		}
		return true, nil
	}
	if current.CertificateID == nil || *current.CertificateID != certificateID {
		return false, nil
	}
	updated := current
	updated.Certificate = &protocol.CertificateInfo{ID: certificateID, State: input}
	if err := s.save(ctx, state, updated); err != nil {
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

// WantsCertificate 报告 tunnel 是否仍在等这张证书：它存在、未删除，且证书是当前的或它的续期，
// 对齐上游 wants_certificate。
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

// setAlarm 写续期 alarm 并唤醒 alarm 循环，对齐上游 set_alarm。
func (s *Service) setAlarm(ctx context.Context, id string, at *uint64) error {
	if err := s.Store.SetAlarm(ctx, id, at); err != nil {
		return err
	}
	s.alarmSet()
	return nil
}

// ScheduleRenewal 按当前证书的到期时间安排续期 alarm，对齐上游 schedule_renewal。
func (s *Service) ScheduleRenewal(ctx context.Context, rec *record.StoredTunnel) error {
	if rec.IsDeleted() {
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
	return s.setAlarm(ctx, rec.ID, &at)
}

// isActive 报告 tunnel 是否活跃：本机有桥接，或最近 ActiveWindowMS 内连过，
// 对齐上游 is_active。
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

// Alarm 是续期 alarm：在活跃 tunnel 的证书到期前不久发起续期，对齐上游 alarm。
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

// startRenewal 用存下的 CSR 再签一张证书；当前证书在它就绪前继续服务，对齐上游 start_renewal。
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
		if err := s.save(ctx, state, rec); err != nil {
			return err
		}
		return s.setAlarm(ctx, rec.ID, pointer(s.Now()+RenewalRetryMS))
	}
	return nil
}

// onAttached 在连接时按到期时间续期（覆盖闲置后又回来的 tunnel），
// 并为没有 alarm 的 tunnel 补一条，对齐上游 on_attached。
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

// ResumeOrphanedIssuance 恢复没有 job 的签发（从导出恢复、而导出不含 job 的记录），
// 只恢复开始时间早于 graceMS 的，免得与正在添加的 job 相撞，对齐上游 resume_orphaned_issuance。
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
		// 更早的签发已被放弃（恢复它的客户端会重新 bind，顺带加 job），不值得各来一次 ACME order。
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

// RetryFailedIssuance 把「在瞬时错误上过早放弃」的首张签发重新排队，并处理卡在
// pending authorization 上的历史 job，对齐上游 retry_failed_issuance。
//
// 重排后的 job 会重新开始一个重试窗口，因此只重排一次。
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
		// 万一这里失败，job 仍会跑，并在证书就绪时写回。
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

// retryFailedMaxAge 返回 now 减去 RetryFailedMaxAgeMS，按 saturating 语义处理下溢。
func retryFailedMaxAge(now uint64) uint64 {
	if now <= RetryFailedMaxAgeMS {
		return 0
	}
	return now - RetryFailedMaxAgeMS
}

// pointer 返回 value 的指针，便于传可空参数。
func pointer[T any](value T) *T {
	return &value
}
