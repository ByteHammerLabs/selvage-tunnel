package jobs

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/retry"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// FireDueAlarms 对齐上游 `fire_due_alarms`：触发到期的续期 alarm，返回触发条数。
func FireDueAlarms(ctx context.Context, svc *service.Service) (int, error) {
	fired, _, err := FireDueAlarmsAndNext(ctx, svc)
	return fired, err
}

// FireDueAlarmsAndNext 对齐上游 `fire_due_alarms_and_next`：触发到期 alarm，并给出下一个 alarm 的时间。
func FireDueAlarmsAndNext(ctx context.Context, svc *service.Service) (int, *uint64, error) {
	due, next, err := svc.Store.TakeDueAlarmsAndNext(ctx, svc.Now())
	if err != nil {
		return 0, nil, err
	}
	for _, id := range due {
		if err := svc.Alarm(ctx, id); err != nil {
			// 等同上游「Durable Object alarm 抛错」：过一分钟再试。
			svc.LogError(ctx, "renewal alarm failed", "error", err, "tunnel", id)
			at := svc.Now() + clock.MinuteMS
			if err := svc.Store.SetAlarm(ctx, id, &at); err != nil {
				return 0, nil, err
			}
		}
	}
	// 失败的 alarm 已在一分钟外重设，晚于「下一个」被读出。
	if len(due) > 0 {
		at := svc.Now() + clock.MinuteMS
		if next != nil && *next < at {
			at = *next
		}
		next = &at
	}
	return len(due), next, nil
}

// RunAlarms 对齐上游 `run_alarms`：永远触发到期续期 alarm。
func RunAlarms(ctx context.Context, svc *service.Service) {
	for {
		_, next, err := FireDueAlarmsAndNext(ctx, svc)
		if err != nil {
			svc.LogError(ctx, "renewal alarms failed", "error", err)
			next = nil
		}
		wait := pollWait()
		if next != nil {
			if remaining := saturatingSub(*next, svc.Now()); remaining < wait {
				wait = remaining
			}
		}
		if wait < 100 {
			wait = 100
		}
		timer := time.NewTimer(time.Duration(wait) * time.Millisecond)
		select {
		case <-timer.C:
		case <-svc.Alarms:
			timer.Stop()
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}
}

// RunSweeper 对齐上游 `run_sweeper`：按心跳周期扫描静默的桥。
func RunSweeper(ctx context.Context, svc *service.Service) {
	ticker := time.NewTicker(time.Duration(protocol.HeartbeatMS) * time.Millisecond)
	defer ticker.Stop()
	for {
		// 首个 tick 立即到来（上游 `interval.tick()` 同义）。
		if err := svc.Sweep(ctx); err != nil {
			svc.LogError(ctx, "bridge sweep failed", "error", err)
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
	}
}

// RunReconcile 对齐上游 `run_reconcile`：每五分钟接管孤儿签发、清理限流、重排瞬时失败的签发。
func RunReconcile(ctx context.Context, svc *service.Service) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		// 首个 tick 立即到来（上游 `interval.tick()` 同义）。
		reconcileOnce(ctx, svc)
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
	}
}

// reconcileOnce 是 `run_reconcile` 循环体的一轮，顺序与上游一致。
func reconcileOnce(ctx context.Context, svc *service.Service) {
	switch resumed, err := svc.ResumeOrphanedIssuance(ctx, OrphanGraceMS); {
	case err != nil:
		svc.LogError(ctx, "resuming certificate issuance failed", "error", err)
	case resumed > 0:
		svc.LogInfo(ctx, "resumed certificate issuance without a job", "resumed", resumed)
	}
	switch pruned, err := svc.Store.PruneRateLimits(ctx, svc.Now()); {
	case err != nil:
		svc.LogWarn(ctx, "pruning rate limits failed", "error", err)
	case pruned > 0:
		svc.LogDebug(ctx, "pruned rate limits", "pruned", pruned)
	}
	switch requeued, err := svc.RetryFailedIssuance(ctx); {
	case err != nil:
		svc.LogError(ctx, "queueing failed certificate issuance again failed", "error", err)
	case requeued > 0:
		svc.LogInfo(ctx, "queued transiently failed certificate issuance again", "requeued", requeued)
	}
}

// DNSProvider 对齐上游 `crate::dns::DnsProvider::sweep`：
// 删除 `domain` 下早于 `before`、且不在 `inFlight` 里的 `_acme-challenge` 记录，最多 `limit` 条，
// 每删一条停顿 `pause`。返回删除条数。
type DNSProvider interface {
	Sweep(
		ctx context.Context,
		domain string,
		before uint64,
		inFlight map[string]struct{},
		limit int,
		pause time.Duration,
	) (int, error)
}

// RunDNSSweeper 对齐上游 `run_dns_sweeper`：每台机器轮流、间隔抖动地清理遗留的挑战记录。
func RunDNSSweeper(ctx context.Context, jobs *Jobs) {
	if jobs.DNS == nil {
		return
	}
	for {
		sleep := DNSSweepEveryMS/2 + uint64(retry.Jitter()*float64(DNSSweepEveryMS))
		timer := time.NewTimer(time.Duration(sleep) * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
		if jobs.stopping.Load() {
			return
		}
		swept, err := SweepDNS(ctx, jobs, jobs.DNS)
		switch {
		case err != nil:
			jobs.Service.LogWarn(ctx, "sweeping DNS challenge records failed", "error", chainText(err))
		case swept != nil && *swept > 0:
			jobs.Service.LogInfo(ctx, "deleted leftover DNS challenge records", "swept", *swept)
		}
	}
}

// SweepDNS 对齐上游 `sweep_dns`：本机持清扫租约时做一次清扫；别的机器持有时返回 nil。
func SweepDNS(ctx context.Context, jobs *Jobs, dns DNSProvider) (*int, error) {
	svc := jobs.Service
	db := svc.Store
	now := svc.Now()
	current, err := db.Meta(ctx, DNSSweeperKey)
	if err != nil {
		return nil, err
	}
	if current != nil {
		owner, until, ok := strings.Cut(*current, " ")
		if ok && owner != jobs.Owner && parseUint(until) > now {
			return nil, nil
		}
	}
	lease := jobs.Owner + " " + strconv.FormatUint(now+2*DNSSweepEveryMS, 10)
	swapped, err := db.SwapMeta(ctx, DNSSweeperKey, current, lease)
	if err != nil {
		return nil, err
	}
	if !swapped {
		return nil, nil
	}
	identifiers, err := db.LeasedJobIdentifiers(ctx, now)
	if err != nil {
		return nil, err
	}
	inFlight := make(map[string]struct{}, len(identifiers))
	for _, identifier := range identifiers {
		name := identifier
		for strings.HasPrefix(name, "*.") {
			name = name[2:]
		}
		inFlight["_acme-challenge."+lowerASCII(name)] = struct{}{}
	}
	swept, err := dns.Sweep(ctx, lowerASCII(svc.Domain), saturatingSub(now, DNSSweepAgeMS), inFlight,
		DNSSweepLimit, 250*time.Millisecond)
	if err != nil {
		return nil, err
	}
	return &swept, nil
}
