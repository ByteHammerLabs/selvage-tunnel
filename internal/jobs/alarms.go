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

// FireDueAlarms fires due renewal alarms and returns how many fired.
func FireDueAlarms(ctx context.Context, svc *service.Service) (int, error) {
	fired, _, err := FireDueAlarmsAndNext(ctx, svc)
	return fired, err
}

// FireDueAlarmsAndNext fires due alarms and returns the next alarm time.
func FireDueAlarmsAndNext(ctx context.Context, svc *service.Service) (int, *uint64, error) {
	due, next, err := svc.Store.TakeDueAlarmsAndNext(ctx, svc.Now())
	if err != nil {
		return 0, nil, err
	}
	for _, id := range due {
		if err := svc.Alarm(ctx, id); err != nil {
			// Like a failing alarm in the durable object: retry in a minute.
			svc.LogError(ctx, "renewal alarm failed", "error", err, "tunnel", id)
			at := svc.Now() + clock.MinuteMS
			if err := svc.Store.SetAlarm(ctx, id, &at); err != nil {
				return 0, nil, err
			}
		}
	}
	// Failed alarms were rescheduled a minute out, later than the "next" that was read.
	if len(due) > 0 {
		at := svc.Now() + clock.MinuteMS
		if next != nil && *next < at {
			at = *next
		}
		next = &at
	}
	return len(due), next, nil
}

// RunAlarms always fires due renewal alarms.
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

// RunSweeper scans for silent bridges on the heartbeat period.
func RunSweeper(ctx context.Context, svc *service.Service) {
	ticker := time.NewTicker(time.Duration(protocol.HeartbeatMS) * time.Millisecond)
	defer ticker.Stop()
	for {
		// The first tick arrives immediately.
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

// RunReconcile every five minutes takes over orphaned issuance, prunes rate limits, and requeues transiently failed issuance.
func RunReconcile(ctx context.Context, svc *service.Service) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		// The first tick arrives immediately.
		reconcileOnce(ctx, svc)
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
	}
}

// reconcileOnce is one pass of the reconcile loop.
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

// DNSProvider is the DNS sweeping surface:
// it deletes `_acme-challenge` records under `domain` older than `before` that are not in `inFlight`,
// up to `limit`, pausing `pause` between deletions. It returns the number deleted.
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

// RunDNSSweeper cleans up leftover challenge records, alternating across machines with jittered intervals.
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

// SweepDNS performs one sweep when this machine holds the sweep lease; it returns nil when another machine holds it.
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
