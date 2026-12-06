package jobs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/acme"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/csr"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/retry"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/rustdebug"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// Attempts is the attempt limit for failures whose retryability is unknown;
// known transient failures retry according to `retry.RetryWindowMS`.
const Attempts uint32 = 3

// persistFailed is the fixed error text for "the tunnel or certificate no longer matches" during challenge reporting.
const persistFailed = "Failed to persist certificate state: tunnel or certificate not found"

// OrphanGraceMS is how long an issuance without a job waits before `Service.ResumeOrphanedIssuance` takes it over.
const OrphanGraceMS uint64 = 15 * clock.MinuteMS

// PollMS is the database recheck interval for the job runner and alarm loop when nothing wakes them earlier (plus up to the same amount of jitter).
const PollMS uint64 = 30_000

// CA cool-down: after this many consecutive CA-facing failures (or one rate limit), new issuance pauses,
// starting at one minute and doubling up to one hour on continued failure.
const (
	CooldownFailures  uint32 = 5
	CooldownMinMS     uint64 = clock.MinuteMS
	CooldownMaxMS     uint64 = clock.HourMS
	CooldownKey              = "ca_cooldown"
	CooldownRefreshMS uint64 = 15_000
)

// ReleaseWait is the cleanup time given to running attempts during shutdown; leases are released unconditionally afterward.
const ReleaseWait = 15 * time.Second

// DNS sweep parameters: frequency, minimum record age, per-run deletion limit, and the lease key in `meta`.
const (
	DNSSweepEveryMS uint64 = 10 * clock.MinuteMS
	DNSSweepAgeMS   uint64 = clock.HourMS
	DNSSweepLimit          = 1_000
	DNSSweeperKey          = "dns_sweeper"
)

// caTrouble reports whether a failure class points at the CA itself rather than a tunnel request or the DNS provider.
func caTrouble(class string) bool {
	switch class {
	case "network", "timeout", "http_5xx", "http_429", "bad_body", "nonce", "bad_nonce":
		return true
	}
	return false
}

// Cooldown is this machine's view of the CA cool-down.
type Cooldown struct {
	// Failures is the number of consecutive CA-facing failures since the last success or cool-down.
	Failures uint32
	// CooldownMS is the previous cool-down length; it resets to zero after a success.
	CooldownMS uint64
	// Until is the current issuance pause deadline (Unix milliseconds).
	Until uint64
}

// Failed records a failure classified as `class` and reports whether a cool-down started.
func (c *Cooldown) Failed(class string, retryAfterMS *uint64, now uint64) bool {
	if !caTrouble(class) {
		return false
	}
	c.Failures++
	if class != "http_429" && c.Failures < CooldownFailures {
		return false
	}
	if c.CooldownMS == 0 {
		c.CooldownMS = CooldownMinMS
	} else if c.CooldownMS > CooldownMaxMS/2 {
		c.CooldownMS = CooldownMaxMS
	} else {
		c.CooldownMS *= 2
	}
	wait := uint64(0)
	if retryAfterMS != nil {
		wait = *retryAfterMS
		if wait > CooldownMaxMS {
			wait = CooldownMaxMS
		}
	}
	if wait < c.CooldownMS {
		wait = c.CooldownMS
	}
	if until := saturatingAdd(now, wait); until > c.Until {
		c.Until = until
	}
	c.Failures = 0
	return true
}

// Succeeded records a success: the CA recovered. It reports whether a cool-down was active.
func (c *Cooldown) Succeeded() bool {
	was := c.CooldownMS > 0
	*c = Cooldown{}
	return was
}

// Encode renders the shared state as `<until> <cooldown>`.
func (c Cooldown) Encode() string {
	return fmt.Sprintf("%d %d", c.Until, c.CooldownMS)
}

// Merge merges shared state: the later deadline and the longer cool-down.
func (c *Cooldown) Merge(stored string) {
	fields := strings.Split(stored, " ")
	until := uint64(0)
	cooldown := uint64(0)
	if len(fields) > 0 {
		until = parseUint(fields[0])
	}
	if len(fields) > 1 {
		cooldown = parseUint(fields[1])
	}
	if until > c.Until {
		c.Until = until
	}
	if cooldown > c.CooldownMS {
		c.CooldownMS = cooldown
	}
}

// Jobs is this process's job scheduler, leases, and cool-down state.
type Jobs struct {
	// Service is the certificate state machine and persistence entry point.
	Service *service.Service
	// Issuer performs one job's issuance.
	Issuer Issuer
	// Concurrency is the maximum number of jobs running at once (at least 1).
	Concurrency int
	// RetryDelayMS is the delay before the second attempt; it doubles after that.
	RetryDelayMS uint64
	// Server, when non-nil, installs and stores the API domain certificate.
	Server *ServerCertificates
	// DNS, when non-nil, participates in DNS sweeping.
	DNS DNSProvider
	// Owner is this process's name on job leases.
	Owner string

	runningMu sync.Mutex
	running   map[string]store.JobKind

	cooldownMu     sync.Mutex
	cooldown       Cooldown
	cooldownReadAt uint64

	stopping atomic.Bool

	tasks  sync.WaitGroup
	doneCh chan struct{}
}

// LeaseOwner returns this process's lease name: the Fly machine ID (so a restart can immediately reclaim its jobs), or a random name.
func LeaseOwner() string {
	if id := os.Getenv("FLY_MACHINE_ID"); id != "" {
		return id
	}
	return "process-" + crypto.UUID()
}

// New returns a scheduler with a minimum concurrency of 1 and a lease name from LeaseOwner.
func New(
	svc *service.Service,
	issuer Issuer,
	concurrency int,
	retryDelayMS uint64,
	server *ServerCertificates,
) *Jobs {
	if concurrency < 1 {
		concurrency = 1
	}
	return &Jobs{
		Service:      svc,
		Issuer:       issuer,
		Concurrency:  concurrency,
		RetryDelayMS: retryDelayMS,
		Server:       server,
		Owner:        LeaseOwner(),
		running:      make(map[string]store.JobKind),
		doneCh:       make(chan struct{}, 1),
	}
}

// Run always starts due jobs, up to Concurrency in parallel.
func (j *Jobs) Run(ctx context.Context) {
	for {
		next, err := j.StartDue(ctx)
		if err != nil {
			j.Service.LogError(ctx, "failed to start certificate jobs", "error", err)
			next = nil
		}
		wait := pollWait()
		if next != nil {
			if remaining := saturatingSub(*next, j.Service.Now()); remaining < wait {
				wait = remaining
			}
		}
		if wait < 50 {
			wait = 50
		}
		timer := time.NewTimer(time.Duration(wait) * time.Millisecond)
		select {
		case <-timer.C:
		case <-j.Service.Jobs:
			timer.Stop()
		case <-j.doneCh:
			timer.Stop()
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}
}

// StartDue claims and starts due jobs while slots are free,
// returning the next time a not-yet-due job may be ready.
func (j *Jobs) StartDue(ctx context.Context) (*uint64, error) {
	j.runningMu.Lock()
	running := len(j.running)
	j.runningMu.Unlock()
	if j.stopping.Load() {
		return nil, nil
	}
	if running >= j.Concurrency {
		return nil, nil
	}
	db := j.Service.Store
	limit := j.Concurrency + running + 1
	now := j.Service.Now()
	schedule, err := db.JobSchedule(ctx, j.Owner, now, limit)
	if err != nil {
		return nil, err
	}
	var next *uint64
	for _, entry := range schedule {
		if entry.ReadyAt > now {
			value := entry.ReadyAt
			next = &value
			break
		}
	}
	if next == nil && len(schedule) == limit {
		value := now + 1_000
		next = &value
	}
	coolingUntil := j.coolingUntil(ctx, now)
	cooling := coolingUntil > now
	if cooling {
		if next == nil || coolingUntil < *next {
			value := coolingUntil
			next = &value
		}
	}
	for _, entry := range schedule {
		if entry.ReadyAt > now {
			continue
		}
		id := entry.CertificateID
		kind := entry.Kind
		{
			j.runningMu.Lock()
			if len(j.running) >= j.Concurrency {
				j.runningMu.Unlock()
				break
			}
			issuing := 0
			for _, runningKind := range j.running {
				if runningKind == store.JobIssue {
					issuing++
				}
			}
			if kind == store.JobIssue && issuing >= j.IssueSlots() {
				j.runningMu.Unlock()
				continue
			}
			if cooling && (kind == store.JobIssue || len(j.running) > issuing) {
				j.runningMu.Unlock()
				continue
			}
			if _, exists := j.running[id]; exists {
				j.runningMu.Unlock()
				continue
			}
			j.running[id] = kind
			j.runningMu.Unlock()
		}
		job, err := db.ClaimJob(ctx, id, j.Owner, j.Service.Now())
		if err != nil {
			j.forgetRunning(id)
			return next, err
		}
		if job == nil {
			j.forgetRunning(id)
			continue
		}
		j.tasks.Add(1)
		go j.runJob(context.WithoutCancel(ctx), job)
	}
	return next, nil
}

// runJob is the goroutine body for one job: execute it, clean up the running table, and wake the runner.
func (j *Jobs) runJob(ctx context.Context, job *store.Job) {
	defer j.tasks.Done()
	id := job.CertificateID
	if err := j.Execute(ctx, job); err != nil {
		j.Service.LogError(ctx, "certificate job failed to record its result",
			"error", err, "certificate", id)
	}
	j.forgetRunning(id)
	select {
	case j.doneCh <- struct{}{}:
	default:
	}
}

// forgetRunning removes a job from the running table.
func (j *Jobs) forgetRunning(id string) {
	j.runningMu.Lock()
	delete(j.running, id)
	j.runningMu.Unlock()
}

// coolingUntil returns the CA cool-down deadline (in the past when there is none);
// shared state may be up to `CooldownRefreshMS` stale.
func (j *Jobs) coolingUntil(ctx context.Context, now uint64) uint64 {
	j.cooldownMu.Lock()
	local := j.cooldown
	readAt := j.cooldownReadAt
	j.cooldownMu.Unlock()
	if saturatingSub(now, readAt) < CooldownRefreshMS {
		return local.Until
	}
	stored, err := j.Service.Store.Meta(ctx, CooldownKey)
	if err != nil {
		j.Service.LogWarn(ctx, "reading the CA cool-down failed", "error", err)
		return local.Until
	}
	j.cooldownMu.Lock()
	if stored != nil {
		j.cooldown.Merge(*stored)
	}
	j.cooldownReadAt = now
	until := j.cooldown.Until
	j.cooldownMu.Unlock()
	return until
}

// cooldownOutcome feeds an attempt result into the CA cool-down
// and shares changes with all machines.
func (j *Jobs) cooldownOutcome(ctx context.Context, cause error) {
	now := j.Service.Now()
	var shared *string
	j.cooldownMu.Lock()
	if cause == nil {
		if j.cooldown.Succeeded() {
			value := j.cooldown.Encode()
			shared = &value
		}
	} else {
		class := ErrorClass(cause)
		var retryAfterMS *uint64
		var problem *retry.Problem
		if errors.As(cause, &problem) && problem.RetryAfter != nil {
			value := uint64(problem.RetryAfter.Milliseconds())
			retryAfterMS = &value
		}
		if j.cooldown.Failed(class, retryAfterMS, now) {
			acmeCooldown()
			j.Service.LogWarn(ctx, "the CA keeps failing; pausing new certificate issuance",
				"cooldown_ms", j.cooldown.CooldownMS,
				"until", clock.ISO(j.cooldown.Until),
				"error_class", class)
			value := j.cooldown.Encode()
			shared = &value
		}
	}
	j.cooldownMu.Unlock()
	if shared == nil {
		return
	}
	if err := j.Service.Store.SetMeta(ctx, CooldownKey, *shared); err != nil {
		j.Service.LogWarn(ctx, "sharing the CA cool-down failed", "error", err)
	}
}

// IssueSlots is the concurrency available to first issuance, reserving one slot for renewal.
func (j *Jobs) IssueSlots() int {
	if j.Concurrency > 1 {
		return j.Concurrency - 1
	}
	return j.Concurrency
}

// Stop stops starting new jobs during shutdown and ends running attempts
// (each attempt deletes its challenge records first, so an interrupted run leaves nothing behind).
func (j *Jobs) Stop() {
	j.stopping.Store(true)
	j.Issuer.Stop()
}

// Release waits for this process's attempts to clean up during shutdown (up to `ReleaseWait`),
// then releases leases so another machine can take over immediately.
func (j *Jobs) Release(ctx context.Context) {
	deadline := time.Now().Add(ReleaseWait)
	for j.runningCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if err := j.Service.Store.ReleaseLeases(ctx, j.Owner); err != nil {
		j.Service.LogWarn(ctx, "releasing job leases failed", "error", err)
	}
}

// runningCount returns the number of jobs in the running table.
func (j *Jobs) runningCount() int {
	j.runningMu.Lock()
	defer j.runningMu.Unlock()
	return len(j.running)
}

// RunDue runs every due job to completion; it is meant for tests.
func (j *Jobs) RunDue(ctx context.Context) (int, error) {
	due, err := j.Service.Store.ClaimDueJobs(ctx, j.Owner, j.Service.Now(), 100)
	if err != nil {
		return 0, err
	}
	count := len(due)
	for index := range due {
		if err := j.Execute(ctx, &due[index]); err != nil {
			return 0, err
		}
	}
	return count, nil
}

// Execute runs one attempt of a job and performs the follow-up actions.
func (j *Jobs) Execute(ctx context.Context, job *store.Job) error {
	svc := j.Service
	tunnel := job.TunnelID
	certificateID := job.CertificateID
	kind := job.Kind
	owner := j.Owner
	started := time.Now()
	if err := j.permitted(job); err != nil {
		return j.refuse(ctx, job, err.Error(), started)
	}
	if !j.wanted(ctx, job) {
		return j.abandon(ctx, job, nil, started)
	}
	attemptCtx, cancelAttempt := context.WithCancel(ctx)
	defer cancelAttempt()
	issue := j.issue(attemptCtx, job, tunnel, certificateID, kind)
	renew := time.NewTicker(time.Duration(store.LeaseMS/3) * time.Millisecond)
	defer renew.Stop()
	var issued *Issued
	var issueErr error
wait:
	for {
		select {
		case result := <-issue:
			issued, issueErr = result.issued, result.err
			break wait
		case <-renew.C:
			extended, err := svc.Store.ExtendLease(ctx, job.CertificateID, owner, svc.Now())
			if err != nil {
				svc.LogWarn(ctx, "extending a job lease failed", "error", err, "certificate", job.CertificateID)
				cancelAttempt()
				return nil
			}
			if !extended {
				svc.LogWarn(ctx, "lost the lease on a certificate job", "certificate", job.CertificateID)
				cancelAttempt()
				return nil
			}
		}
	}
	extended, extendErr := svc.Store.ExtendLease(ctx, job.CertificateID, owner, svc.Now())
	if extendErr != nil || !extended {
		if extendErr != nil {
			svc.LogWarn(ctx, "extending a job lease failed", "error", extendErr, "certificate", job.CertificateID)
		} else {
			svc.LogWarn(ctx, "lost the lease on a certificate job; not recording its result",
				"certificate", job.CertificateID)
		}
		return nil
	}
	now := svc.Now()
	if isStopped(issueErr) {
		svc.LogInfo(ctx, "certificate issuance stopped for shutdown", "certificate", job.CertificateID)
		return nil
	}
	j.cooldownOutcome(ctx, issueErr)
	if issueErr == nil {
		acmeAttempt(kind.String(), "success", started)
		switch {
		case kind == store.JobServer:
			if j.Server != nil {
				if err := j.Server.Installed(ctx, job, issued); err != nil {
					return err
				}
			}
		case tunnel != nil:
			state := protocol.CertificateState{
				Type:        protocol.CertificateReady,
				Certificate: issued.Certificate,
				Chain:       issued.Chain,
				Expiry:      issued.Expiry,
			}
			updated, err := svc.UpdateCertificateOwned(ctx, *tunnel, job.CertificateID, owner, state)
			if errors.Is(err, store.ErrLeaseLost) {
				svc.LogWarn(ctx, "lost the lease on a certificate job; not recording its result",
					"certificate", job.CertificateID)
				return nil
			}
			if err != nil {
				return err
			}
			if !updated {
				svc.LogWarn(ctx, "issued certificate is no longer wanted",
					"tunnel", *tunnel, "certificate", job.CertificateID)
			}
		}
		_, err := svc.Store.FinishJob(ctx, job.CertificateID, owner, "done", nil, now)
		return err
	}
	reason := chainText(issueErr)
	if strings.Contains(reason, persistFailed) || !j.wanted(ctx, job) {
		return j.abandon(ctx, job, &reason, started)
	}
	errorClass := ErrorClass(issueErr)
	status := problemOnlyStatus(issueErr)
	svc.LogWarn(ctx, "certificate issuance attempt failed",
		"certificate", job.CertificateID,
		"tunnel", tunnelText(tunnel),
		"kind", kind.String(),
		"attempt", job.Attempts+1,
		"error_class", errorClass,
		"status", statusText(status),
		"error", reason)
	acmeFailure(kind.String(), errorClass)
	attempts := job.Attempts + 1
	class := retry.Classify(issueErr)
	if at, ok := retry.NextAttempt(class, attempts, j.RetryDelayMS, job.CreatedAt, now, retry.Jitter()); ok {
		acmeAttempt(kind.String(), "retry", started)
		svc.LogInfo(ctx, "retrying certificate issuance",
			"certificate", job.CertificateID,
			"attempt", attempts,
			"class", classText(class),
			"error_class", errorClass,
			"in_ms", saturatingSub(at, now))
		_, err := svc.Store.RetryJob(ctx, job.CertificateID, owner, attempts, at, reason, now)
		return err
	}
	acmeAttempt(kind.String(), "failed", started)
	svc.LogError(ctx, "certificate issuance gave up",
		"certificate", job.CertificateID,
		"tunnel", tunnelText(tunnel),
		"kind", kind.String(),
		"attempt", attempts,
		"class", classText(class),
		"error_class", errorClass,
		"status", statusText(status),
		"error", reason)
	if (kind == store.JobIssue || kind == store.JobRenew) && tunnel != nil {
		state := protocol.CertificateState{
			Type:   protocol.CertificateFailed,
			Reason: PublicReason(issueErr),
		}
		if _, err := svc.UpdateCertificateOwned(ctx, *tunnel, job.CertificateID, owner, state); err != nil {
			if errors.Is(err, store.ErrLeaseLost) {
				return nil
			}
			return err
		}
	}
	_, err := svc.Store.FinishJob(ctx, job.CertificateID, owner, "failed", &reason, now)
	return err
}

// issueResult is the result of the issuance goroutine.
type issueResult struct {
	issued *Issued
	err    error
}

// issue runs one issuance in a goroutine and wires challenge reporting to UpdateCertificate.
// It runs the issuer with a callback that persists challenge state.
func (j *Jobs) issue(
	ctx context.Context,
	job *store.Job,
	tunnel *string,
	certificateID string,
	kind store.JobKind,
) <-chan issueResult {
	results := make(chan issueResult, 1)
	go func() {
		issued, err := j.Issuer.Issue(ctx, job.Identifiers, job.CSR,
			func(challenge Challenge) error {
				// Only first issuance displays the challenge; renewal keeps showing the current certificate.
				if kind != store.JobIssue || tunnel == nil {
					return nil
				}
				state := protocol.CertificateState{
					Type:  protocol.CertificateChallenge,
					Token: challenge.Token,
					Key:   challenge.Key,
				}
				updated, err := j.Service.UpdateCertificateOwned(ctx, *tunnel, certificateID, j.Owner, state)
				if err != nil {
					return err
				}
				if !updated {
					return errors.New(persistFailed)
				}
				return nil
			})
		results <- issueResult{issued: issued, err: err}
	}()
	return results
}

// permitted checks that a job requests only the names it may have (nil means allowed).
func (j *Jobs) permitted(job *store.Job) error {
	domain := lowerASCII(j.Service.Domain)
	switch {
	case (job.Kind == store.JobIssue || job.Kind == store.JobRenew) && job.TunnelID != nil:
		return csr.CheckTunnelRequest(*job.TunnelID, domain, job.Identifiers, job.CSR)
	case job.Kind == store.JobServer && job.TunnelID == nil:
		namesDomain := func(names []string) bool {
			return len(names) == 1 && eqIgnoreASCII(names[0], domain)
		}
		request, ok := csr.Parse(job.CSR)
		if !ok {
			return errors.New("the CSR does not parse or verify")
		}
		if namesDomain(job.Identifiers) && namesDomain(request.Identifiers) {
			return nil
		}
		return fmt.Errorf("a server certificate for %s is not for %s", rustdebug.List(job.Identifiers), domain)
	}
	return errors.New("a tunnel certificate without a tunnel")
}

// refuse ends a job that requested names it may not have, without placing any order.
func (j *Jobs) refuse(ctx context.Context, job *store.Job, reason string, started time.Time) error {
	acmeAttempt(job.Kind.String(), "refused", started)
	j.Service.LogError(ctx, "refused a certificate job for names it may not have",
		"certificate", job.CertificateID,
		"tunnel", tunnelText(job.TunnelID),
		"kind", job.Kind.String(),
		"identifiers", job.Identifiers,
		"reason", reason)
	reason = "Certificate request refused: " + reason
	if (job.Kind == store.JobIssue || job.Kind == store.JobRenew) && job.TunnelID != nil {
		state := protocol.CertificateState{
			Type:   protocol.CertificateFailed,
			Reason: reason,
		}
		if _, err := j.Service.UpdateCertificateOwned(ctx, *job.TunnelID, job.CertificateID, j.Owner, state); err != nil {
			if errors.Is(err, store.ErrLeaseLost) {
				return nil
			}
			return err
		}
	}
	_, err := j.Service.Store.FinishJob(ctx, job.CertificateID, j.Owner, "failed", &reason, j.Service.Now())
	return err
}

// wanted reports whether the job's tunnel still wants this certificate; a read failure is treated as still wanted.
func (j *Jobs) wanted(ctx context.Context, job *store.Job) bool {
	if (job.Kind != store.JobIssue && job.Kind != store.JobRenew) || job.TunnelID == nil {
		return true
	}
	wanted, err := j.Service.WantsCertificate(ctx, *job.TunnelID, job.CertificateID)
	if err != nil {
		j.Service.LogWarn(ctx, "checking whether a certificate is still wanted failed",
			"error", err, "tunnel", *job.TunnelID, "certificate", job.CertificateID)
		return true
	}
	return wanted
}

// abandon ends a job nobody wants anymore; it is not counted as a failure.
func (j *Jobs) abandon(ctx context.Context, job *store.Job, reason *string, started time.Time) error {
	acmeAttempt(job.Kind.String(), "abandoned", started)
	j.Service.LogInfo(ctx, "certificate is no longer wanted; abandoning its issuance",
		"certificate", job.CertificateID,
		"tunnel", tunnelText(job.TunnelID),
		"kind", job.Kind.String())
	_, err := j.Service.Store.FinishJob(ctx, job.CertificateID, j.Owner, "abandoned", reason, j.Service.Now())
	return err
}

// pollWait returns PollMS plus up to the same amount of jitter, spreading polls across machines.
func pollWait() uint64 {
	return PollMS + uint64(retry.Jitter()*float64(PollMS))
}

// saturatingSub is saturating subtraction.
func saturatingSub(value, other uint64) uint64 {
	if value < other {
		return 0
	}
	return value - other
}

// saturatingAdd is saturating addition.
func saturatingAdd(value, other uint64) uint64 {
	if value > math.MaxUint64-other {
		return math.MaxUint64
	}
	return value + other
}

// parseUint parses a decimal uint64, returning 0 on any failure.
func parseUint(text string) uint64 {
	value := uint64(0)
	if text == "" {
		return 0
	}
	for index := 0; index < len(text); index++ {
		character := text[index]
		if character < '0' || character > '9' {
			return 0
		}
		value = value*10 + uint64(character-'0')
	}
	return value
}

// lowerASCII folds ASCII letters only.
func lowerASCII(value string) string {
	bytes := []byte(value)
	for index, character := range bytes {
		if character >= 'A' && character <= 'Z' {
			bytes[index] = character + ('a' - 'A')
		}
	}
	return string(bytes)
}

// eqIgnoreASCII compares two strings ignoring ASCII case.
func eqIgnoreASCII(left string, right string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := 0; index < len(left); index++ {
		leftByte := left[index]
		rightByte := right[index]
		if leftByte >= 'A' && leftByte <= 'Z' {
			leftByte += 'a' - 'A'
		}
		if rightByte >= 'A' && rightByte <= 'Z' {
			rightByte += 'a' - 'A'
		}
		if leftByte != rightByte {
			return false
		}
	}
	return true
}

// tunnelText renders a nullable tunnel ID as a log value (nil stays nil).
func tunnelText(tunnel *string) any {
	if tunnel == nil {
		return nil
	}
	return *tunnel
}

// statusText renders a nullable status code as a log value (nil stays nil).
func statusText(status *uint16) any {
	if status == nil {
		return nil
	}
	return *status
}

// classText renders a retry class as a log value, matching its Debug output.
func classText(class retry.Class) string {
	switch class.Kind {
	case retry.KindPermanent:
		return "Permanent"
	case retry.KindUnknown:
		return "Unknown"
	}
	return "Transient"
}

// isStopped reports whether an issuance error is a shutdown stop.
func isStopped(err error) bool {
	if err == nil {
		return false
	}
	var stopped Stopped
	return errors.As(err, &stopped) || errors.Is(err, acme.ErrStopped)
}
