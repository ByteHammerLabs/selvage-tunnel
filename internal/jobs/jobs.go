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

// Attempts 是未知是否可重试的失败的尝试次数上限（对齐上游 `ATTEMPTS`）；
// 已知瞬时失败按 `retry.RetryWindowMS` 重试。
const Attempts uint32 = 3

// persistFailed 是「挑战上报时 tunnel 或证书已对不上」的固定错误文案，对齐上游 `PERSIST_FAILED`。
const persistFailed = "Failed to persist certificate state: tunnel or certificate not found"

// OrphanGraceMS 是没有 job 的签发被 `Service.ResumeOrphanedIssuance` 接管的等待时长。
const OrphanGraceMS uint64 = 15 * clock.MinuteMS

// PollMS 是 job 运行器与 alarm 循环在无更早唤醒时的数据库复查间隔（另加最多同样长的抖动）。
const PollMS uint64 = 30_000

// CA 冷却参数：连续这么多次指向 CA 的失败（或一次限流）暂停新签发，
// 从一分钟开始，持续失败则翻倍到一小时。
const (
	CooldownFailures  uint32 = 5
	CooldownMinMS     uint64 = clock.MinuteMS
	CooldownMaxMS     uint64 = clock.HourMS
	CooldownKey              = "ca_cooldown"
	CooldownRefreshMS uint64 = 15_000
)

// ReleaseWait 是停机时给在跑尝试的清理时间，之后无条件归还租约。
const ReleaseWait = 15 * time.Second

// DNS 清理参数：清理频率、记录最短年龄、单次删除上限与 `meta` 中的租约键。
const (
	DNSSweepEveryMS uint64 = 10 * clock.MinuteMS
	DNSSweepAgeMS   uint64 = clock.HourMS
	DNSSweepLimit          = 1_000
	DNSSweeperKey          = "dns_sweeper"
)

// caTrouble 判定失败分类是否指向 CA 本身（而非某个 tunnel 的请求或 DNS 提供方）。
func caTrouble(class string) bool {
	switch class {
	case "network", "timeout", "http_5xx", "http_429", "bad_body", "nonce", "bad_nonce":
		return true
	}
	return false
}

// Cooldown 是单机看到的 CA 冷却状态，对齐上游 `Cooldown`（字段顺序与语义逐项一致）。
type Cooldown struct {
	// Failures 是自上次成功或冷却以来连续指向 CA 的失败次数。
	Failures uint32
	// CooldownMS 是上一次冷却的长度；成功后归零。
	CooldownMS uint64
	// Until 是此前的禁发截止时间（Unix 毫秒）。
	Until uint64
}

// Failed 记录一次分类为 `class` 的失败，返回是否开始冷却。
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

// Succeeded 记录一次成功：CA 恢复正常。返回此前是否处于冷却。
func (c *Cooldown) Succeeded() bool {
	was := c.CooldownMS > 0
	*c = Cooldown{}
	return was
}

// Encode 对齐上游 `encode`：`<until> <cooldown>`。
func (c Cooldown) Encode() string {
	return fmt.Sprintf("%d %d", c.Until, c.CooldownMS)
}

// Merge 合并共享状态：更晚的截止与更长的冷却。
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

// Jobs 对齐上游 `Jobs`：本进程的 job 调度器、租约与冷却状态。
type Jobs struct {
	// Service 是证书状态机与持久化入口。
	Service *service.Service
	// Issuer 是一条 job 的签发实现。
	Issuer Issuer
	// Concurrency 是同时运行的 job 数上限（至少 1）。
	Concurrency int
	// RetryDelayMS 是第二次尝试前的延迟，之后每次翻倍。
	RetryDelayMS uint64
	// Server 非空时负责 API 域名证书的安装与落库。
	Server *ServerCertificates
	// DNS 非空时参与 DNS 清理（对齐上游 `acme.dns()`）。
	DNS DNSProvider
	// Owner 是本进程在 job 租约上的名字。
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

// LeaseOwner 返回本进程的租约名：Fly 机器 ID（重启后仍能立刻拿回自己的 job），否则随机名。
func LeaseOwner() string {
	if id := os.Getenv("FLY_MACHINE_ID"); id != "" {
		return id
	}
	return "process-" + crypto.UUID()
}

// New 对齐上游 `Jobs::new`：并发下限为 1，租约名取 `LeaseOwner`。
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

// Run 对齐上游 `Jobs::run`：永远启动到期 job，`Concurrency` 个并行。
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

// StartDue 对齐上游 `start_due`：在有空位时领取并启动到期 job，
// 返回下一个尚未到期的 job 的可能时间。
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

// runJob 是上游 `tasks.spawn(...)` 的 goroutine 体：执行一条 job、清理运行表并唤醒运行器。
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

// forgetRunning 把 job 从运行表移除，对齐上游 `running.remove(&id)`。
func (j *Jobs) forgetRunning(id string) {
	j.runningMu.Lock()
	delete(j.running, id)
	j.runningMu.Unlock()
}

// coolingUntil 对齐上游 `cooling_until`：CA 冷却的截止时间（无冷却时为过去），
// 共享状态最多 `CooldownRefreshMS` 旧。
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

// cooldownOutcome 对齐上游 `cooldown_outcome`：把一次尝试的结果喂给 CA 冷却，
// 并把变化共享给所有机器。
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

// IssueSlots 对齐上游 `issue_slots`：首次签发可用的并发数，续期保留一个槽。
func (j *Jobs) IssueSlots() int {
	if j.Concurrency > 1 {
		return j.Concurrency - 1
	}
	return j.Concurrency
}

// Stop 对齐上游 `stop`：停机时不再启动新 job，并结束在跑的尝试
// （每个尝试先删掉自己的挑战记录，否则中途退出会把记录留在 zone 里）。
func (j *Jobs) Stop() {
	j.stopping.Store(true)
	j.Issuer.Stop()
}

// Release 对齐上游 `release`：停机时等本进程的尝试清理完（最多 `ReleaseWait`），
// 再归还租约，让别的机器立刻接手。
func (j *Jobs) Release(ctx context.Context) {
	deadline := time.Now().Add(ReleaseWait)
	for j.runningCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if err := j.Service.Store.ReleaseLeases(ctx, j.Owner); err != nil {
		j.Service.LogWarn(ctx, "releasing job leases failed", "error", err)
	}
}

// runningCount 返回运行表中的 job 数。
func (j *Jobs) runningCount() int {
	j.runningMu.Lock()
	defer j.runningMu.Unlock()
	return len(j.running)
}

// RunDue 对齐上游 `run_due`：把所有到期 job 跑到结束，供测试使用。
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

// Execute 对齐上游 `execute`：一条 job 的一次尝试，以及由此产生的后续动作。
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
	issue := j.issue(ctx, job, tunnel, certificateID, kind)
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
			switch {
			case err != nil:
				svc.LogWarn(ctx, "extending a job lease failed", "error", err, "certificate", job.CertificateID)
			case !extended:
				svc.LogWarn(ctx, "lost the lease on a certificate job", "certificate", job.CertificateID)
			}
		}
	}
	extended, extendErr := svc.Store.ExtendLease(ctx, job.CertificateID, owner, svc.Now())
	if extendErr == nil && !extended {
		svc.LogWarn(ctx, "lost the lease on a certificate job; not recording its result",
			"certificate", job.CertificateID)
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
			updated, err := svc.UpdateCertificate(ctx, *tunnel, job.CertificateID, state)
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
		if _, err := svc.UpdateCertificate(ctx, *tunnel, job.CertificateID, state); err != nil {
			return err
		}
	}
	_, err := svc.Store.FinishJob(ctx, job.CertificateID, owner, "failed", &reason, now)
	return err
}

// issueResult 是签发 goroutine 的结果，对齐上游 `tokio::select!` 的 `issue` 分支。
type issueResult struct {
	issued *Issued
	err    error
}

// issue 在 goroutine 里跑一次签发，并把挑战上报接到 `UpdateCertificate`，
// 对齐上游 `issuer.issue(..., async |challenge| ...)`。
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
				// 只有首次签发展示挑战；续期继续展示当前证书。
				if kind != store.JobIssue || tunnel == nil {
					return nil
				}
				state := protocol.CertificateState{
					Type:  protocol.CertificateChallenge,
					Token: challenge.Token,
					Key:   challenge.Key,
				}
				updated, err := j.Service.UpdateCertificate(ctx, *tunnel, certificateID, state)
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

// permitted 对齐上游 `permitted`：job 只请求它允许的名字（nil 表示允许）。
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

// refuse 对齐上游 `refuse`：结束一条请求了不允许名字的 job，不下任何订单。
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
		if _, err := j.Service.UpdateCertificate(ctx, *job.TunnelID, job.CertificateID, state); err != nil {
			return err
		}
	}
	_, err := j.Service.Store.FinishJob(ctx, job.CertificateID, j.Owner, "failed", &reason, j.Service.Now())
	return err
}

// wanted 对齐上游 `wanted`：job 的 tunnel 是否仍在等这张证书；读不到时按「还在等」处理。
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

// abandon 对齐上游 `abandon`：结束一条没人再要的 job，不计为失败。
func (j *Jobs) abandon(ctx context.Context, job *store.Job, reason *string, started time.Time) error {
	acmeAttempt(job.Kind.String(), "abandoned", started)
	j.Service.LogInfo(ctx, "certificate is no longer wanted; abandoning its issuance",
		"certificate", job.CertificateID,
		"tunnel", tunnelText(job.TunnelID),
		"kind", job.Kind.String())
	_, err := j.Service.Store.FinishJob(ctx, job.CertificateID, j.Owner, "abandoned", reason, j.Service.Now())
	return err
}

// pollWait 对齐上游 `poll_wait`：`POLL_MS` 加最多同样长的抖动，把各机器的轮询错开。
func pollWait() uint64 {
	return PollMS + uint64(retry.Jitter()*float64(PollMS))
}

// saturatingSub 对齐 Rust 的 `saturating_sub`。
func saturatingSub(value, other uint64) uint64 {
	if value < other {
		return 0
	}
	return value - other
}

// saturatingAdd 对齐 Rust 的 `saturating_add`。
func saturatingAdd(value, other uint64) uint64 {
	if value > math.MaxUint64-other {
		return math.MaxUint64
	}
	return value + other
}

// parseUint 对齐上游 `parse::<u64>().unwrap_or(0)`。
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

// lowerASCII 对齐上游 `to_ascii_lowercase`（只折叠 ASCII 字母）。
func lowerASCII(value string) string {
	bytes := []byte(value)
	for index, character := range bytes {
		if character >= 'A' && character <= 'Z' {
			bytes[index] = character + ('a' - 'A')
		}
	}
	return string(bytes)
}

// eqIgnoreASCII 对齐上游 `eq_ignore_ascii_case`。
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

// tunnelText 把可空的 tunnel ID 写成日志值（nil 保持 nil，对齐上游 `Option<&str>`）。
func tunnelText(tunnel *string) any {
	if tunnel == nil {
		return nil
	}
	return *tunnel
}

// statusText 把可空状态码写成日志值（nil 保持 nil，对齐上游 `Option<u16>`）。
func statusText(status *uint16) any {
	if status == nil {
		return nil
	}
	return *status
}

// classText 把重试分类写成日志值，对齐上游 `?class`（Debug 输出）。
func classText(class retry.Class) string {
	switch class.Kind {
	case retry.KindPermanent:
		return "Permanent"
	case retry.KindUnknown:
		return "Unknown"
	}
	return "Transient"
}

// isStopped 判断签发错误是否为「被叫停」，对齐上游 `error.downcast_ref::<Stopped>().is_some()`。
func isStopped(err error) bool {
	if err == nil {
		return false
	}
	var stopped Stopped
	return errors.As(err, &stopped) || errors.Is(err, acme.ErrStopped)
}
