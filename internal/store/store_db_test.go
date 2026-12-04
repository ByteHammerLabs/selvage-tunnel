package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/limits"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// testStore 打开一个空数据库并迁移，对齐上游 test_store；TEST_DATABASE_URL 未设置时跳过，
// 跳过语义与上游一致（上游同样在该变量缺失时直接返回）。实现移入 testing.go（D96），
// 供 internal/service 的库级用例复用。
func testStore(t *testing.T) *Postgres {
	t.Helper()
	return TestStore(t)
}

// testRecord 构造一条测试记录，对齐上游 tests 里的 record。
func testRecord(id string) record.StoredTunnel {
	return record.StoredTunnel{
		Version:   1,
		ID:        id,
		Hostname:  id + ".selvage-tunnel.test",
		State:     protocol.TunnelOffline,
		TokenHash: "00ff",
		CreatedAt: clock.ISO(1_800_000_000_000),
	}
}

// testJob 构造一个测试 job，对齐上游 tests 里的 job。
func testJob(id string) Job {
	tunnelID := "abcdefghijkl"
	return Job{
		CertificateID: id,
		TunnelID:      &tunnelID,
		Kind:          JobIssue,
		Identifiers:   []string{"abcdefghijkl.selvage-tunnel.test"},
		CSR:           "CSR",
		Attempts:      0,
		CreatedAt:     1,
	}
}

// pointer 返回 value 的指针，便于构造可空参数。
func pointer[T any](value T) *T {
	return &value
}

// TestKeepsRecordsByteForByteAndChecksRevisions 对齐上游 keeps_records_byte_for_byte_and_checks_revisions。
func TestKeepsRecordsByteForByteAndChecksRevisions(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrating again: %v", err)
	}
	tunnel := testRecord("abcdefghijkl")
	tunnel.Renewal = &record.Renewal{CertificateID: "cert_✓", StartedAt: clock.ISO(1)}
	if revision, err := store.SaveTunnel(ctx, &tunnel, 0, 1); err != nil || revision != 1 {
		t.Fatalf("save_tunnel = (%d, %v), want (1, nil)", revision, err)
	}
	if _, err := store.SaveTunnel(ctx, &tunnel, 0, 1); !isConflict(err) {
		t.Fatalf("second save_tunnel error = %v, want a conflict", err)
	}
	loaded, err := store.Tunnel(ctx, "abcdefghijkl")
	if err != nil || loaded == nil {
		t.Fatalf("tunnel = (%v, %v)", loaded, err)
	}
	if loaded.Revision != 1 {
		t.Fatalf("revision = %d, want 1", loaded.Revision)
	}
	stored, err := json.Marshal(&loaded.Record)
	if err != nil {
		t.Fatalf("encoding the loaded record: %v", err)
	}
	original, err := json.Marshal(&tunnel)
	if err != nil {
		t.Fatalf("encoding the saved record: %v", err)
	}
	if string(stored) != string(original) {
		t.Fatalf("record = %s, want %s", stored, original)
	}
	issuing, err := store.IssuingTunnels(ctx)
	if err != nil || len(issuing) != 1 {
		t.Fatalf("issuing_tunnels = (%d, %v), want (1, nil)", len(issuing), err)
	}
	// ID 大小写敏感，与 SQLite 时代一致。
	if found, err := store.Tunnel(ctx, "ABCDEFGHIJKL"); err != nil || found != nil {
		t.Fatalf("tunnel with other case = (%v, %v), want (nil, nil)", found, err)
	}
	if revision, err := store.SaveTunnel(ctx, &tunnel, 1, 2); err != nil || revision != 2 {
		t.Fatalf("save_tunnel = (%d, %v), want (2, nil)", revision, err)
	}
	if _, err := store.SaveTunnel(ctx, &tunnel, 1, 3); !isConflict(err) {
		t.Fatalf("stale save_tunnel error = %v, want a conflict", err)
	}
	tunnel.DeletedAt = pointer(clock.ISO(3))
	if _, err := store.SaveTunnel(ctx, &tunnel, 2, 3); err != nil {
		t.Fatalf("save_tunnel after delete: %v", err)
	}
	if issuing, err := store.IssuingTunnels(ctx); err != nil || len(issuing) != 0 {
		t.Fatalf("issuing_tunnels = (%d, %v), want (0, nil)", len(issuing), err)
	}
	counts, err := store.Counts(ctx)
	if err != nil {
		t.Fatalf("counts: %v", err)
	}
	if counts.Deleted != 1 {
		t.Fatalf("counts.deleted = %d, want 1", counts.Deleted)
	}
}

// TestImportsKeepLocalChangesAndBumpRevisions 对齐上游 imports_keep_local_changes_and_bump_revisions。
func TestImportsKeepLocalChangesAndBumpRevisions(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	tunnel := testRecord("abcdefghijkl")
	importTunnel := func(value record.StoredTunnel, alarm *uint64, force bool, now uint64) ImportOutcome {
		t.Helper()
		outcome, err := store.ImportTunnel(ctx, value, alarm, force, now)
		if err != nil {
			t.Fatalf("import_tunnel: %v", err)
		}
		return outcome
	}
	if outcome := importTunnel(tunnel, pointer(uint64(5)), false, 1); outcome != ImportInserted {
		t.Fatalf("first import = %v, want inserted", outcome)
	}
	if outcome := importTunnel(tunnel, pointer(uint64(5)), false, 1); outcome != ImportUnchanged {
		t.Fatalf("repeat import = %v, want unchanged", outcome)
	}
	if alarm, err := store.Alarm(ctx, "abcdefghijkl"); err != nil || alarm == nil || *alarm != 5 {
		t.Fatalf("alarm = (%v, %v), want 5", alarm, err)
	}
	changed := tunnel
	changed.State = protocol.TunnelOnline
	if outcome := importTunnel(changed, nil, false, 2); outcome != ImportUpdated {
		t.Fatalf("import of a changed record = %v, want updated", outcome)
	}
	loaded, err := store.Tunnel(ctx, "abcdefghijkl")
	if err != nil || loaded == nil || loaded.Revision != 2 {
		t.Fatalf("tunnel = (%v, %v), want revision 2", loaded, err)
	}
	if _, err := store.SaveTunnel(ctx, &loaded.Record, 2, 3); err != nil {
		t.Fatalf("save_tunnel: %v", err)
	}
	if outcome := importTunnel(tunnel, pointer(uint64(5)), false, 1); outcome != ImportKeptLocal {
		t.Fatalf("import after a local write = %v, want kept-local", outcome)
	}
	if outcome := importTunnel(tunnel, pointer(uint64(5)), true, 1); outcome != ImportUpdated {
		t.Fatalf("forced import = %v, want updated", outcome)
	}

	// 并发导入新记录，每条都只落一次。
	var wait sync.WaitGroup
	outcomes := make([]ImportOutcome, 8)
	errs := make([]error, 8)
	for index := range outcomes {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			id := fmt.Sprintf("concurrent%02d", index)
			outcomes[index], errs[index] = store.ImportTunnel(ctx, testRecord(id), nil, false, 1)
		}(index)
	}
	wait.Wait()
	for index, outcome := range outcomes {
		if errs[index] != nil {
			t.Fatalf("concurrent import %d: %v", index, errs[index])
		}
		if outcome != ImportInserted {
			t.Fatalf("concurrent import %d = %v, want inserted", index, outcome)
		}
	}

	// 多台机器同时导入同一条记录（首次使用时的穿透读），只插入一次。
	for index := range outcomes {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			outcomes[index], errs[index] = store.ImportTunnel(ctx, testRecord("pulledthrugh"), pointer(uint64(9)), false, 1)
		}(index)
	}
	wait.Wait()
	var sorted []ImportOutcome
	for index, outcome := range outcomes {
		if errs[index] != nil {
			t.Fatalf("concurrent import of one record %d: %v", index, errs[index])
		}
		sorted = append(sorted, outcome)
	}
	// 对齐上游 sort_by_key(|outcome| *outcome != Imported)：Inserted 的键为 false，排在首位。
	sort.Slice(sorted, func(left, right int) bool {
		return sorted[left] == ImportInserted && sorted[right] != ImportInserted
	})
	if sorted[0] != ImportInserted {
		t.Fatalf("first outcome = %v, want inserted", sorted[0])
	}
	for _, outcome := range sorted[1:] {
		if outcome != ImportUnchanged {
			t.Fatalf("later outcome = %v, want unchanged", outcome)
		}
	}
	loaded, err = store.Tunnel(ctx, "pulledthrugh")
	if err != nil || loaded == nil || loaded.Revision != 1 {
		t.Fatalf("tunnel = (%v, %v), want revision 1", loaded, err)
	}
}

// TestListsDeletedTunnels 对齐上游 lists_deleted_tunnels。
func TestListsDeletedTunnels(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	plain := testRecord("abcdefghijkl")
	if err := store.PutTunnel(ctx, &plain, 1); err != nil {
		t.Fatalf("put_tunnel: %v", err)
	}
	deleted := testRecord("deletedtunnl")
	deleted.DeletedAt = pointer(clock.ISO(1))
	if err := store.PutTunnel(ctx, &deleted, 1); err != nil {
		t.Fatalf("put_tunnel: %v", err)
	}
	found, err := store.DeletedTunnels(ctx, []string{"abcdefghijkl", "deletedtunnl", "unknown"})
	if err != nil {
		t.Fatalf("deleted_tunnels: %v", err)
	}
	if len(found) != 1 || found[0] != "deletedtunnl" {
		t.Fatalf("deleted_tunnels = %v, want [deletedtunnl]", found)
	}
	if empty, err := store.DeletedTunnels(ctx, nil); err != nil || len(empty) != 0 {
		t.Fatalf("deleted_tunnels of nothing = (%v, %v)", empty, err)
	}
}

// TestAttachSnapshotsReadTheRecordAndAlarmAtOnce 对齐上游 attach_snapshots_read_the_record_and_alarm_at_once。
func TestAttachSnapshotsReadTheRecordAndAlarmAtOnce(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	const limit = 5 * time.Second
	if snapshot, err := store.AttachSnapshot(ctx, "abcdefghijkl", limit); err != nil || snapshot != nil {
		t.Fatalf("attach_snapshot of a missing record = (%v, %v)", snapshot, err)
	}
	plain := testRecord("abcdefghijkl")
	if err := store.PutTunnel(ctx, &plain, 1); err != nil {
		t.Fatalf("put_tunnel: %v", err)
	}
	snapshot, err := store.AttachSnapshot(ctx, "abcdefghijkl", limit)
	if err != nil || snapshot == nil {
		t.Fatalf("attach_snapshot = (%v, %v)", snapshot, err)
	}
	if snapshot.Loaded.Revision != 1 || snapshot.Loaded.Record.ID != "abcdefghijkl" {
		t.Fatalf("snapshot = %+v, want revision 1", snapshot.Loaded)
	}
	if snapshot.Alarm != nil {
		t.Fatalf("alarm = %v, want nil", snapshot.Alarm)
	}
	if err := store.SetAlarm(ctx, "abcdefghijkl", pointer(uint64(77))); err != nil {
		t.Fatalf("set_alarm: %v", err)
	}
	snapshot, err = store.AttachSnapshot(ctx, "abcdefghijkl", limit)
	if err != nil || snapshot == nil || snapshot.Alarm == nil || *snapshot.Alarm != 77 {
		t.Fatalf("snapshot alarm = (%v, %v), want 77", snapshot, err)
	}
	// 不能内联为字面量的 ID 改为参数绑定，结果相同。
	if snapshot, err := store.AttachSnapshot(ctx, "abc'def", limit); err != nil || snapshot != nil {
		t.Fatalf("attach_snapshot of a quoted id = (%v, %v)", snapshot, err)
	}
	if found, err := store.Tunnel(ctx, "abc'def"); err != nil || found != nil {
		t.Fatalf("tunnel of a quoted id = (%v, %v)", found, err)
	}
}

// TestAlarmScansReportTheNextAlarm 对齐上游 alarm_scans_report_the_next_alarm。
func TestAlarmScansReportTheNextAlarm(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	taken, next, err := store.TakeDueAlarmsAndNext(ctx, 100)
	if err != nil || len(taken) != 0 || next != nil {
		t.Fatalf("take_due_alarms_and_next = (%v, %v, %v), want ([], nil, nil)", taken, next, err)
	}
	for _, entry := range []struct {
		id string
		at uint64
	}{
		{"tunnel000001", 50},
		{"tunnel000002", 300},
		{"tunnel000003", 400},
	} {
		plain := testRecord(entry.id)
		if err := store.PutTunnel(ctx, &plain, 1); err != nil {
			t.Fatalf("put_tunnel: %v", err)
		}
		if err := store.SetAlarm(ctx, entry.id, pointer(entry.at)); err != nil {
			t.Fatalf("set_alarm: %v", err)
		}
	}
	taken, next, err = store.TakeDueAlarmsAndNext(ctx, 100)
	if err != nil {
		t.Fatalf("take_due_alarms_and_next: %v", err)
	}
	if len(taken) != 1 || taken[0] != "tunnel000001" {
		t.Fatalf("taken = %v, want [tunnel000001]", taken)
	}
	if next == nil || *next != 300 {
		t.Fatalf("next = %v, want 300", next)
	}
	taken, next, err = store.TakeDueAlarmsAndNext(ctx, 100)
	if err != nil || len(taken) != 0 || next == nil || *next != 300 {
		t.Fatalf("second take_due_alarms_and_next = (%v, %v, %v), want ([], 300, nil)", taken, next, err)
	}
}

// TestAlarmsFireOnceAcrossConcurrentCallers 对齐上游 alarms_fire_once_across_concurrent_callers。
func TestAlarmsFireOnceAcrossConcurrentCallers(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	for index := 0; index < 20; index++ {
		id := testAlarmID(index)
		plain := testRecord(id)
		if err := store.PutTunnel(ctx, &plain, 1); err != nil {
			t.Fatalf("put_tunnel: %v", err)
		}
		if err := store.SetAlarm(ctx, id, pointer(uint64(100+index))); err != nil {
			t.Fatalf("set_alarm: %v", err)
		}
	}
	var wait sync.WaitGroup
	results := make([][]string, 2)
	errs := make([]error, 2)
	for index := range results {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			results[index], errs[index] = store.TakeDueAlarms(ctx, 200)
		}(index)
	}
	wait.Wait()
	var taken []string
	for index, result := range results {
		if errs[index] != nil {
			t.Fatalf("take_due_alarms: %v", errs[index])
		}
		taken = append(taken, result...)
	}
	sort.Strings(taken)
	taken = slicesCompact(taken)
	if len(taken) != 20 {
		t.Fatalf("taken %d alarms, want 20: %v", len(taken), taken)
	}
	if next, err := store.NextAlarm(ctx); err != nil || next != nil {
		t.Fatalf("next_alarm = (%v, %v), want nil", next, err)
	}
}

// testAlarmID 生成 tunnel000000 形式的测试 ID，对齐上游 format!("tunnel{index:06}")。
func testAlarmID(index int) string {
	const digits = 6
	text := make([]byte, digits)
	for position := digits - 1; position >= 0; position-- {
		text[position] = byte('0' + index%10)
		index /= 10
	}
	return "tunnel" + string(text)
}

// TestJobsAreLeasedToOneOwner 对齐上游 jobs_are_leased_to_one_owner。
func TestJobsAreLeasedToOneOwner(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	if added, err := store.AddJob(ctx, testJob("cert_1"), 10); err != nil || !added {
		t.Fatalf("add_job = (%v, %v), want (true, nil)", added, err)
	}
	if added, err := store.AddJob(ctx, testJob("cert_1"), 10); err != nil || added {
		t.Fatalf("second add_job = (%v, %v), want (false, nil)", added, err)
	}
	if claimed, err := store.ClaimDueJobs(ctx, "a", 5, 10); err != nil || len(claimed) != 0 {
		t.Fatalf("claim_due_jobs before due = (%v, %v), want empty", claimed, err)
	}

	var wait sync.WaitGroup
	claims := make([]*Job, 2)
	errs := make([]error, 2)
	owners := []string{"a", "b"}
	for index, owner := range owners {
		wait.Add(1)
		go func(index int, owner string) {
			defer wait.Done()
			claims[index], errs[index] = store.ClaimJob(ctx, "cert_1", owner, 20)
		}(index, owner)
	}
	wait.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatalf("claim_job: %v", err)
		}
	}
	if (claims[0] != nil) == (claims[1] != nil) {
		t.Fatalf("claims = (%v, %v), want exactly one owner", claims[0], claims[1])
	}
	owner, other := "a", "b"
	if claims[0] == nil {
		owner, other = "b", "a"
	}
	if claimed, err := store.ClaimDueJobs(ctx, other, 20+LeaseMS-1, 10); err != nil || len(claimed) != 0 {
		t.Fatalf("claim_due_jobs under another lease = (%v, %v), want empty", claimed, err)
	}
	if finished, err := store.FinishJob(ctx, "cert_1", other, "done", nil, 30); err != nil || finished {
		t.Fatalf("finish_job by the other owner = (%v, %v), want (false, nil)", finished, err)
	}
	if extended, err := store.ExtendLease(ctx, "cert_1", owner, 1_000); err != nil || !extended {
		t.Fatalf("extend_lease = (%v, %v), want (true, nil)", extended, err)
	}

	// 过期租约（崩溃的持有者）会被接管，原持有者不再能记录结果。
	taken, err := store.ClaimDueJobs(ctx, other, 1_000+LeaseMS+1, 10)
	if err != nil || len(taken) != 1 {
		t.Fatalf("claim_due_jobs of an expired lease = (%v, %v), want one job", taken, err)
	}
	if retried, err := store.RetryJob(ctx, "cert_1", owner, 1, 0, "x", 40); err != nil || retried {
		t.Fatalf("retry_job by the old owner = (%v, %v), want (false, nil)", retried, err)
	}
	if retried, err := store.RetryJob(ctx, "cert_1", other, 1, 50, "x", 40); err != nil || !retried {
		t.Fatalf("retry_job = (%v, %v), want (true, nil)", retried, err)
	}
	retried, err := store.ClaimDueJobs(ctx, owner, 60, 10)
	if err != nil || len(retried) != 1 || retried[0].Attempts != 1 {
		t.Fatalf("claim_due_jobs after retry = (%v, %v), want one job with 1 attempt", retried, err)
	}
	if err := store.ReleaseLeases(ctx, owner); err != nil {
		t.Fatalf("release_leases: %v", err)
	}
	if claimed, err := store.ClaimJob(ctx, "cert_1", other, 61); err != nil || claimed == nil {
		t.Fatalf("claim_job after release = (%v, %v), want a job", claimed, err)
	}
	if finished, err := store.FinishJob(ctx, "cert_1", other, "done", nil, 70); err != nil || !finished {
		t.Fatalf("finish_job = (%v, %v), want (true, nil)", finished, err)
	}
	if pending, err := store.JobPending(ctx, "cert_1"); err != nil || pending {
		t.Fatalf("job_pending = (%v, %v), want false", pending, err)
	}
	if exists, err := store.JobExists(ctx, "cert_1"); err != nil || !exists {
		t.Fatalf("job_exists = (%v, %v), want true", exists, err)
	}
}

// TestJobSchedulesSayWhenEachJobMayBeTaken 对齐上游 job_schedules_say_when_each_job_may_be_taken。
func TestJobSchedulesSayWhenEachJobMayBeTaken(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	if schedule, err := store.JobSchedule(ctx, "a", 30, 10); err != nil || len(schedule) != 0 {
		t.Fatalf("job_schedule of nothing = (%v, %v)", schedule, err)
	}
	for _, entry := range []struct {
		id    string
		runAt uint64
	}{
		{"cert_due", 10},
		{"cert_later", 500},
		{"cert_leased", 10},
	} {
		if _, err := store.AddJob(ctx, testJob(entry.id), entry.runAt); err != nil {
			t.Fatalf("add_job: %v", err)
		}
	}
	if claimed, err := store.ClaimJob(ctx, "cert_leased", "b", 20); err != nil || claimed == nil {
		t.Fatalf("claim_job = (%v, %v), want a job", claimed, err)
	}
	// 别人的租约把 job 占到租约过期；自己的租约不算。
	expectSchedule(t, ctx, store, "a", 30, 10, []ScheduleEntry{
		{CertificateID: "cert_due", ReadyAt: 10, Kind: JobIssue},
		{CertificateID: "cert_later", ReadyAt: 500, Kind: JobIssue},
		{CertificateID: "cert_leased", ReadyAt: 20 + LeaseMS + 1, Kind: JobIssue},
	})
	expectSchedule(t, ctx, store, "b", 30, 2, []ScheduleEntry{
		{CertificateID: "cert_due", ReadyAt: 10, Kind: JobIssue},
		{CertificateID: "cert_leased", ReadyAt: 10, Kind: JobIssue},
	})
	// 到期的续期排在到期的首签之前，即使入队更晚。
	renew := testJob("cert_renew")
	renew.Kind = JobRenew
	if _, err := store.AddJob(ctx, renew, 25); err != nil {
		t.Fatalf("add_job: %v", err)
	}
	expectSchedule(t, ctx, store, "b", 30, 2, []ScheduleEntry{
		{CertificateID: "cert_renew", ReadyAt: 25, Kind: JobRenew},
		{CertificateID: "cert_due", ReadyAt: 10, Kind: JobIssue},
	})
	// 还没到期的按最早可取排序，排在所有到期项之后。
	schedule, err := store.JobSchedule(ctx, "a", 20, 10)
	if err != nil {
		t.Fatalf("job_schedule: %v", err)
	}
	if len(schedule) < 2 {
		t.Fatalf("job_schedule = %v, want at least two entries", schedule)
	}
	expectEntries(t, schedule[:2], []ScheduleEntry{
		{CertificateID: "cert_due", ReadyAt: 10, Kind: JobIssue},
		{CertificateID: "cert_renew", ReadyAt: 25, Kind: JobRenew},
	})
	if finished, err := store.FinishJob(ctx, "cert_leased", "b", "done", nil, 30); err != nil || !finished {
		t.Fatalf("finish_job = (%v, %v), want (true, nil)", finished, err)
	}
	if schedule, err := store.JobSchedule(ctx, "a", 30, 10); err != nil || len(schedule) != 3 {
		t.Fatalf("job_schedule = (%v, %v), want three entries", schedule, err)
	}
	if pending, err := store.PendingJobs(ctx); err != nil || pending != 3 {
		t.Fatalf("pending_jobs = (%v, %v), want 3", pending, err)
	}
}

// expectSchedule 断言 job_schedule 的完整输出。
func expectSchedule(t *testing.T, ctx context.Context, store *Postgres, owner string, now uint64, limit int, want []ScheduleEntry) {
	t.Helper()
	schedule, err := store.JobSchedule(ctx, owner, now, limit)
	if err != nil {
		t.Fatalf("job_schedule: %v", err)
	}
	expectEntries(t, schedule, want)
}

// expectEntries 逐项断言 schedule 与 want 相同。
func expectEntries(t *testing.T, schedule, want []ScheduleEntry) {
	t.Helper()
	if len(schedule) != len(want) {
		t.Fatalf("job_schedule = %v, want %v", schedule, want)
	}
	for index, entry := range want {
		if schedule[index] != entry {
			t.Fatalf("job_schedule[%d] = %v, want %v", index, schedule[index], entry)
		}
	}
}

// TestAddsTheRateLimitsTableToADatabaseAtThisVersion 对齐上游
// adds_the_rate_limits_table_to_a_database_at_this_version：上一版本迁移过的库（schema 2，早于
// rate_limits）在不升版本的情况下补上该表，因此那个版本仍能对它启动。
func TestAddsTheRateLimitsTableToADatabaseAtThisVersion(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	if err := store.gorm.Exec("DROP TABLE rate_limits").Error; err != nil {
		t.Fatalf("dropping rate_limits: %v", err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var version int64
	row := store.gorm.Raw("SELECT MAX(version) FROM schema_migrations").Row()
	if err := row.Scan(&version); err != nil {
		t.Fatalf("reading the schema version: %v", err)
	}
	if version != SchemaVersion {
		t.Fatalf("schema version = %d, want %d", version, SchemaVersion)
	}
	verdict, err := store.TakeRate(ctx, "k", 1_000, limits.Rate{IntervalMS: 100, ToleranceMS: 0})
	if err != nil || !verdict.Allowed {
		t.Fatalf("take_rate = (%v, %v), want allowed", verdict, err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate again: %v", err)
	}
}

// TestDropsTheBridgesTable 对齐上游 drops_the_bridges_table：mesh 之前的服务器写下的 bridge 注册表
// 会被从这个版本的库里删除。
func TestDropsTheBridgesTable(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	if err := store.gorm.Exec("CREATE TABLE bridges (tunnel_id varchar(191) NOT NULL PRIMARY KEY)").Error; err != nil {
		t.Fatalf("creating bridges: %v", err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var tables int64
	row := store.gorm.Raw(
		`SELECT COUNT(*) FROM information_schema.tables
		 WHERE table_schema = current_schema() AND table_name = 'bridges'`).Row()
	if err := row.Scan(&tables); err != nil {
		t.Fatalf("counting bridges: %v", err)
	}
	if tables != 0 {
		t.Fatalf("bridges tables = %d, want 0", tables)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate again: %v", err)
	}
}

// TestRatesAllowABurstThenOnePerInterval 对齐上游 rates_allow_a_burst_then_one_per_interval。
func TestRatesAllowABurstThenOnePerInterval(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	rate := limits.Rate{IntervalMS: 100, ToleranceMS: 200}
	expectVerdict := func(now uint64, want limits.Verdict) {
		t.Helper()
		verdict, err := store.TakeRate(ctx, "k", now, rate)
		if err != nil {
			t.Fatalf("take_rate at %d: %v", now, err)
		}
		if verdict != want {
			t.Fatalf("take_rate at %d = %+v, want %+v", now, verdict, want)
		}
	}
	// 先放行一串，然后每个间隔一个。
	for index := 0; index < 3; index++ {
		expectVerdict(1_000, limits.Verdict{Allowed: true})
	}
	expectVerdict(1_000, limits.Verdict{Allowed: false, RetryAfterMS: 100})
	expectVerdict(1_050, limits.Verdict{Allowed: false, RetryAfterMS: 50})
	expectVerdict(1_100, limits.Verdict{Allowed: true})
	if verdict, err := store.TakeRate(ctx, "k", 1_100, rate); err != nil || verdict.Allowed {
		t.Fatalf("take_rate = (%+v, %v), want limited", verdict, err)
	}
	// 其它键有自己的预算。
	if verdict, err := store.TakeRate(ctx, "other", 1_100, rate); err != nil || !verdict.Allowed {
		t.Fatalf("take_rate of another key = (%+v, %v), want allowed", verdict, err)
	}
	// 新键的并发首次请求：恰好放行一串。
	var wait sync.WaitGroup
	verdicts := make([]limits.Verdict, 10)
	errs := make([]error, 10)
	for index := range verdicts {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			verdicts[index], errs[index] = store.TakeRate(ctx, "new", 5_000, rate)
		}(index)
	}
	wait.Wait()
	allowed := 0
	for index, verdict := range verdicts {
		if errs[index] != nil {
			t.Fatalf("concurrent take_rate: %v", errs[index])
		}
		if verdict.Allowed {
			allowed++
		}
	}
	if allowed != 3 {
		t.Fatalf("%d concurrent requests allowed, want 3", allowed)
	}
	// 预算已恢复的行被清理，其余保留。
	pruned, err := store.PruneRateLimits(ctx, 1_401)
	if err != nil || pruned != 2 {
		t.Fatalf("prune_rate_limits = (%d, %v), want (2, nil)", pruned, err)
	}
	if verdict, err := store.TakeRate(ctx, "new", 5_000, rate); err != nil || verdict.Allowed {
		t.Fatalf("take_rate of the surviving key = (%+v, %v), want limited", verdict, err)
	}
}

// TestServerCertificatesAndMetaAreSetOnce 对齐上游 server_certificates_and_meta_are_set_once。
func TestServerCertificatesAndMetaAreSetOnce(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	created := func(key string) ServerCertificate {
		return ServerCertificate{PrivateKey: key, CSR: "csr-" + key}
	}
	first, err := store.CreateServerCertificate(ctx, "selvage-tunnel.test", created("a"), 1)
	if err != nil {
		t.Fatalf("create_server_certificate: %v", err)
	}
	second, err := store.CreateServerCertificate(ctx, "selvage-tunnel.test", created("b"), 1)
	if err != nil {
		t.Fatalf("second create_server_certificate: %v", err)
	}
	if first.PrivateKey != "a" {
		t.Fatalf("first private key = %q, want a", first.PrivateKey)
	}
	if second.PrivateKey != "a" {
		t.Fatalf("second private key = %q, want a", second.PrivateKey)
	}
	// 已不再存储的 CSR 对应的证书不会被保存。
	stale := created("b")
	stale.Certificate = pointer("C")
	if err := store.SaveServerCertificate(ctx, "selvage-tunnel.test", stale, 2); err != nil {
		t.Fatalf("save_server_certificate: %v", err)
	}
	stored, err := store.ServerCertificate(ctx, "selvage-tunnel.test")
	if err != nil || stored == nil {
		t.Fatalf("server_certificate = (%v, %v)", stored, err)
	}
	if stored.Certificate != nil {
		t.Fatalf("stored certificate = %v, want nil", *stored.Certificate)
	}

	if swapped, err := store.SwapMeta(ctx, "k", nil, "1"); err != nil || !swapped {
		t.Fatalf("swap_meta on a missing key = (%v, %v), want (true, nil)", swapped, err)
	}
	if swapped, err := store.SwapMeta(ctx, "k", nil, "2"); err != nil || swapped {
		t.Fatalf("swap_meta on an existing key = (%v, %v), want (false, nil)", swapped, err)
	}
	if swapped, err := store.SwapMeta(ctx, "k", pointer("0"), "2"); err != nil || swapped {
		t.Fatalf("swap_meta with a wrong value = (%v, %v), want (false, nil)", swapped, err)
	}
	if swapped, err := store.SwapMeta(ctx, "k", pointer("1"), "2"); err != nil || !swapped {
		t.Fatalf("swap_meta = (%v, %v), want (true, nil)", swapped, err)
	}
	value, err := store.Meta(ctx, "k")
	if err != nil || value == nil || *value != "2" {
		t.Fatalf("meta = (%v, %v), want 2", value, err)
	}
}

// isConflict 报告错误是否为 ErrConflict（对齐上游 unwrap_err().is::<Conflict>()）。
func isConflict(err error) bool {
	return errors.Is(err, ErrConflict)
}

// TestMergesWaitingReadsIntoBatches 对齐上游 `store.rs:634-690`：450 个等待中的读
// 应合并成 ceil(450/200)=3 次 `tunnel_batch` 查询。
func TestMergesWaitingReadsIntoBatches(t *testing.T) {
	var batches atomic.Int64
	store, err := Open(context.Background(), TestDatabaseURL(t), WithOperationHook(func(operation string, _ time.Duration, _ bool) {
		if operation == "tunnel_batch" {
			batches.Add(1)
		}
	}))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	requests := make([]*readRequest, 450)
	for index := range requests {
		requests[index] = &readRequest{
			id:     fmt.Sprintf("missing%03d", index),
			result: make(chan readResult, 1),
		}
	}
	store.reads.mu.Lock()
	store.reads.waiting = requests
	store.reads.running = 1
	store.reads.mu.Unlock()
	store.readBatches()
	if got := batches.Load(); got != 3 {
		t.Fatalf("tunnel_batch operations = %d, want 3", got)
	}
}
