package service

import (
	"context"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/mesh"
)

// 多机路径的时长常量，逐值锁定。
const (
	// RefreshBackoffMS 是一次刷新失败后，多久之内不再问数据库而直接用缓存记录。
	RefreshBackoffMS uint64 = 5_000
	// NotReadyTTLMS 是 mesh 不完整时（有对端在启动或不可达），「证书未就绪」答案的可信时长。
	NotReadyTTLMS uint64 = 5_000
	// AttachRereadMS 是 attach 复用刚读过的记录（与 alarm）的窗口。
	AttachRereadMS uint64 = 2_000
	// AttachStorageTimeout 是 attach 等数据库的上限，远小于客户端 10 秒的连接超时。
	AttachStorageTimeout = 4 * time.Second
)

type Cluster interface {
	// Complete 报告 mesh 是否已与所有对端建好链。
	Complete() bool
	// Publish 广播一条隧道事件。
	Publish(event mesh.Event)
	// OnlineElsewhere 报告别的机器是否有这条 tunnel 的活桥接。
	OnlineElsewhere(tunnel string) bool
	// HeldElsewhere 报告别的机器的活桥接是否持有 routes 里的任一条。
	HeldElsewhere(ctx context.Context, tunnel string, routes []string) (bool, error)
	// Attached 登记一条本机接上的桥接。
	Attached(tunnel string, bridge uint64, routes []string, attachedAt uint64)
	// Detached 注销一条本机断开的桥接。
	Detached(tunnel string, bridge uint64)
}

// clusterHolder 让 Cluster 能放进 atomic.Pointer，读侧无锁且无数据竞争。
type clusterHolder struct {
	cluster Cluster
}

// SetCluster 注入跨机钩子，对齐上游 set_cluster；只生效一次（OnceLock 语义）。
func (s *Service) SetCluster(cluster Cluster) {
	if cluster == nil {
		return
	}
	s.clusterPtr.CompareAndSwap(nil, &clusterHolder{cluster: cluster})
}

// Cluster 返回注入的跨机钩子，单机时为 nil，对齐上游 cluster。
func (s *Service) Cluster() Cluster {
	holder := s.clusterPtr.Load()
	if holder == nil {
		return nil
	}
	return holder.cluster
}

// announce 告诉别的机器一件它们会照着做的事，对齐上游 announce：隧道变了，或新增了 job。
func (s *Service) announce(kind string, tunnel string) {
	cluster := s.Cluster()
	if cluster == nil {
		return
	}
	cluster.Publish(mesh.Event{Kind: mesh.EventKind(kind), Tunnel: tunnel})
}

// refresh 在持有条目锁时重读记录，对齐上游 refresh；失败时退回缓存并记下退避时刻。
func (s *Service) refresh(ctx context.Context, entry *Entry, state *EntryState) *EntryState {
	now := s.Now()
	if saturatingSub(now, s.refreshFailedAt.Load()) < RefreshBackoffMS {
		return state
	}
	generation := s.generation.Load()
	loaded, err := s.Store.Tunnel(ctx, entry.ID)
	if err != nil {
		s.refreshFailedAt.Store(now)
		s.logWarn(ctx, "using a cached record", "tunnel", entry.ID, "error", err.Error())
		return state
	}
	if loaded != nil {
		state.record = &loaded.Record
		state.revision = loaded.Revision
	} else {
		state.record = nil
		state.revision = 0
	}
	state.checkedAt = now
	state.stale = false
	state.generation = generation
	return state
}

// lockFreshCluster 是 LockFresh 的多机分支，对齐上游 lock_fresh 的 refresh 路径。
func (s *Service) lockFreshCluster(ctx context.Context, entry *Entry) (*EntryState, error) {
	state, err := s.Lock(ctx, entry)
	if err != nil {
		return nil, err
	}
	return s.refresh(ctx, entry, state), nil
}

// lockRoutableCluster 是 LockRoutable 的多机分支，对齐上游 lock_routable：
// 缓存里「活着且证书就绪」的记录不可能错（别处删除会关掉本机桥接），只有缺失或未就绪的才重读。
func (s *Service) lockRoutableCluster(ctx context.Context, entry *Entry) (*EntryState, error) {
	state, err := s.Lock(ctx, entry)
	if err != nil {
		return nil, err
	}
	if state.stale {
		return s.refresh(ctx, entry, state), nil
	}
	if record := state.Record(); record != nil && record.CertificateReady() {
		return state, nil
	}
	if state.generation < s.generation.Load() {
		return s.refresh(ctx, entry, state), nil
	}
	complete := s.Cluster().Complete()
	ttl := SafetyTTLMS
	if record := state.Record(); record != nil {
		if !complete {
			ttl = NotReadyTTLMS
		}
	} else {
		ttl = MissingTTLMS
	}
	if saturatingSub(s.Now(), state.checkedAt) < ttl {
		return state, nil
	}
	return s.refresh(ctx, entry, state), nil
}

// lockForAttachCluster 是 lockForAttach 的多机分支，对齐上游 lock_for_attach：
// 记录与 alarm 一次读回；数据库超时就用缓存记录，没有缓存则失败。
func (s *Service) lockForAttachCluster(
	ctx context.Context,
	entry *Entry,
) (*EntryState, AttachFollowup, error) {
	unread := AttachFollowup{}
	state, err := s.Lock(ctx, entry)
	if err != nil {
		return nil, unread, err
	}
	now := s.Now()
	if state.loaded && saturatingSub(now, s.refreshFailedAt.Load()) < RefreshBackoffMS {
		return state, unread, nil
	}
	generation := s.generation.Load()
	// 记录刚被放进这条桥接的 upgrade 读过（本机第一次见到的 tunnel）：再读一次只会让 attach 多一轮往返。
	if state.loaded &&
		!state.stale &&
		state.generation == generation &&
		state.alarmRead &&
		state.alarmReadAt == state.checkedAt &&
		saturatingSub(now, state.alarmReadAt) < AttachRereadMS {
		return state, AttachFollowup{AlarmKnown: true, Alarm: state.alarmAt}, nil
	}
	snapshot, err := s.Store.AttachSnapshot(ctx, entry.ID, AttachStorageTimeout)
	if err != nil {
		if state.loaded {
			s.refreshFailedAt.Store(now)
			s.logWarn(ctx, "attaching with a cached record", "tunnel", entry.ID, "error", err.Error())
			return state, unread, nil
		}
		return nil, unread, err
	}
	state.loaded = true
	state.checkedAt = now
	state.stale = false
	state.generation = generation
	if snapshot != nil {
		state.record = &snapshot.Loaded.Record
		state.revision = snapshot.Loaded.Revision
		state.alarmAt = snapshot.Alarm
		state.alarmReadAt = now
		state.alarmRead = true
		return state, AttachFollowup{AlarmKnown: true, Alarm: snapshot.Alarm}, nil
	}
	state.record = nil
	state.revision = 0
	state.alarmAt = nil
	state.alarmRead = false
	return state, unread, nil
}

// saturatingSub 对齐上游 `saturating_sub`。
func saturatingSub(left, right uint64) uint64 {
	if left < right {
		return 0
	}
	return left - right
}
