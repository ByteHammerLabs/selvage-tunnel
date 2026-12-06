package service

import (
	"context"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/mesh"
)

// Duration constants for the multi-machine path.
const (
	// RefreshBackoffMS is how long a failed refresh uses the cached record instead of asking the database again.
	RefreshBackoffMS uint64 = 5_000
	// NotReadyTTLMS is how long a 'certificate not ready' answer is trusted while the mesh is incomplete (a peer is starting or unreachable).
	NotReadyTTLMS uint64 = 5_000
	// AttachRereadMS is the window in which attach may reuse a record (and alarm) that was just read.
	AttachRereadMS uint64 = 2_000
	// AttachStorageTimeout is the maximum time attach waits for the database, far below the client's 10-second connection timeout.
	AttachStorageTimeout = 4 * time.Second
)

type Cluster interface {
	// Complete reports whether the mesh has links to every peer.
	Complete() bool
	// Publish broadcasts a tunnel event.
	Publish(event mesh.Event)
	// OnlineElsewhere reports whether another machine has a live bridge for the tunnel.
	OnlineElsewhere(tunnel string) bool
	// HeldElsewhere reports whether another machine's live bridge holds any of routes.
	HeldElsewhere(ctx context.Context, tunnel string, routes []string) (bool, error)
	// Attached registers a bridge attached on this machine.
	Attached(tunnel string, bridge uint64, routes []string, attachedAt uint64)
	// Detached unregisters a bridge disconnected on this machine.
	Detached(tunnel string, bridge uint64)
}

// clusterHolder lets Cluster live in an atomic.Pointer, so readers are lock-free and race-free.
type clusterHolder struct {
	cluster Cluster
}

// SetCluster injects the cross-machine hook; only the first call takes effect.
func (s *Service) SetCluster(cluster Cluster) {
	if cluster == nil {
		return
	}
	s.clusterPtr.CompareAndSwap(nil, &clusterHolder{cluster: cluster})
}

// Cluster returns the injected cross-machine hook, or nil in single-machine mode.
func (s *Service) Cluster() Cluster {
	holder := s.clusterPtr.Load()
	if holder == nil {
		return nil
	}
	return holder.cluster
}

// announce tells other machines about something they will act on: a tunnel changed, or a job was added.
func (s *Service) announce(kind string, tunnel string) {
	cluster := s.Cluster()
	if cluster == nil {
		return
	}
	cluster.Publish(mesh.Event{Kind: mesh.EventKind(kind), Tunnel: tunnel})
}

// refresh rereads the record while holding the entry lock; on failure it falls back to the cache and records the backoff time.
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

// lockFreshCluster is the multi-machine branch of LockFresh.
func (s *Service) lockFreshCluster(ctx context.Context, entry *Entry) (*EntryState, error) {
	state, err := s.Lock(ctx, entry)
	if err != nil {
		return nil, err
	}
	return s.refresh(ctx, entry, state), nil
}

// lockRoutableCluster is the multi-machine branch of LockRoutable:
// a cached record that is live and certificate-ready cannot be wrong (deletion elsewhere closes local bridges), so only missing or not-ready records are reread.
func (s *Service) lockRoutableCluster(ctx context.Context, entry *Entry) (*EntryState, error) {
	state, err := s.Lock(ctx, entry)
	if err != nil {
		return nil, err
	}
	if state.stale {
		return s.refresh(ctx, entry, state), nil
	}
	if record := state.Record(); record != nil && record.CertificateReadyAt(s.Clock.NowMS()) {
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

// lockForAttachCluster is the multi-machine branch of lockForAttach:
// it reads the record and alarm together; on a database timeout it uses the cached record, or fails when there is none.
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
	// The record was just read by this bridge's upgrade (the first time this machine sees the tunnel): reading again only adds a round trip to attach.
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

// saturatingSub subtracts without underflow.
func saturatingSub(left, right uint64) uint64 {
	if left < right {
		return 0
	}
	return left - right
}
