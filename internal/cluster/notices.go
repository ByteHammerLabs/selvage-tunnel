package cluster

import (
	"context"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/mesh"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
)

// runNotices handles what other machines broadcast.
func runNotices(svc *service.Service, c *Cluster, stream notices) {
	for {
		notice, ok := stream.Recv()
		if !ok {
			return
		}
		switch notice.Kind {
		case mesh.NoticeEvent:
			handleEvent(svc, notice.Event)
		case mesh.NoticeLinkUp:
			// Events may have been missed while the link was down: invalidate cached answers first, and check every tunnel with a local bridge for deletion.
			svc.ForgetCachedAnswers()
			if !c.reconcileQueued.Swap(true) {
				go func() {
					// Links come up in batches (startup, partition healing): all links share one check.
					time.Sleep(reconcileDelay)
					c.reconcileQueued.Store(false)
					// A reconcile scheduled before the test-only partition hook must
					// not run while that partition is active: otherwise it can close a
					// bridge using the shared database during the partition.
					if c.Mesh.Partitioned() {
						return
					}
					if err := svc.CloseDeletedTunnels(context.Background()); err != nil {
						logWarn("checking for deleted tunnels failed", map[string]any{
							"error": err.Error(),
						})
					}
				}()
			}
		}
	}
}

// handleEvent handles the four event branches.
func handleEvent(svc *service.Service, event mesh.Event) {
	switch event.Kind {
	case mesh.EventTunnelCreated, mesh.EventCertificateChanged:
		// The entry may be locked by a slow database read; do not wait for it here.
		go func(tunnel string) {
			if err := svc.Expire(context.Background(), tunnel); err != nil {
				logWarn("could not expire a cached tunnel", map[string]any{
					"tunnel": tunnel,
					"error":  err.Error(),
				})
			}
		}(event.Tunnel)
	case mesh.EventTunnelDeleted:
		go func(tunnel string) {
			// Trust only the database: a peer's word alone cannot close any tenant's bridge.
			deleted, err := svc.Store.DeletedTunnels(context.Background(), []string{tunnel})
			if err != nil {
				logWarn("could not check a deletion another machine announced", map[string]any{
					"tunnel": tunnel,
					"error":  err.Error(),
				})
				return
			}
			found := false
			for _, id := range deleted {
				if id == tunnel {
					found = true
					break
				}
			}
			if !found {
				logWarn("ignored a deletion another machine announced: the tunnel is not deleted", map[string]any{
					"tunnel": tunnel,
				})
				return
			}
			closed, err := svc.CloseDeleted(context.Background(), tunnel)
			if err != nil {
				logWarn("could not close the bridges of a deleted tunnel", map[string]any{
					"tunnel": tunnel,
					"error":  err.Error(),
				})
				return
			}
			if closed {
				logInfo("closed the bridges of a tunnel deleted on another machine", map[string]any{
					"tunnel": tunnel,
				})
			}
		}(event.Tunnel)
	case mesh.EventJobEnqueued:
		svc.NotifyJobs()
	case mesh.EventLeaving, mesh.EventUnknown:
	}
}
