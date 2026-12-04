package cluster

import (
	"context"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/mesh"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
)

// runNotices 处理别的机器广播的东西，对齐上游 run_notices。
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
			// 链路断开期间可能漏过事件：缓存答案先作废再信，本机有桥接的 tunnel 也要查一次删除。
			svc.ForgetCachedAnswers()
			if !c.reconcileQueued.Swap(true) {
				go func() {
					// 链路是成批起来的（启动、分区愈合）：所有链路共用一次检查。
					time.Sleep(reconcileDelay)
					c.reconcileQueued.Store(false)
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

// handleEvent 对齐上游 run_notices 里 Notice::Event 的四个分支。
func handleEvent(svc *service.Service, event mesh.Event) {
	switch event.Kind {
	case mesh.EventTunnelCreated, mesh.EventCertificateChanged:
		// entry 可能被一次慢数据库读锁着；这里不等它。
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
			// 只认数据库说的：光凭对端一句话不能关掉任何租户的桥接。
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
