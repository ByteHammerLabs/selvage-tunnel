package relay

import (
	stdnet "net"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/bridge"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/net"
)

// ProgressCheck 是等待中的写入多久查一次访客是否在读（上游 PROGRESS_CHECK）。
const ProgressCheck = time.Second

// WriteWatched 把 data 写给访客；写入等待期间每读走 bridge.Progress 字节就在 drainedAt 里记一次，
// 免得慢但仍在读的访客被当成停滞，对齐上游 write_watched。
func WriteWatched(conn stdnet.Conn, data []byte, drainedAt *atomic.Uint64) error {
	tcp, isTCP := conn.(*stdnet.TCPConn)
	if drainedAt == nil || !isTCP {
		return writeAll(conn, data)
	}
	written := make(chan error, 1)
	go func() { written <- writeAll(conn, data) }()
	ticker := time.NewTicker(ProgressCheck)
	defer ticker.Stop()
	var previous uint32
	var measured bool
	var acked uint64
	for {
		select {
		case err := <-written:
			return err
		case <-ticker.C:
			queued, ok := net.Unacked(tcp)
			if !ok {
				continue
			}
			if measured && queued < previous {
				acked += uint64(previous - queued)
			}
			previous, measured = queued, true
			if acked >= bridge.Progress {
				drainedAt.Store(bridge.Ticks())
				acked = 0
			}
		}
	}
}

// shutdownWrite 关掉访客方向的写半边，对齐上游 `WriteHalf::shutdown`。
func shutdownWrite(conn stdnet.Conn) {
	if half, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
}
