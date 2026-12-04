package relay

import (
	stdnet "net"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/bridge"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/net"
)

// ProgressCheck is how often a blocked write checks whether the visitor is reading.
const ProgressCheck = time.Second

// WriteWatched writes data to the visitor. While the write is blocked, every
// bridge.Progress bytes read by the visitor records drainedAt, so a slow but still
// reading visitor is not treated as stalled.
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

// shutdownWrite closes the visitor's write half.
func shutdownWrite(conn stdnet.Conn) {
	if half, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
}
