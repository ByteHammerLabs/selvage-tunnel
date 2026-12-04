//go:build linux

package relay

import (
	"bytes"
	"sync/atomic"
	"testing"
	"time"
)

// TestWriteWatchedRecordsProgressOnLinux 对齐上游 `relay.rs:424-458`：
// 写入阻塞但访客仍在读时，按 `PROGRESS` 记账并设置 drainedAt。
func TestWriteWatchedRecordsProgressOnLinux(t *testing.T) {
	server, visitor := tcpPair(t)
	var drained atomic.Uint64
	stop := make(chan struct{})
	go func() {
		buffer := make([]byte, 16*1024)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := visitor.Read(buffer); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	defer close(stop)
	// 1 MiB fits in the kernel send buffer, so writeAll can return before
	// the first ProgressCheck tick. Keep the writer blocked across several
	// ticks; otherwise drainedAt legitimately stays zero.
	data := bytes.Repeat([]byte("x"), 8*1024*1024)
	if err := WriteWatched(server, data, &drained); err != nil {
		t.Fatalf("WriteWatched: %v", err)
	}
	if drained.Load() == 0 {
		t.Fatal("drainedAt was not recorded while the visitor was reading")
	}
}
