//go:build linux

package relay

import (
	"bytes"
	"sync/atomic"
	"testing"
	"time"
)

// TestWriteWatchedRecordsProgressOnLinux checks that a blocked write to a visitor
// that is still reading records progress and sets drainedAt.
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
