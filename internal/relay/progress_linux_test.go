//go:build linux

package relay

import (
	"bytes"
	"sync/atomic"
	"testing"
	"time"
)

// TestWriteWatchedRecordsProgressOnLinux checks that a blocked write to a
// visitor that is still reading records progress and sets drainedAt.
func TestWriteWatchedRecordsProgressOnLinux(t *testing.T) {
	if testing.CoverMode() != "" {
		t.Skip("coverage instrumentation changes loopback TIOCOUTQ timing; this path runs in the non-coverage gate")
	}
	server, visitor := tcpPair(t)
	// Loopback autotuning can absorb several MiB into the receiver buffer, making
	// TIOCOUTQ stay at zero and the write finish before the first progress tick.
	// Cap both buffers so the 64 MiB write actually blocks while the visitor reads.
	_ = server.SetWriteBuffer(1024 * 1024)
	_ = visitor.SetReadBuffer(1024 * 1024)
	var drained atomic.Uint64
	stop := make(chan struct{})
	go func() {
		buffer := make([]byte, 8*1024)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := visitor.Read(buffer); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	defer close(stop)
	// 1 MiB fits in the kernel send buffer, so writeAll can return before the
	// first ProgressCheck tick. Keep the writer blocked across several ticks;
	// otherwise drainedAt legitimately stays zero.
	data := bytes.Repeat([]byte("x"), 64*1024*1024)
	if err := WriteWatched(server, data, &drained); err != nil {
		t.Fatalf("WriteWatched: %v", err)
	}
	if drained.Load() == 0 {
		t.Fatal("drainedAt was not recorded while the visitor was reading")
	}
}
