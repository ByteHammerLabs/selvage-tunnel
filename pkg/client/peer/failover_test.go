package peer

import (
	"bytes"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type blackholeStream struct {
	closeOnce sync.Once
	closed    chan struct{}
}

func newBlackholeStream() *blackholeStream {
	return &blackholeStream{closed: make(chan struct{})}
}

func (b *blackholeStream) Read([]byte) (int, error) {
	<-b.closed
	return 0, io.EOF
}

func (b *blackholeStream) Write(buffer []byte) (int, error) { return len(buffer), nil }

func (b *blackholeStream) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

func (b *blackholeStream) SetDeadline(time.Time) error      { return nil }
func (b *blackholeStream) SetWriteDeadline(time.Time) error { return nil }

func testConfig() failoverConfig {
	return failoverConfig{heartbeat: 50 * time.Millisecond, timeout: 500 * time.Millisecond}
}

type recordingStream struct {
	writes chan []byte
	closed chan struct{}
}

func newRecordingStream() *recordingStream {
	return &recordingStream{writes: make(chan []byte, 4), closed: make(chan struct{})}
}

func (r *recordingStream) Read([]byte) (int, error) {
	<-r.closed
	return 0, io.EOF
}

func (r *recordingStream) Write(buffer []byte) (int, error) {
	r.writes <- append([]byte(nil), buffer...)
	return len(buffer), nil
}

func (r *recordingStream) Close() error {
	select {
	case <-r.closed:
	default:
		close(r.closed)
	}
	return nil
}

func (r *recordingStream) SetDeadline(time.Time) error      { return nil }
func (r *recordingStream) SetWriteDeadline(time.Time) error { return nil }

func TestFailoverControlBypassesQueuedData(t *testing.T) {
	stream := newRecordingStream()
	path := &failoverPath{
		name:         "test",
		stream:       stream,
		writeTimeout: time.Second,
		send:         make(chan []byte, 4),
		control:      make(chan controlFrame, controlQueue),
		done:         make(chan struct{}),
	}
	data := encodeFailoverFrame(frameData, 1, []byte("queued-data"))
	ping := encodeFailoverFrame(framePing, 0, nil)
	if !path.enqueue(data) || !path.enqueueControl(ping) {
		t.Fatal("failed to queue frames")
	}
	go path.writeLoop()
	defer close(path.done)
	first := <-stream.writes
	second := <-stream.writes
	if first[5] != framePing {
		t.Fatalf("first frame kind = %d, want control ping %d", first[5], framePing)
	}
	if second[5] != frameData {
		t.Fatalf("second frame kind = %d, want data %d", second[5], frameData)
	}
}

func readN(t *testing.T, stream *failover, size int) []byte {
	t.Helper()
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		buffer := make([]byte, size)
		_, err := io.ReadFull(stream, buffer)
		done <- result{data: buffer, err: err}
	}()
	select {
	case value := <-done:
		if value.err != nil {
			t.Fatalf("read: %v (fatal=%v switched=%v)", value.err, stream.fatalError(), stream.Switched())
		}
		return value.data
	case <-time.After(3 * time.Second):
		t.Fatal("read timed out")
		return nil
	}
}

func TestFailoverSilentDirectSwitches(t *testing.T) {
	directA := newBlackholeStream()
	directB := newBlackholeStream()
	relayA, relayB := net.Pipe()
	first, err := newFailover(directA, relayA, testConfig())
	if err != nil {
		t.Fatalf("first failover: %v", err)
	}
	second, err := newFailover(directB, relayB, testConfig())
	if err != nil {
		t.Fatalf("second failover: %v", err)
	}
	t.Cleanup(func() {
		_ = first.Close()
		_ = second.Close()
	})
	start := time.Now()
	if _, err := first.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := readN(t, second, 5); string(got) != "hello" {
		t.Fatalf("read = %q", got)
	}
	if !first.Switched() {
		t.Fatal("direct path did not switch")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("switch took %v", elapsed)
	}
}

func TestFailoverDirectBreak(t *testing.T) {
	directA, directB := net.Pipe()
	relayA, relayB := net.Pipe()
	first, err := newFailover(directA, relayA, testConfig())
	if err != nil {
		t.Fatalf("first failover: %v", err)
	}
	second, err := newFailover(directB, relayB, testConfig())
	if err != nil {
		t.Fatalf("second failover: %v", err)
	}
	t.Cleanup(func() {
		_ = first.Close()
		_ = second.Close()
	})
	if _, err := first.Write([]byte("before")); err != nil {
		t.Fatalf("write before: %v", err)
	}
	if got := readN(t, second, 6); string(got) != "before" {
		t.Fatalf("read before = %q", got)
	}
	_ = directA.Close()
	_ = directB.Close()
	start := time.Now()
	if _, err := first.Write([]byte("after")); err != nil {
		t.Fatalf("write after: %v", err)
	}
	if got := readN(t, second, 5); string(got) != "after" {
		t.Fatalf("read after = %q", got)
	}
	if !first.Switched() || !second.Switched() {
		t.Fatalf("switched = %v/%v", first.Switched(), second.Switched())
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("switch took %v", elapsed)
	}
}

func TestFailoverFollowsPeerToRelay(t *testing.T) {
	directA, directB := net.Pipe()
	_ = directB.Close() // the sender's direct path is dead from the start
	relayA, relayB := net.Pipe()
	first, err := newFailover(directA, relayA, testConfig())
	if err != nil {
		t.Fatalf("first failover: %v", err)
	}
	// The receiver's direct path looks healthy locally (it never reports an
	// error), so only the peer's relay traffic can tell it about the failover.
	second, err := newFailover(newBlackholeStream(), relayB, testConfig())
	if err != nil {
		t.Fatalf("second failover: %v", err)
	}
	t.Cleanup(func() {
		_ = first.Close()
		_ = second.Close()
	})
	if _, err := first.Write([]byte("after")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := readN(t, second, 5); string(got) != "after" {
		t.Fatalf("read = %q", got)
	}
	if !second.Switched() {
		t.Fatal("receiver did not follow the peer to the relay path")
	}
	if got := int(second.active.Load()); got != 1 {
		t.Fatalf("active path = %d, want relay", got)
	}
}

func TestFailoverRelayOnly(t *testing.T) {
	relayA, relayB := net.Pipe()
	first, err := newFailover(nil, relayA, testConfig())
	if err != nil {
		t.Fatalf("first failover: %v", err)
	}
	second, err := newFailover(nil, relayB, testConfig())
	if err != nil {
		t.Fatalf("second failover: %v", err)
	}
	t.Cleanup(func() {
		_ = first.Close()
		_ = second.Close()
	})
	payload := make([]byte, 1<<20)
	for index := range payload {
		payload[index] = byte(index)
	}
	go func() {
		_, _ = first.Write(payload)
		_ = first.CloseWrite()
	}()
	got := readN(t, second, len(payload))
	if !bytes.Equal(got, payload) {
		t.Fatal("relay-only payload mismatch")
	}
	if first.Switched() || second.Switched() {
		t.Fatal("relay-only session switched")
	}
}

func TestFailoverDirectLarge(t *testing.T) {
	directA, directB := net.Pipe()
	first, err := newFailover(directA, nil, testConfig())
	if err != nil {
		t.Fatalf("first failover: %v", err)
	}
	second, err := newFailover(directB, nil, testConfig())
	if err != nil {
		t.Fatalf("second failover: %v", err)
	}
	t.Cleanup(func() {
		_ = first.Close()
		_ = second.Close()
	})
	payload := make([]byte, 1<<20)
	for index := range payload {
		payload[index] = byte(index)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, err := first.Write(payload)
		if err == nil {
			err = first.CloseWrite()
		}
		writeDone <- err
	}()
	got := readN(t, second, len(payload))
	if err := <-writeDone; err != nil {
		t.Fatalf("write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("direct payload mismatch")
	}
}

func TestFailoverDefaults(t *testing.T) {
	config := defaultFailoverConfig()
	if config.heartbeat != 500*time.Millisecond || config.timeout != 1500*time.Millisecond {
		t.Fatalf("defaults = %+v", config)
	}
}

func TestFailoverFinAndClose(t *testing.T) {
	directA, directB := net.Pipe()
	first, err := newFailover(directA, nil, testConfig())
	if err != nil {
		t.Fatalf("first failover: %v", err)
	}
	second, err := newFailover(directB, nil, testConfig())
	if err != nil {
		t.Fatalf("second failover: %v", err)
	}
	t.Cleanup(func() {
		_ = first.Close()
		_ = second.Close()
	})
	if _, err := first.Write([]byte("fin-data")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := first.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	if got := readN(t, second, 8); string(got) != "fin-data" {
		t.Fatalf("read = %q", got)
	}
	done := make(chan error, 1)
	go func() {
		var buffer [1]byte
		_, err := second.Read(buffer[:])
		done <- err
	}()
	select {
	case err := <-done:
		if err != io.EOF {
			t.Fatalf("read after fin = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("EOF timed out")
	}
}

func TestFailoverPeerFinThenTransportClose(t *testing.T) {
	directA, directB := net.Pipe()
	first, err := newFailover(directA, nil, testConfig())
	if err != nil {
		t.Fatalf("first failover: %v", err)
	}
	second, err := newFailover(directB, nil, testConfig())
	if err != nil {
		t.Fatalf("second failover: %v", err)
	}
	t.Cleanup(func() {
		_ = first.Close()
		_ = second.Close()
	})
	if _, err := first.Write([]byte("fin-data")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := first.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !second.finRecv.Load() {
		if time.Now().After(deadline) {
			t.Fatal("peer fin was not received")
		}
		time.Sleep(time.Millisecond)
	}
	// The stdio CLI closes the whole transport once both copy directions
	// finish; the receiver must still observe the queued data and a clean EOF.
	if err := first.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	buffer := make([]byte, 8)
	if _, err := io.ReadFull(second, buffer); err != nil {
		t.Fatalf("read after peer close: %v", err)
	}
	if string(buffer) != "fin-data" {
		t.Fatalf("read = %q", buffer)
	}
	var one [1]byte
	if _, err := second.Read(one[:]); err != io.EOF {
		t.Fatalf("read after fin = %v, want EOF", err)
	}
}

func TestFailoverSendQueueLimit(t *testing.T) {
	direct := newBlackholeStream()
	config := testConfig()
	config.maxOutstanding = 1
	first, err := newFailover(direct, nil, config)
	if err != nil {
		t.Fatalf("failover: %v", err)
	}
	defer func() { _ = first.Close() }()
	buffer := make([]byte, maxFrameData)
	if _, err := first.Write(buffer); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if _, err := first.Write(buffer); err != errSendQueueFull {
		t.Fatalf("second write = %v, want %v", err, errSendQueueFull)
	}
	first.sendMu.Lock()
	queued := len(first.sendQueue)
	first.sendMu.Unlock()
	if queued != 1 {
		t.Fatalf("queued frames = %d, want 1 (failed write must not enqueue)", queued)
	}
}

func TestFailoverSendQueuePreflight(t *testing.T) {
	direct := newBlackholeStream()
	config := testConfig()
	config.maxOutstanding = 2
	first, err := newFailover(direct, nil, config)
	if err != nil {
		t.Fatalf("failover: %v", err)
	}
	defer func() { _ = first.Close() }()
	if _, err := first.Write(make([]byte, 3*maxFrameData)); err != errSendQueueFull {
		t.Fatalf("write = %v, want %v", err, errSendQueueFull)
	}
	first.sendMu.Lock()
	queued := len(first.sendQueue)
	next := first.nextSeq
	first.sendMu.Unlock()
	if queued != 0 || next != 1 {
		t.Fatalf("queue/nextSeq = %d/%d, want 0/1", queued, next)
	}
}

func TestFailoverCloseWriteWaitsForWindow(t *testing.T) {
	direct := newBlackholeStream()
	config := testConfig()
	config.maxOutstanding = 1
	first, err := newFailover(direct, nil, config)
	if err != nil {
		t.Fatalf("failover: %v", err)
	}
	defer func() { _ = first.Close() }()
	if _, err := first.Write(make([]byte, maxFrameData)); err != nil {
		t.Fatalf("write: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- first.CloseWrite() }()
	select {
	case err := <-done:
		t.Fatalf("CloseWrite returned before capacity: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	first.acknowledge(1)
	deadline := time.Now().Add(2 * time.Second)
	for {
		first.sendMu.Lock()
		sent := first.finSent
		finSeq := first.finSeq
		first.sendMu.Unlock()
		if sent {
			first.acknowledge(finSeq)
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fin was not queued after capacity was released")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("CloseWrite did not finish")
	}
}

type writeCountingConn struct {
	net.Conn
	writes atomic.Int64
}

func (c *writeCountingConn) Write(buffer []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(buffer)
}

func TestStandbyRelayHeartbeat(t *testing.T) {
	directA, directB := net.Pipe()
	relayA, relayB := net.Pipe()
	countingA := &writeCountingConn{Conn: relayA}
	countingB := &writeCountingConn{Conn: relayB}
	first, err := newFailover(directA, countingA, testConfig())
	if err != nil {
		t.Fatalf("first failover: %v", err)
	}
	second, err := newFailover(directB, countingB, testConfig())
	if err != nil {
		t.Fatalf("second failover: %v", err)
	}
	t.Cleanup(func() {
		_ = first.Close()
		_ = second.Close()
	})
	deadline := time.Now().Add(2 * time.Second)
	for countingA.writes.Load() == 0 || countingB.writes.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("standby relay did not receive heartbeats: %d/%d", countingA.writes.Load(), countingB.writes.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if first.Switched() || second.Switched() {
		t.Fatalf("standby keepalive caused a switch: %v/%v", first.Switched(), second.Switched())
	}
	if _, err := first.Write([]byte("direct")); err != nil {
		t.Fatalf("direct write: %v", err)
	}
	if got := readN(t, second, 6); string(got) != "direct" {
		t.Fatalf("direct read = %q", got)
	}
	_ = directA.Close()
	_ = directB.Close()
	if _, err := first.Write([]byte("relay")); err != nil {
		t.Fatalf("relay write: %v", err)
	}
	if got := readN(t, second, 5); string(got) != "relay" {
		t.Fatalf("relay read = %q", got)
	}
	if !first.Switched() || !second.Switched() {
		t.Fatalf("switched = %v/%v, want true/true", first.Switched(), second.Switched())
	}
}
