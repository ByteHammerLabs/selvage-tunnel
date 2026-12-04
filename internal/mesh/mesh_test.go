package mesh

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	clockpkg "github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
)

func newTestMesh(t *testing.T, id string, config Config) *Mesh {
	t.Helper()
	clk, _ := clockpkg.NewManual(1_000)
	machine, _ := New(id, "eu", "shared-token", clk, config)
	return machine
}

func testConfig() Config {
	config := DefaultConfig()
	config.Discovery = time.Hour
	config.Ping = time.Hour
	config.Dead = time.Hour
	return config
}

// A frame over the limit is refused before its body is read.
func TestFramesOverTheLimitAreRefusedBeforeTheirBodyIsRead(t *testing.T) {
	var buffer []byte
	huge := bytes.NewReader([]byte{0x10, 0, 0, 0})
	_, err := readFrame(frameReader{reader: bufio.NewReader(huge)}, &buffer, time.Second, MaxFrame)
	if err == nil || !strings.Contains(err.Error(), "a frame of") {
		t.Fatalf("an oversized frame: %v", err)
	}
	if cap(buffer) >= 1024 {
		t.Fatalf("the buffer grew to %d bytes before the frame was refused", cap(buffer))
	}
	// The first frame after the handshake is hello, which may only be a few KiB.
	hello := bytes.NewReader([]byte{0, 0, 0x20, 0})
	if _, err := readFrame(frameReader{reader: bufio.NewReader(hello)}, &buffer, time.Second, MaxHello); err == nil {
		t.Fatal("an oversized hello was accepted")
	}
	if got := saneTime(5, 10); got != 5 {
		t.Fatalf("sane_time(5, 10) = %d", got)
	}
	if got := saneTime(10+MaxClockAheadMS, 10); got != 10+MaxClockAheadMS {
		t.Fatalf("sane_time at the limit = %d", got)
	}
	if got := saneTime(math.MaxUint64, 10); got != 10 {
		t.Fatalf("sane_time(u64::MAX, 10) = %d", got)
	}
}

func TestSaneTimeClampsTheFuture(t *testing.T) {
	cases := []struct {
		at   uint64
		now  uint64
		want uint64
	}{
		{0, 0, 0},
		{9, 10, 9},
		{10, 10, 10},
		{10 + MaxClockAheadMS - 1, 10, 10 + MaxClockAheadMS - 1},
		{10 + MaxClockAheadMS, 10, 10 + MaxClockAheadMS},
		{10 + MaxClockAheadMS + 1, 10, 10},
		{math.MaxUint64, 1, 1},
	}
	for _, one := range cases {
		if got := saneTime(one.at, one.now); got != one.want {
			t.Fatalf("sane_time(%d, %d) = %d, want %d", one.at, one.now, got, one.want)
		}
	}
}

func TestValidIDAndValidNonce(t *testing.T) {
	validIDs := []string{"a", "machine-1", "a.b_c", strings.Repeat("x", 191)}
	for _, id := range validIDs {
		if !validID(id) {
			t.Fatalf("valid_id(%q) = false", id)
		}
	}
	invalidIDs := []string{"", strings.Repeat("x", 192), "a b", "a\tb", "é"}
	for _, id := range invalidIDs {
		if validID(id) {
			t.Fatalf("valid_id(%q) = true", id)
		}
	}
	if !validNonce(strings.Repeat("a", 16)) || !validNonce(strings.Repeat("F0", 64)) {
		t.Fatal("a hex nonce of 16..128 characters was refused")
	}
	for _, nonce := range []string{"", strings.Repeat("a", 15), strings.Repeat("a", 129), strings.Repeat("a", 15) + "g"} {
		if validNonce(nonce) {
			t.Fatalf("valid_nonce(%q) = true", nonce)
		}
	}
}

func TestEncodesFramesAsLengthPrefixedJSON(t *testing.T) {
	frame := Frame{Kind: FrameHello, Hello: &Hello{Version: Version, MachineID: "a", Region: "eu", Address: "10.0.0.1:9000", Epoch: 7, StartedAt: 3}}
	encoded := encode(frame)
	length := int(binary.BigEndian.Uint32(encoded[:4]))
	if length != len(encoded)-4 {
		t.Fatalf("the length prefix says %d but the body is %d bytes", length, len(encoded)-4)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded[4:], &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["type"] != "hello" || decoded["machine_id"] != "a" || decoded["epoch"] != float64(7) {
		t.Fatalf("a hello frame: %v", decoded)
	}
	short := encode(Frame{Kind: FrameSnapshot, Snapshot: &Snapshot{Epoch: 1, Seq: 0, SentAt: 0, Entries: nil}})
	var snapshot map[string]any
	if err := json.Unmarshal(short[4:], &snapshot); err != nil {
		t.Fatal(err)
	}
	if _, ok := snapshot["more"]; ok {
		t.Fatalf("a snapshot without more serialized it: %v", snapshot)
	}
	if entries, ok := snapshot["entries"].([]any); !ok || len(entries) != 0 {
		t.Fatalf("an empty snapshot entries: %v", snapshot["entries"])
	}
	long := encode(Frame{Kind: FrameSnapshot, Snapshot: &Snapshot{Epoch: 1, Seq: 0, SentAt: 0, Entries: []Entry{}, More: true}})
	var withMore map[string]any
	if err := json.Unmarshal(long[4:], &withMore); err != nil {
		t.Fatal(err)
	}
	if withMore["more"] != true {
		t.Fatalf("a snapshot with more: %v", withMore)
	}
	part := encode(Frame{Kind: FrameSnapshotPart, SnapshotPart: &SnapshotPart{Entries: nil, More: false}})
	var partJSON map[string]any
	if err := json.Unmarshal(part[4:], &partJSON); err != nil {
		t.Fatal(err)
	}
	if more, ok := partJSON["more"]; !ok || more != false {
		t.Fatalf("a snapshot part always carries more: %v", partJSON)
	}
}

func TestDecodesUnknownFrameAndEventTags(t *testing.T) {
	var frame Frame
	if err := json.Unmarshal([]byte(`{"type":"from_the_future","payload":1}`), &frame); err != nil {
		t.Fatal(err)
	}
	if frame.Kind != FrameUnknown {
		t.Fatalf("an unknown frame tag decoded as %q", frame.Kind)
	}
	var event Event
	if err := json.Unmarshal([]byte(`{"type":"from_the_future"}`), &event); err != nil {
		t.Fatal(err)
	}
	if event.Kind != EventUnknown {
		t.Fatalf("an unknown event tag decoded as %q", event.Kind)
	}
	if err := json.Unmarshal([]byte(`{"type":"tunnel_created","tunnel":"t"}`), &event); err != nil {
		t.Fatal(err)
	}
	if event.Kind != EventTunnelCreated || event.Tunnel != "t" {
		t.Fatalf("a tunnel_created event: %+v", event)
	}
	if err := json.Unmarshal([]byte(`{"type":"tunnel_created"}`), &event); err == nil {
		t.Fatal("a tunnel_created event without a tunnel was accepted")
	}
	if err := json.Unmarshal([]byte(`{"type":"leaving","tunnel":"t"}`), &event); err != nil {
		t.Fatal(err)
	}
	if event.Kind != EventLeaving || event.Tunnel != "" {
		t.Fatalf("a leaving event: %+v", event)
	}
	encoded, err := json.Marshal(Event{Kind: EventJobEnqueued})
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"type":"job_enqueued"}` {
		t.Fatalf("a job_enqueued event encoded as %s", encoded)
	}
}

func TestSnapshotChunksByEncodedSize(t *testing.T) {
	config := testConfig()
	config.SnapshotChunk = 100
	machine := newTestMesh(t, "a", config)
	for bridge := uint64(1); bridge <= 5; bridge++ {
		machine.Attached("t", bridge, []string{"r"}, 1_000)
	}
	_, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, queue := machine.subscribe(cancel)
	defer queue.Close()
	frames := drainFrames(t, queue)
	if len(frames) < 2 {
		t.Fatalf("a snapshot of %d bytes stayed in %d frame(s)", 5*60, len(frames))
	}
	if frames[0].Kind != FrameSnapshot || !frames[0].Snapshot.More {
		t.Fatalf("the first frame of a chunked snapshot: %+v", frames[0])
	}
	for index, frame := range frames[1:] {
		if frame.Kind != FrameSnapshotPart {
			t.Fatalf("frame %d of a chunked snapshot is %q", index+1, frame.Kind)
		}
		wantMore := index+2 < len(frames)
		if frame.SnapshotPart.More != wantMore {
			t.Fatalf("frame %d has more=%v, want %v", index+1, frame.SnapshotPart.More, wantMore)
		}
	}
	total := len(frames[0].Snapshot.Entries)
	for _, frame := range frames[1:] {
		total += len(frame.SnapshotPart.Entries)
	}
	if total != 5 {
		t.Fatalf("a chunked snapshot carried %d of 5 entries", total)
	}
}

func drainFrames(t *testing.T, queue *frameQueue) []Frame {
	t.Helper()
	frames := make([]Frame, 0, 8)
	for {
		encoded, ok := queue.TryRecv()
		if !ok {
			return frames
		}
		if len(encoded) < 4 {
			t.Fatalf("a queued frame of %d bytes", len(encoded))
		}
		var frame Frame
		if err := json.Unmarshal(encoded[4:], &frame); err != nil {
			t.Fatalf("decoding a queued frame: %v", err)
		}
		frames = append(frames, frame)
	}
}

func registerTestPeer(t *testing.T, machine *Mesh, hello Hello) uint64 {
	t.Helper()
	link := machine.nextLink.Add(1) - 1
	if !machine.register(hello, link, "10.0.0.9:9000", func() {}) {
		t.Fatal("a first link to a peer was refused")
	}
	return link
}

func applySnapshot(t *testing.T, machine *Mesh, machineID string, link uint64, epoch uint64, entries []Entry) {
	t.Helper()
	if err := machine.apply(machineID, link, Frame{Kind: FrameSnapshot, Snapshot: &Snapshot{
		Epoch: epoch, Seq: 0, SentAt: 0, Entries: entries,
	}}); err != nil {
		t.Fatalf("applying a snapshot: %v", err)
	}
}

func TestLocatePrefersTheNewestAttach(t *testing.T) {
	machine := newTestMesh(t, "a", testConfig())
	link := registerTestPeer(t, machine, Hello{Version: Version, MachineID: "b", Region: "eu", Address: "10.0.0.2:9000", Epoch: 7, StartedAt: 1})
	applySnapshot(t, machine, "b", link, 7, []Entry{
		{Tunnel: "t", Bridge: 1, Routes: []string{"r1"}, AttachedAt: 100},
		{Tunnel: "t", Bridge: 2, Routes: []string{"r1"}, AttachedAt: 300},
		{Tunnel: "t", Bridge: 3, Routes: []string{"r2"}, AttachedAt: 200},
	})
	if found := machine.Locate("t", "r1", nil); found == nil || found.MachineID != "b" || found.Address != "10.0.0.2:9000" {
		t.Fatalf("locate(t, r1) = %+v", found)
	}
	if found := machine.Locate("t", "r3", nil); found != nil {
		t.Fatalf("locate(t, r3) = %+v", found)
	}
	except := "b"
	if found := machine.Locate("t", "r1", &except); found != nil {
		t.Fatalf("locate(t, r1, except b) = %+v", found)
	}
	link2 := registerTestPeer(t, machine, Hello{Version: Version, MachineID: "c", Region: "us", Address: "10.0.0.3:9000", Epoch: 9, StartedAt: 2})
	applySnapshot(t, machine, "c", link2, 9, []Entry{{Tunnel: "t", Bridge: 9, Routes: []string{"r1"}, AttachedAt: 400}})
	if found := machine.Locate("t", "r1", nil); found == nil || found.MachineID != "c" || found.Region != "us" {
		t.Fatalf("locate(t, r1) with two holders = %+v", found)
	}
	if found := machine.Locate("t", "r1", &except); found == nil || found.MachineID != "c" {
		t.Fatalf("locate(t, r1, except b) with two holders = %+v", found)
	}
}

func TestHoldersDeduplicatesMachines(t *testing.T) {
	machine := newTestMesh(t, "a", testConfig())
	link := registerTestPeer(t, machine, Hello{Version: Version, MachineID: "b", Region: "eu", Address: "10.0.0.2:9000", Epoch: 7, StartedAt: 1})
	applySnapshot(t, machine, "b", link, 7, []Entry{
		{Tunnel: "t", Bridge: 1, Routes: []string{"r1"}, AttachedAt: 100},
		{Tunnel: "t", Bridge: 2, Routes: []string{"r2"}, AttachedAt: 100},
		{Tunnel: "other", Bridge: 3, Routes: []string{"r1"}, AttachedAt: 100},
	})
	link2 := registerTestPeer(t, machine, Hello{Version: Version, MachineID: "c", Region: "us", Address: "10.0.0.3:9000", Epoch: 9, StartedAt: 2})
	applySnapshot(t, machine, "c", link2, 9, []Entry{{Tunnel: "t", Bridge: 9, Routes: []string{"r3"}, AttachedAt: 100}})
	if found := machine.Holders("t", []string{"r1"}); len(found) != 1 || found[0].MachineID != "b" {
		t.Fatalf("holders(t, [r1]) = %+v", found)
	}
	if found := machine.Holders("t", nil); len(found) != 2 {
		t.Fatalf("holders(t, []) = %+v", found)
	}
	if found := machine.Holders("t", []string{"r3"}); len(found) != 1 || found[0].MachineID != "c" {
		t.Fatalf("holders(t, [r3]) = %+v", found)
	}
	if found := machine.Holders("t", []string{"r9"}); len(found) != 0 {
		t.Fatalf("holders(t, [r9]) = %+v", found)
	}
}

func TestRegisterKeepsTheBetterLink(t *testing.T) {
	machine := newTestMesh(t, "a", testConfig())
	hello := Hello{Version: Version, MachineID: "b", Region: "eu", Address: "10.0.0.2:9000", Epoch: 7, StartedAt: 1}
	if !machine.register(hello, 1, "10.0.0.1:9000", func() {}) {
		t.Fatal("the first link was refused")
	}
	other := hello
	other.Address = "10.0.0.4:9000"
	if machine.register(other, 2, "10.0.0.1:9000", func() {}) {
		t.Fatal("a link from another address took a linked machine's ID")
	}
	older := hello
	older.StartedAt = 0
	if machine.register(older, 3, "10.0.0.1:9000", func() {}) {
		t.Fatal("an older life replaced a newer one")
	}
	newer := hello
	newer.StartedAt = 2
	if !machine.register(newer, 4, "10.0.0.1:9000", func() {}) {
		t.Fatal("a newer life was refused")
	}
	hello = newer
	if !machine.register(hello, 5, "10.0.0.0:9000", func() {}) {
		t.Fatal("the link dialed by the lower address lost")
	}
	if machine.register(hello, 6, "10.0.0.2:9000", func() {}) {
		t.Fatal("the link dialed by the higher address won")
	}
	if machine.register(hello, 7, "10.0.0.0:9000", func() {}) != true {
		t.Fatal("an equal link did not replace the old one")
	}
	machine.Partition("b", true)
	if machine.register(hello, 8, "10.0.0.0:9000", func() {}) {
		t.Fatal("a partitioned machine was linked")
	}
	machine.Partition("b", false)
	if !machine.IsUp("b") {
		t.Fatal("a partition cut the existing link's registration")
	}
}

func TestApplyRejectsOutOfOrderChanges(t *testing.T) {
	machine := newTestMesh(t, "a", testConfig())
	link := registerTestPeer(t, machine, Hello{Version: Version, MachineID: "b", Region: "eu", Address: "10.0.0.2:9000", Epoch: 7, StartedAt: 1})
	if err := machine.apply("b", link+1, Frame{Kind: FramePing, Ping: &Ping{}}); err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("a frame on a replaced link: %v", err)
	}
	if err := machine.apply("b", link, Frame{Kind: FrameHello, Hello: &Hello{}}); err == nil || !strings.Contains(err.Error(), "second hello") {
		t.Fatalf("a second hello: %v", err)
	}
	if err := machine.apply("b", link, Frame{Kind: FrameSnapshotPart, SnapshotPart: &SnapshotPart{}}); err == nil || !strings.Contains(err.Error(), "without a snapshot") {
		t.Fatalf("a snapshot part without a snapshot: %v", err)
	}
	if err := machine.apply("b", link, Frame{Kind: FrameSnapshot, Snapshot: &Snapshot{Epoch: 8}}); err == nil || !strings.Contains(err.Error(), "another epoch") {
		t.Fatalf("a snapshot of another epoch: %v", err)
	}
	if err := machine.apply("b", link, Frame{Kind: FrameAttached, Attached: &Attached{Seq: 2, Entry: Entry{Bridge: 1}}}); err == nil || !strings.Contains(err.Error(), "sequence 2 after 0") {
		t.Fatalf("a change out of order: %v", err)
	}
	if err := machine.apply("b", link, Frame{Kind: FrameSnapshot, Snapshot: &Snapshot{Epoch: 7, Seq: 0, More: true}}); err != nil {
		t.Fatalf("an opening snapshot: %v", err)
	}
	if err := machine.apply("b", link, Frame{Kind: FrameAttached, Attached: &Attached{Seq: 1, Entry: Entry{Bridge: 1}}}); err == nil || !strings.Contains(err.Error(), "inside a snapshot") {
		t.Fatalf("a change inside a snapshot: %v", err)
	}
	if err := machine.apply("b", link, Frame{Kind: FrameSnapshotPart, SnapshotPart: &SnapshotPart{Entries: []Entry{{Tunnel: "t", Bridge: 1}}, More: false}}); err != nil {
		t.Fatalf("the last snapshot part: %v", err)
	}
	if err := machine.apply("b", link, Frame{Kind: FrameAttached, Attached: &Attached{Seq: 1, Entry: Entry{Tunnel: "t", Bridge: 1, Routes: []string{"r"}, AttachedAt: 1}}}); err != nil {
		t.Fatalf("a change after the snapshot closed: %v", err)
	}
	if err := machine.apply("b", link, Frame{Kind: FrameDetached, Detached: &Detached{Seq: 1, Tunnel: "t", Bridge: 1}}); err == nil || !strings.Contains(err.Error(), "sequence 1 after 1") {
		t.Fatalf("a detach out of order: %v", err)
	}
	if err := machine.apply("b", link, Frame{Kind: FrameDetached, Detached: &Detached{Seq: 2, Tunnel: "t", Bridge: 1}}); err != nil {
		t.Fatalf("a detach in order: %v", err)
	}
	if found := machine.Locate("t", "r", nil); found != nil {
		t.Fatalf("a detached entry was still located: %+v", found)
	}
}

type recordingConn struct {
	net.Conn
	mu       sync.Mutex
	received []byte
}

func (conn *recordingConn) Read(payload []byte) (int, error) {
	read, err := conn.Conn.Read(payload)
	conn.mu.Lock()
	conn.received = append(conn.received, payload[:read]...)
	conn.mu.Unlock()
	return read, err
}

func (conn *recordingConn) bytes() []byte {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return append([]byte(nil), conn.received...)
}

func TestHandshakeNeverSendsTheSecret(t *testing.T) {
	const token = "super-secret-token"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	tcp := listener.Addr().(*net.TCPAddr)
	own := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(tcp.Port))

	acceptor, _ := New("b", "eu", token, mustClock(t), testConfig())
	acceptor.SetAddress(own.String())
	dialer, _ := New("a", "eu", token, mustClock(t), testConfig())
	dialer.SetAddress("127.0.0.1:1")
	defer acceptor.Halt(false)
	defer dialer.Halt(false)

	recorded := make(chan *recordingConn, 1)
	accepted := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			accepted <- err
			return
		}
		wrapped := &recordingConn{Conn: conn}
		recorded <- wrapped
		line, err := readGreeting(wrapped)
		if err != nil {
			accepted <- err
			return
		}
		if !strings.HasPrefix(line, DefaultConfig().Magic) {
			accepted <- errNoGreeting
			return
		}
		remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err != nil {
			accepted <- err
			return
		}
		accepted <- acceptor.Accept(wrapped, strings.TrimPrefix(line, DefaultConfig().Magic), remote, nil)
	}()

	go func() {
		if err := dialer.Dial(own); err != nil {
			t.Error(err)
		}
	}()

	waitFor(t, func() bool { return dialer.IsUp("b") && acceptor.IsUp("a") })
	wrapped := <-recorded
	seen := wrapped.bytes()
	if bytes.Contains(seen, []byte(token)) {
		t.Fatalf("the shared secret went over the wire: %q", seen)
	}
	if !strings.HasPrefix(string(seen), DefaultConfig().Magic) {
		t.Fatalf("the dialer's greeting: %q", seen)
	}
	lines := strings.SplitN(strings.TrimPrefix(string(seen), DefaultConfig().Magic), "\n", 3)
	if len(lines) < 2 {
		t.Fatalf("the dialer sent %d line(s)", len(lines))
	}
	fields := strings.Split(lines[0], " ")
	if len(fields) != 2 || fields[0] != "a" || !validNonce(fields[1]) {
		t.Fatalf("the dialer's greeting fields: %q", fields)
	}
	proof := lines[1]
	if len(proof) != 64 {
		t.Fatalf("the dialer's answer was not a hex proof: %q", proof)
	}
	for index := 0; index < len(proof); index++ {
		if !isHexDigit(proof[index]) {
			t.Fatalf("the dialer's answer was not a hex proof: %q", proof)
		}
	}
}

var errNoGreeting = errors.New("no greeting")

func mustClock(t *testing.T) clockpkg.Clock {
	t.Helper()
	clk, _ := clockpkg.NewManual(1_000)
	return clk
}

func readGreeting(conn net.Conn) (string, error) {
	line := make([]byte, 0, 128)
	for len(line) < maxGreetingBytes {
		var one [1]byte
		if _, err := conn.Read(one[:]); err != nil {
			return "", err
		}
		if one[0] == '\n' {
			return string(line), nil
		}
		line = append(line, one[0])
	}
	return "", errNoGreeting
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the condition never held")
}
