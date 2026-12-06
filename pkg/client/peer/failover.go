package peer

import (
	"encoding/binary"
	"errors"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/p2p"
)

// The session frame layer sits above two reliable byte streams (direct QUIC
// and relay TLS). It lets the stdio application survive a direct path failure:
// data frames are sequenced, acknowledged, and resent on the standby path.
const (
	frameMagic    = "OTP2"
	frameVersion  = 1
	frameHeader   = 18
	maxFrameData  = 32 * 1024
	maxSendQueue  = 1024
	maxReorder    = 256
	readQueueSize = 64
	controlQueue  = 64

	failoverHeartbeat = 500 * time.Millisecond
	failoverTimeout   = 1500 * time.Millisecond
	pathWriteTimeout  = 2 * time.Second
)

const (
	frameData byte = 1
	frameAck  byte = 2
	frameFin  byte = 3
	framePing byte = 4
	framePong byte = 5
)

var (
	errNoFailoverPath = errors.New("peer: no usable session path")
	errFinTimeout     = errors.New("peer: session close was not acknowledged")
	errFrameTooLarge  = errors.New("peer: session frame too large")
	errBadFrame       = errors.New("peer: invalid session frame")
	errSendQueueFull  = errors.New("peer: session send queue is full")
	errReorderFull    = errors.New("peer: session reorder buffer is full")
)

type failoverConfig struct {
	heartbeat      time.Duration
	timeout        time.Duration
	frameSize      int
	maxOutstanding int
	maxReorder     int
	readQueue      int
}

func defaultFailoverConfig() failoverConfig {
	return failoverConfig{
		heartbeat:      failoverHeartbeat,
		timeout:        failoverTimeout,
		frameSize:      maxFrameData,
		maxOutstanding: maxSendQueue,
		maxReorder:     maxReorder,
		readQueue:      readQueueSize,
	}
}

func (c failoverConfig) withDefaults() failoverConfig {
	defaults := defaultFailoverConfig()
	if c.heartbeat <= 0 {
		c.heartbeat = defaults.heartbeat
	}
	if c.timeout <= 0 {
		c.timeout = defaults.timeout
	}
	if c.frameSize <= 0 || c.frameSize > maxFrameData {
		c.frameSize = defaults.frameSize
	}
	if c.maxOutstanding <= 0 {
		c.maxOutstanding = defaults.maxOutstanding
	}
	if c.maxReorder <= 0 {
		c.maxReorder = defaults.maxReorder
	}
	if c.readQueue <= 0 {
		c.readQueue = defaults.readQueue
	}
	return c
}

type failoverFrame struct {
	kind    byte
	seq     uint64
	payload []byte
}

type controlFrame struct {
	data []byte
	done chan struct{}
}

type failoverPath struct {
	name         string
	stream       p2p.Stream
	writeTimeout time.Duration
	send         chan []byte
	control      chan controlFrame
	done         chan struct{}
	dead         atomic.Bool
	closeOnce    sync.Once
	onFail       func()
	onWrite      func(kind byte)
}

func newFailoverPath(name string, stream p2p.Stream) *failoverPath {
	return &failoverPath{
		name:         name,
		stream:       stream,
		writeTimeout: pathWriteTimeout,
		send:         make(chan []byte, maxSendQueue),
		control:      make(chan controlFrame, controlQueue),
		done:         make(chan struct{}),
	}
}

func (p *failoverPath) enqueue(frame []byte) bool {
	if p.dead.Load() {
		return false
	}
	select {
	case p.send <- frame:
		return true
	case <-p.done:
		return false
	default:
		return false
	}
}

func (p *failoverPath) enqueueControl(frame []byte) bool {
	if p.dead.Load() {
		return false
	}
	select {
	case p.control <- controlFrame{data: frame}:
		return true
	case <-p.done:
		return false
	default:
		return false
	}
}

func (p *failoverPath) enqueueControlWait(frame []byte, timeout time.Duration) bool {
	if p.dead.Load() {
		return false
	}
	done := make(chan struct{})
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case p.control <- controlFrame{data: frame, done: done}:
	case <-p.done:
		return false
	case <-timer.C:
		return false
	}
	select {
	case <-done:
		return true
	case <-p.done:
		return false
	case <-timer.C:
		return false
	}
}

func (p *failoverPath) writeLoop() {
	for {
		// ACK/PONG/PING control frames must not sit behind a large data
		// backlog: the peer's heartbeat uses them as liveness evidence.
		var frame []byte
		var control *controlFrame
		select {
		case item := <-p.control:
			control = &item
			frame = item.data
		default:
			select {
			case item := <-p.control:
				control = &item
				frame = item.data
			case frame = <-p.send:
			case <-p.done:
				return
			}
		}
		if p.dead.Load() {
			continue
		}
		if err := p.writeRaw(frame); err != nil {
			p.dead.Store(true)
			if p.onFail != nil {
				p.onFail()
			}
			return
		}
		if control != nil && control.done != nil {
			close(control.done)
			control = nil
		}
		if p.onWrite != nil && len(frame) >= frameHeader {
			p.onWrite(frame[5])
		}
	}
}

func (p *failoverPath) writeRaw(frame []byte) error {
	if setter, ok := p.stream.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = setter.SetWriteDeadline(time.Now().Add(p.writeTimeout))
	}
	_, err := p.stream.Write(frame)
	return err
}

func (p *failoverPath) close() {
	p.closeOnce.Do(func() {
		p.dead.Store(true)
		close(p.done)
		_ = p.stream.Close()
	})
}

type readEvent struct {
	data []byte
	eof  bool
	err  error
}

type failover struct {
	paths  []*failoverPath
	cfg    failoverConfig
	active atomic.Int32

	switched atomic.Bool
	switchAt atomic.Int64
	lastAck  atomic.Int64
	finRecv  atomic.Bool

	finWritten  atomic.Bool
	finAcked    atomic.Bool
	writeNotify chan struct{}
	ackNotify   chan struct{}
	sendNotify  chan struct{}

	readCh  chan readEvent
	readMu  sync.Mutex
	readBuf []byte
	readErr error
	eof     bool

	recvMu   sync.Mutex
	expected uint64
	reorder  map[uint64]failoverFrame

	sendMu    sync.Mutex
	sendQueue map[uint64][]byte
	nextSeq   uint64
	finSent   bool
	finSeq    uint64

	switchMu  sync.Mutex
	closeOnce sync.Once
	closeCh   chan struct{}
	errMu     sync.Mutex
	fatal     error
	wg        sync.WaitGroup
}

func newFailover(direct, relay p2p.Stream, config failoverConfig) (*failover, error) {
	cfg := config.withDefaults()
	paths := make([]*failoverPath, 0, 2)
	if direct != nil {
		paths = append(paths, newFailoverPath("direct", direct))
	}
	if relay != nil {
		paths = append(paths, newFailoverPath("relay", relay))
	}
	if len(paths) == 0 {
		return nil, errNoFailoverPath
	}
	f := &failover{
		paths:       paths,
		cfg:         cfg,
		readCh:      make(chan readEvent, cfg.readQueue),
		reorder:     make(map[uint64]failoverFrame),
		sendQueue:   make(map[uint64][]byte),
		nextSeq:     1,
		expected:    1,
		closeCh:     make(chan struct{}),
		writeNotify: make(chan struct{}, 1),
		ackNotify:   make(chan struct{}, 1),
		sendNotify:  make(chan struct{}, 1),
	}
	f.lastAck.Store(time.Now().UnixNano())
	for _, path := range f.paths {
		path := path
		path.onFail = func() { f.pathFailed(path) }
		path.onWrite = func(kind byte) {
			if kind != frameFin {
				return
			}
			f.finWritten.Store(true)
			select {
			case f.writeNotify <- struct{}{}:
			default:
			}
		}
		f.wg.Add(2)
		go func() {
			defer f.wg.Done()
			path.writeLoop()
		}()
		go f.readPath(path)
	}
	f.wg.Add(1)
	go f.heartbeatLoop()
	return f, nil
}

func (f *failover) readPath(path *failoverPath) {
	defer f.wg.Done()
	for {
		frame, err := readFailoverFrame(path.stream)
		if err != nil {
			f.pathFailed(path)
			return
		}
		f.handleFrame(path, frame)
	}
}

func (f *failover) handleFrame(path *failoverPath, frame failoverFrame) {
	// Standby keepalive pings/pongs must not be mistaken for a peer failover:
	// only data/ack/fin frames prove the peer moved its active path.
	if frame.kind != framePing && frame.kind != framePong {
		f.followPeerPath(path)
	}
	active := f.paths[int(f.active.Load())] == path
	switch frame.kind {
	case frameData, frameFin:
		f.handleData(path, frame)
	case frameAck:
		if active {
			f.lastAck.Store(time.Now().UnixNano())
		}
		f.acknowledge(frame.seq)
	case framePing:
		f.sendControl(path, encodeFailoverFrame(framePong, 0, nil))
	case framePong:
		if active {
			f.lastAck.Store(time.Now().UnixNano())
		}
	default:
		f.pathFailed(path)
	}
}

// followPeerPath makes the receive side follow the sender's failover. Only the
// active path carries data, so a valid frame on our standby path means the peer
// has already switched. Marking the old path dead (and resending outstanding
// frames on the new one) keeps Direct() and writes consistent with the peer
// even when the old local stream has not reported an error yet.
func (f *failover) followPeerPath(path *failoverPath) {
	active := int(f.active.Load())
	if f.paths[active] == path || path.dead.Load() {
		return
	}
	f.paths[active].dead.Store(true)
	f.paths[active].close()
	f.switchActive()
}

func (f *failover) handleData(path *failoverPath, frame failoverFrame) {
	f.recvMu.Lock()
	if frame.seq < f.expected {
		f.recvMu.Unlock()
		f.sendAck(path, f.expected-1)
		return
	}
	if frame.seq > f.expected {
		if len(f.reorder) >= f.cfg.maxReorder {
			f.recvMu.Unlock()
			f.fail(errReorderFull)
			return
		}
		f.reorder[frame.seq] = frame
		f.recvMu.Unlock()
		f.sendAck(path, f.expected-1)
		return
	}
	events := make([]readEvent, 0, 4)
	f.accept(frame, &events)
	for {
		next, ok := f.reorder[f.expected]
		if !ok {
			break
		}
		delete(f.reorder, f.expected)
		f.accept(next, &events)
	}
	ack := f.expected - 1
	f.recvMu.Unlock()
	hasFin := false
	for _, event := range events {
		if event.eof {
			hasFin = true
			break
		}
	}
	if hasFin {
		f.sendAckWait(path, ack)
	} else {
		f.sendAck(path, ack)
	}
	f.deliver(events)
}

func (f *failover) accept(frame failoverFrame, events *[]readEvent) {
	if frame.kind == frameFin {
		f.finRecv.Store(true)
		*events = append(*events, readEvent{eof: true})
	} else {
		*events = append(*events, readEvent{data: frame.payload})
	}
	f.expected++
}

func (f *failover) deliver(events []readEvent) {
	for _, event := range events {
		select {
		case f.readCh <- event:
		case <-f.closeCh:
			return
		}
	}
}

func (f *failover) sendAck(path *failoverPath, ack uint64) {
	f.sendControl(path, encodeFailoverFrame(frameAck, ack, nil))
}

// sendAckWait is used for the fin ACK: the peer's CloseWrite waits for it, so
// it must be on the wire before the application can observe EOF and close.
func (f *failover) sendAckWait(path *failoverPath, ack uint64) {
	_ = path.enqueueControlWait(encodeFailoverFrame(frameAck, ack, nil), pathWriteTimeout)
}

func (f *failover) sendControl(path *failoverPath, frame []byte) {
	// Control frames are advisory; dropping one on a full queue is recovered
	// by the sender's heartbeat/retransmit and avoids blocking the reader.
	_ = path.enqueueControl(frame)
}

func (f *failover) acknowledge(ack uint64) {
	f.sendMu.Lock()
	released := false
	for seq := range f.sendQueue {
		if seq <= ack {
			delete(f.sendQueue, seq)
			released = true
		}
	}
	finSeq := f.finSeq
	f.sendMu.Unlock()
	if released {
		select {
		case f.sendNotify <- struct{}{}:
		default:
		}
	}
	if finSeq != 0 && ack >= finSeq && !f.finAcked.Swap(true) {
		select {
		case f.ackNotify <- struct{}{}:
		default:
		}
	}
}

func (f *failover) pathFailed(path *failoverPath) {
	path.dead.Store(true)
	path.close()
	if f.paths[int(f.active.Load())] == path {
		f.switchActive()
	}
	if f.allDead() {
		f.fail(errNoFailoverPath)
	}
}

func (f *failover) allDead() bool {
	for _, path := range f.paths {
		if !path.dead.Load() {
			return false
		}
	}
	return true
}

func (f *failover) switchActive() {
	f.switchMu.Lock()
	defer f.switchMu.Unlock()
	for {
		active := int(f.active.Load())
		if !f.paths[active].dead.Load() {
			return
		}
		next := -1
		for index, path := range f.paths {
			if index != active && !path.dead.Load() {
				next = index
				break
			}
		}
		if next < 0 {
			f.fail(errNoFailoverPath)
			return
		}
		// Publish the switch before the active index: observers that see the
		// new active path must also see Switched()==true, otherwise Direct()
		// can briefly claim a relay path is still direct.
		f.switchAt.Store(time.Now().UnixNano())
		f.lastAck.Store(time.Now().UnixNano())
		f.switched.Store(true)
		f.active.Store(int32(next))
		f.resendAll(f.paths[next])
		if !f.paths[next].dead.Load() {
			return
		}
	}
}

func (f *failover) resendAll(path *failoverPath) {
	f.sendMu.Lock()
	sequences := make([]uint64, 0, len(f.sendQueue))
	for seq := range f.sendQueue {
		sequences = append(sequences, seq)
	}
	sort.Slice(sequences, func(i, j int) bool { return sequences[i] < sequences[j] })
	frames := make([][]byte, 0, len(sequences))
	for _, seq := range sequences {
		frames = append(frames, f.sendQueue[seq])
	}
	f.sendMu.Unlock()
	for _, frame := range frames {
		if !path.enqueue(frame) {
			path.dead.Store(true)
			return
		}
	}
}

func (f *failover) sendFrame(frame []byte) error {
	for {
		select {
		case <-f.closeCh:
			return io.ErrClosedPipe
		default:
		}
		if err := f.fatalError(); err != nil {
			return err
		}
		active := int(f.active.Load())
		path := f.paths[active]
		if path.dead.Load() {
			f.switchActive()
			continue
		}
		if path.enqueue(frame) {
			return nil
		}
		path.dead.Store(true)
		path.close()
		f.switchActive()
	}
}

func (f *failover) heartbeatLoop() {
	defer f.wg.Done()
	ticker := time.NewTicker(f.cfg.heartbeat)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			last := time.Unix(0, f.lastAck.Load())
			if time.Since(last) > f.cfg.timeout {
				active := int(f.active.Load())
				f.paths[active].dead.Store(true)
				f.paths[active].close()
				f.switchActive()
				if f.fatalError() != nil {
					return
				}
			}
			for _, path := range f.paths {
				if path.dead.Load() {
					continue
				}
				_ = path.enqueueControl(encodeFailoverFrame(framePing, 0, nil))
			}
		case <-f.closeCh:
			return
		}
	}
}

func (f *failover) Write(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	select {
	case <-f.closeCh:
		return 0, io.ErrClosedPipe
	default:
	}
	if err := f.fatalError(); err != nil {
		return 0, err
	}
	need := (len(buffer) + f.cfg.frameSize - 1) / f.cfg.frameSize
	if need > f.cfg.maxOutstanding {
		return 0, errSendQueueFull
	}
	f.sendMu.Lock()
	if f.finSent {
		f.sendMu.Unlock()
		return 0, io.ErrClosedPipe
	}
	// Preflight the whole batch so a full window cannot leave unsent frames
	// (and consumed sequence numbers) behind.
	if len(f.sendQueue)+need > f.cfg.maxOutstanding {
		f.sendMu.Unlock()
		return 0, errSendQueueFull
	}
	frames := make([][]byte, 0, need)
	remaining := buffer
	for len(remaining) > 0 {
		size := len(remaining)
		if size > f.cfg.frameSize {
			size = f.cfg.frameSize
		}
		seq := f.nextSeq
		f.nextSeq++
		frame := encodeFailoverFrame(frameData, seq, remaining[:size])
		f.sendQueue[seq] = frame
		frames = append(frames, frame)
		remaining = remaining[size:]
	}
	f.sendMu.Unlock()
	written := 0
	for _, frame := range frames {
		if err := f.sendFrame(frame); err != nil {
			return written, err
		}
		written += len(frame) - frameHeader
	}
	return written, nil
}

func (f *failover) CloseWrite() error {
	select {
	case <-f.closeCh:
		return io.ErrClosedPipe
	default:
	}
	f.sendMu.Lock()
	if f.finSent {
		f.sendMu.Unlock()
		return nil
	}
	f.sendMu.Unlock()
	frame, err := f.enqueueFin()
	if err != nil {
		return err
	}
	if frame == nil {
		return nil
	}
	if err := f.sendFrame(frame); err != nil {
		return err
	}
	return f.waitFinAck()
}

// enqueueFin waits for one free send-window slot, then queues the fin. Closing
// the session while waiting unblocks the caller without losing accepted data.
func (f *failover) enqueueFin() ([]byte, error) {
	for {
		select {
		case <-f.closeCh:
			return nil, io.ErrClosedPipe
		default:
		}
		if err := f.fatalError(); err != nil {
			return nil, err
		}
		f.sendMu.Lock()
		if f.finSent {
			f.sendMu.Unlock()
			return nil, nil
		}
		if len(f.sendQueue) < f.cfg.maxOutstanding {
			f.finSent = true
			seq := f.nextSeq
			f.nextSeq++
			f.finSeq = seq
			frame := encodeFailoverFrame(frameFin, seq, nil)
			f.sendQueue[seq] = frame
			f.sendMu.Unlock()
			return frame, nil
		}
		f.sendMu.Unlock()
		select {
		case <-f.sendNotify:
		case <-f.closeCh:
			return nil, io.ErrClosedPipe
		}
	}
}

// waitFinAck keeps the transport open until the peer acknowledges the fin.
// Without it, the sender can close immediately after the last write while the
// peer still has queued relay frames, truncating a multi-megabyte transfer.
func (f *failover) waitFinAck() error {
	if f.finAcked.Load() {
		return nil
	}
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		if f.finAcked.Load() {
			return nil
		}
		if err := f.fatalError(); err != nil {
			return err
		}
		select {
		case <-f.ackNotify:
		case <-f.closeCh:
			if f.finAcked.Load() {
				return nil
			}
			if err := f.fatalError(); err != nil {
				return err
			}
			return io.ErrClosedPipe
		case <-timer.C:
			return errFinTimeout
		}
	}
}

func (f *failover) Read(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	for {
		if n, done, err := f.readBuffered(buffer); done {
			return n, err
		}
		select {
		case event := <-f.readCh:
			f.applyReadEvent(event)
		case <-f.closeCh:
			// A path failure can race a peer fin that was already accepted and
			// queued. Drain what was delivered before deciding between data,
			// a clean EOF, and a real read error.
			for drained := false; !drained; {
				select {
				case event := <-f.readCh:
					f.applyReadEvent(event)
				default:
					drained = true
				}
			}
			if n, done, err := f.readBuffered(buffer); done {
				return n, err
			}
			if f.finRecv.Load() {
				return 0, io.EOF
			}
			return 0, io.ErrClosedPipe
		}
	}
}

func (f *failover) readBuffered(buffer []byte) (int, bool, error) {
	f.readMu.Lock()
	defer f.readMu.Unlock()
	if len(f.readBuf) > 0 {
		n := copy(buffer, f.readBuf)
		f.readBuf = f.readBuf[n:]
		return n, true, nil
	}
	if f.eof {
		return 0, true, io.EOF
	}
	if f.readErr != nil {
		return 0, true, f.readErr
	}
	return 0, false, nil
}

func (f *failover) applyReadEvent(event readEvent) {
	f.readMu.Lock()
	defer f.readMu.Unlock()
	switch {
	case event.err != nil:
		if f.readErr == nil {
			f.readErr = event.err
		}
	case event.eof:
		f.eof = true
	default:
		f.readBuf = append(f.readBuf, event.data...)
	}
}

func (f *failover) Close() error {
	f.closeOnce.Do(func() {
		f.flushFin()
		close(f.closeCh)
		for _, path := range f.paths {
			path.close()
		}
	})
	f.wg.Wait()
	return nil
}

// flushFin waits briefly for a fin queued by CloseWrite to be written. The
// session is closed right after the stdio copy loop finishes, and closing the
// transport first would drop the fin (and any data before it in the queue).
func (f *failover) flushFin() {
	f.sendMu.Lock()
	sent := f.finSent
	f.sendMu.Unlock()
	if !sent || f.finWritten.Load() {
		return
	}
	timer := time.NewTimer(pathWriteTimeout)
	defer timer.Stop()
	for !f.finWritten.Load() {
		if f.fatalError() != nil {
			return
		}
		select {
		case <-f.writeNotify:
		case <-timer.C:
			return
		}
	}
}

func (f *failover) fail(err error) {
	f.closeOnce.Do(func() {
		f.errMu.Lock()
		f.fatal = err
		f.errMu.Unlock()
		f.readMu.Lock()
		if f.readErr == nil && !f.finRecv.Load() {
			f.readErr = err
		}
		f.readMu.Unlock()
		close(f.closeCh)
		for _, path := range f.paths {
			path.close()
		}
	})
}

func (f *failover) fatalError() error {
	f.errMu.Lock()
	defer f.errMu.Unlock()
	return f.fatal
}

func (f *failover) Switched() bool { return f.switched.Load() }

func (f *failover) SwitchTime() time.Time { return time.Unix(0, f.switchAt.Load()) }

func encodeFailoverFrame(kind byte, seq uint64, payload []byte) []byte {
	frame := make([]byte, frameHeader+len(payload))
	copy(frame[:4], frameMagic)
	frame[4] = frameVersion
	frame[5] = kind
	binary.BigEndian.PutUint64(frame[6:14], seq)
	binary.BigEndian.PutUint32(frame[14:18], uint32(len(payload)))
	copy(frame[frameHeader:], payload)
	return frame
}

func readFailoverFrame(stream p2p.Stream) (failoverFrame, error) {
	var header [frameHeader]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		return failoverFrame{}, err
	}
	if string(header[:4]) != frameMagic || header[4] != frameVersion {
		return failoverFrame{}, errBadFrame
	}
	kind := header[5]
	seq := binary.BigEndian.Uint64(header[6:14])
	length := binary.BigEndian.Uint32(header[14:18])
	if length > maxFrameData {
		return failoverFrame{}, errFrameTooLarge
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(stream, payload); err != nil {
		return failoverFrame{}, err
	}
	return failoverFrame{kind: kind, seq: seq, payload: payload}, nil
}
