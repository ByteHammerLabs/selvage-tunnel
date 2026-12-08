package mesh

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/limits"
	stdnet "github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/peer_auth"
)

// Accept receives a link dialed by another machine:
// `greeting` is the first line with `m.config.Magic` removed (`<machine> <nonce>`), and
// `conn` has already read that line; `remote` is the connection source; `permit` is a
// placeholder for an unauthenticated connection and is released once the peer proves itself.
func (m *Mesh) Accept(conn net.Conn, greeting string, remote netip.AddrPort, permit func()) error {
	fields := strings.Split(greeting, " ")
	if len(fields) != 2 {
		return errors.New("a malformed mesh greeting")
	}
	dialer, dialNonce := fields[0], fields[1]
	if !validID(dialer) || !validNonce(dialNonce) {
		return errors.New("a malformed mesh greeting")
	}
	if dialer == m.MachineID {
		return errors.New("linked to itself")
	}
	ownNonce := peer_auth.Nonce()
	proof := m.secret.Sign(m.config.AcceptLabel, dialer, m.MachineID, dialNonce, ownNonce)
	line := m.config.Magic + m.MachineID + " " + ownNonce + " " + proof + "\n"
	if err := writeAll(conn, []byte(line), HandshakeTimeout); err != nil {
		if isTimeout(err) {
			return errors.New("the handshake timed out")
		}
		return err
	}
	reader := bufio.NewReader(conn)
	answer, err := readLine(reader, conn)
	if err != nil {
		return err
	}
	if !m.secret.Verify([]string{m.config.DialLabel, dialer, m.MachineID, dialNonce, ownNonce}, answer) {
		return errors.New("a mesh peer failed the challenge")
	}
	if permit != nil {
		permit()
	}
	return m.link(conn, reader, false, proven{machine: dialer, remote: remote.Addr()})
}

// Dial opens a link to an address.
func (m *Mesh) Dial(address netip.AddrPort) error {
	dialer := net.Dialer{Timeout: ConnectTimeout}
	conn, err := dialer.DialContext(m.halted, "tcp", address.String())
	if err != nil {
		if isTimeout(err) {
			return errors.New("connecting timed out")
		}
		return err
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
		stdnet.Keepalive(tcp)
	}
	ownNonce := peer_auth.Nonce()
	greeting := m.config.Magic + m.MachineID + " " + ownNonce + "\n"
	if err := writeAll(conn, []byte(greeting), HandshakeTimeout); err != nil {
		_ = conn.Close()
		return err
	}
	reader := bufio.NewReader(conn)
	line, err := readLine(reader, conn)
	if err != nil {
		_ = conn.Close()
		return err
	}
	if !strings.HasPrefix(line, m.config.Magic) {
		_ = conn.Close()
		return errors.New("no greeting")
	}
	fields := strings.Split(strings.TrimPrefix(line, m.config.Magic), " ")
	if len(fields) != 3 {
		_ = conn.Close()
		return errors.New("a malformed greeting")
	}
	acceptor, acceptNonce, proof := fields[0], fields[1], fields[2]
	if !validID(acceptor) || !validNonce(acceptNonce) {
		_ = conn.Close()
		return errors.New("a malformed greeting")
	}
	parts := func(label string) []string {
		return []string{label, m.MachineID, acceptor, ownNonce, acceptNonce}
	}
	if !m.secret.Verify(parts(m.config.AcceptLabel), proof) {
		_ = conn.Close()
		return errors.New("the peer failed the challenge")
	}
	if acceptor == m.MachineID {
		_ = conn.Close()
		return errors.New("linked to itself")
	}
	answer := m.secret.Sign(parts(m.config.DialLabel)...) + "\n"
	if err := writeAll(conn, []byte(answer), HandshakeTimeout); err != nil {
		_ = conn.Close()
		return err
	}
	return m.link(conn, reader, true, proven{machine: acceptor, remote: address.Addr()})
}

// checkAddress verifies that the address a peer announces in `hello` is its own: the
// connection source or the dialed address, and (under a machine name template) that its
// machine name actually resolves to it.
func (m *Mesh) checkAddress(hello Hello, remote netip.Addr) error {
	address, err := netip.ParseAddrPort(hello.Address)
	if err != nil {
		return fmt.Errorf("the peer's address %q: %w", hello.Address, err)
	}
	if m.config.VerifyAddress && limits.Canonical(address.Addr()) != limits.Canonical(remote) {
		return fmt.Errorf("the peer says it is at %s but connects from %s", address, remote)
	}
	if template := m.config.MachineDNS; template != nil {
		name := strings.ReplaceAll(*template, "{}", hello.MachineID)
		ctx, cancel := context.WithTimeout(m.halted, HandshakeTimeout)
		found, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		cancel()
		switch {
		case lookupErr == nil:
			if len(found) > 0 && !anyCanonical(found, address.Addr()) {
				return fmt.Errorf("%s does not resolve to the peer's address %s", name, address)
			}
		case errors.Is(lookupErr, context.DeadlineExceeded):
			logDebug("resolving a peer's machine name timed out", map[string]any{"name": name})
		default:
			logDebug("could not resolve a peer's machine name", map[string]any{"name": name, "error": lookupErr.Error()})
		}
	}
	return nil
}

// link runs from the end of the handshake until the link ends.
// `reader` is the buffered reader used during the handshake: it may already have buffered
// the `hello` frame after the handshake line, so it must be carried along.
func (m *Mesh) link(conn net.Conn, reader *bufio.Reader, dialed bool, peer proven) error {
	cancelCtx, cancel := context.WithCancel(m.halted)
	defer cancel()
	// Subscribe before sending `hello`, so nothing broadcast after the peer sees the link is missed.
	link, queue := m.subscribe(cancel)
	writer := bufio.NewWriter(conn)
	result := m.runLink(frameReader{reader: reader, deadlines: conn}, writer, conn, dialed, peer, link, queue, cancelCtx, cancel)
	m.unsubscribe(link)
	if m.halted.Err() != nil && m.silent.Load() {
		_ = conn.SetReadDeadline(time.Now())
		m.held.Lock()
		m.heldSet = append(m.heldSet, heldConn{reader: reader, writer: writer})
		m.held.Unlock()
		return result
	}
	_ = conn.Close()
	return result
}

// runLink is the main link loop.
func (m *Mesh) runLink(source frameReader, writer *bufio.Writer, conn net.Conn, dialed bool, peer proven, link uint64, queue *frameQueue, cancelCtx context.Context, cancel context.CancelFunc) error {
	var buffer []byte
	_ = conn.SetWriteDeadline(time.Now().Add(HandshakeTimeout))
	if err := writeBuffer(writer, encode(Frame{Kind: FrameHello, Hello: ptr(m.hello())})); err != nil {
		if isTimeout(err) {
			return errors.New("the handshake timed out")
		}
		return err
	}
	if err := writer.Flush(); err != nil {
		if isTimeout(err) {
			return errors.New("the handshake timed out")
		}
		return err
	}
	_ = conn.SetWriteDeadline(time.Time{})
	frame, err := readFrame(source, &buffer, HandshakeTimeout, MaxHello)
	if err != nil {
		if isTimeout(err) {
			return errors.New("the handshake timed out")
		}
		return err
	}
	if frame.Kind != FrameHello || frame.Hello == nil {
		return errors.New("the peer did not say hello")
	}
	hello := *frame.Hello
	if hello.MachineID == m.MachineID {
		return errors.New("linked to itself")
	}
	if peer.machine != hello.MachineID {
		return errors.New("the peer said hello as another machine than it proved to be")
	}
	if err := m.checkAddress(hello, peer.remote); err != nil {
		return err
	}
	dialer := hello.Address
	if dialed {
		dialer = m.Address()
	}
	machine := hello.MachineID
	if !m.register(hello, link, dialer, cancel) {
		logDebug("a duplicate mesh link closed", map[string]any{"peer": machine})
		return nil
	}
	m.notices.Send(Notice{Kind: NoticeLinkUp})
	results := make(chan error, 2)
	go func() { results <- m.readLoop(source, machine, link, &buffer) }()
	go func() { results <- m.writeLoop(writer, queue) }()
	var result error
	select {
	case result = <-results:
	case <-cancelCtx.Done():
	}
	m.linkDown(machine, link, result)
	return result
}

// readLoop continuously reads and applies frames.
func (m *Mesh) readLoop(source frameReader, machine string, link uint64, buffer *[]byte) error {
	for {
		frame, err := readFrame(source, buffer, m.config.Dead, MaxFrame)
		if err != nil {
			return err
		}
		if err := m.apply(machine, link, frame); err != nil {
			return err
		}
	}
}

// writeLoop continuously writes frames and sends pings while idle.
func (m *Mesh) writeLoop(writer *bufio.Writer, queue *frameQueue) error {
	ping := time.NewTicker(m.config.Ping)
	defer ping.Stop()
	for {
		select {
		case <-ping.C:
			if err := writeBuffer(writer, encode(Frame{Kind: FramePing, Ping: &Ping{SentAt: m.now()}})); err != nil {
				return err
			}
			if err := writer.Flush(); err != nil {
				return err
			}
		case <-queue.Notify():
			// `recv()` is level-triggered: it returns immediately while the queue is
			// non-empty, so after one notification drain the whole queue instead of
			// writing one batch and waiting for the next signal; otherwise the remaining
			// parts of a chunked snapshot would never be notified and the snapshot would
			// stop halfway.
			for {
				frame, ok := queue.TryRecv()
				if !ok {
					break
				}
				if err := writeBuffer(writer, frame); err != nil {
					return err
				}
				written := len(frame)
				for written < WriteBatch {
					next, more := queue.TryRecv()
					if !more {
						break
					}
					if err := writeBuffer(writer, next); err != nil {
						return err
					}
					written += len(next)
				}
				if err := writer.Flush(); err != nil {
					return err
				}
			}
			ping.Reset(m.config.Ping)
		case <-queue.Closed():
			return errors.New("the link's queue closed")
		}
	}
}

// register records a new link unless a better one exists: the newer machine lifetime
// wins, then the smaller dialer address, then the new link; both ends apply the same rule.
func (m *Mesh) register(hello Hello, link uint64, dialer string, cancel context.CancelFunc) bool {
	m.partitioned.Lock()
	_, cut := m.partitions[hello.MachineID]
	m.partitioned.Unlock()
	if cut {
		return false
	}
	machine := hello.MachineID
	m.remote.Lock()
	entries := map[uint64]Entry{}
	if existing, ok := m.remoteSet.peers[machine]; ok {
		// Another address cannot take over the ID of an already linked machine.
		if existing.hello.Address != hello.Address {
			m.remote.Unlock()
			logWarn("refused a second link for a machine at another address", map[string]any{
				"peer": machine, "address": hello.Address, "linked": existing.hello.Address,
			})
			return false
		}
		life := [2]uint64{hello.StartedAt, hello.Epoch}
		known := [2]uint64{existing.hello.StartedAt, existing.hello.Epoch}
		var wins bool
		switch {
		case life != known:
			wins = compareLife(life, known) > 0
		case existing.dialer != dialer:
			wins = dialer < existing.dialer
		default:
			wins = true
		}
		if !wins {
			m.remote.Unlock()
			return false
		}
		existing.cancel()
		if life == known {
			// The following snapshot will replace them; until then they are still correct.
			entries = existing.entries
		} else {
			m.remoteSet.clear(machine)
		}
	}
	m.remoteSet.peers[machine] = &peer{
		hello:       hello,
		link:        link,
		dialer:      dialer,
		cancel:      cancel,
		connectedAt: m.now(),
		entries:     entries,
	}
	m.remote.Unlock()
	logInfo("mesh peer up", map[string]any{
		"peer": machine, "region": hello.Region, "address": hello.Address,
		"epoch": hello.Epoch, "draining": hello.Draining,
	})
	meshLink("up")
	m.updateGauges()
	return true
}

// linkDown removes a link.
func (m *Mesh) linkDown(machine string, link uint64, failure error) {
	m.remote.Lock()
	known, ok := m.remoteSet.peers[machine]
	if !ok || known.link != link {
		m.remote.Unlock()
		return
	}
	m.remoteSet.clear(machine)
	delete(m.remoteSet.peers, machine)
	m.remote.Unlock()
	if m.halted.Err() != nil {
		return
	}
	if failure != nil {
		logWarn("mesh peer down", map[string]any{"peer": machine, "error": failure.Error()})
	} else {
		logInfo("mesh peer down", map[string]any{"peer": machine})
	}
	meshLink("down")
	setMeshTable(machine, nil)
	m.updateGauges()
}

// apply applies a frame from the peer's current link.
func (m *Mesh) apply(machine string, link uint64, frame Frame) error {
	if m.partitionedMachine(machine) {
		return nil
	}
	now := m.now()
	count, update, err := m.applyFrame(machine, link, frame, now)
	if err != nil {
		return err
	}
	if !update {
		return nil
	}
	setMeshTable(machine, &count)
	return nil
}

// applyFrame applies a frame under the remote lock and returns the number of bridges in
// that peer's table; a false `update` means the frame did not change the table (ping / unknown frame).
func (m *Mesh) applyFrame(machine string, link uint64, frame Frame, now uint64) (int, bool, error) {
	m.remote.Lock()
	defer m.remote.Unlock()
	known, ok := m.remoteSet.peers[machine]
	if !ok || known.link != link {
		return 0, false, errors.New("the link was replaced")
	}
	switch frame.Kind {
	case FramePing, FrameUnknown:
		return 0, false, nil
	case FrameHello:
		return 0, false, errors.New("a second hello")
	case FrameSnapshot:
		snapshot := *frame.Snapshot
		if snapshot.Epoch != known.hello.Epoch {
			return 0, false, errors.New("a snapshot of another epoch")
		}
		for _, entry := range known.entries {
			indexRemove(m.remoteSet.index, machine, entry)
		}
		known.entries = map[uint64]Entry{}
		known.seq = snapshot.Seq
		known.snapshotOpen = snapshot.More
		count := len(snapshot.Entries)
		if !known.hello.Draining {
			for _, entry := range snapshot.Entries {
				entry.AttachedAt = saneTime(entry.AttachedAt, now)
				indexAdd(m.remoteSet.index, machine, entry)
				known.entries[entry.Bridge] = entry
			}
		}
		logDebug("mesh snapshot applied", map[string]any{"peer": machine, "bridges": count})
		meshSnapshot(count, time.Duration(saturatingSub(now, snapshot.SentAt))*time.Millisecond)
	case FrameSnapshotPart:
		part := *frame.SnapshotPart
		if !known.snapshotOpen {
			return 0, false, errors.New("a snapshot part without a snapshot")
		}
		known.snapshotOpen = part.More
		if !known.hello.Draining {
			for _, entry := range part.Entries {
				entry.AttachedAt = saneTime(entry.AttachedAt, now)
				indexAdd(m.remoteSet.index, machine, entry)
				known.entries[entry.Bridge] = entry
			}
		}
	case FrameAttached:
		attached := *frame.Attached
		entry := attached.Entry
		entry.AttachedAt = saneTime(entry.AttachedAt, now)
		if known.snapshotOpen {
			return 0, false, errors.New("a change inside a snapshot")
		}
		if attached.Seq != known.seq+1 {
			return 0, false, fmt.Errorf("sequence %d after %d", attached.Seq, known.seq)
		}
		known.seq = attached.Seq
		if !known.hello.Draining {
			if previous, ok := known.entries[entry.Bridge]; ok {
				indexRemove(m.remoteSet.index, machine, previous)
			}
			indexAdd(m.remoteSet.index, machine, entry)
			known.entries[entry.Bridge] = entry
		}
		meshPropagation("attached", time.Duration(saturatingSub(now, attached.SentAt))*time.Millisecond)
	case FrameDetached:
		detached := *frame.Detached
		if detached.Seq != known.seq+1 {
			return 0, false, fmt.Errorf("sequence %d after %d", detached.Seq, known.seq)
		}
		known.seq = detached.Seq
		if entry, ok := known.entries[detached.Bridge]; ok {
			delete(known.entries, detached.Bridge)
			indexRemove(m.remoteSet.index, machine, entry)
		}
		meshPropagation("detached", time.Duration(saturatingSub(now, detached.SentAt))*time.Millisecond)
	case FrameEvent:
		eventFrame := *frame.Event
		meshPropagation("event", time.Duration(saturatingSub(now, eventFrame.SentAt))*time.Millisecond)
		switch eventFrame.Event.Kind {
		case EventLeaving:
			logInfo("mesh peer leaving", map[string]any{"peer": machine})
			known.hello.Draining = true
			for _, entry := range known.entries {
				indexRemove(m.remoteSet.index, machine, entry)
			}
			known.entries = map[uint64]Entry{}
		case EventUnknown:
		default:
			m.notices.Send(Notice{Kind: NoticeEvent, Event: eventFrame.Event})
		}
	}
	return len(known.entries), true, nil
}

func anyCanonical(candidates []netip.Addr, want netip.Addr) bool {
	for _, candidate := range candidates {
		if limits.Canonical(candidate) == limits.Canonical(want) {
			return true
		}
	}
	return false
}

func compareLife(left [2]uint64, right [2]uint64) int {
	if left[0] != right[0] {
		if left[0] > right[0] {
			return 1
		}
		return -1
	}
	if left[1] != right[1] {
		if left[1] > right[1] {
			return 1
		}
		return -1
	}
	return 0
}

// saturatingSub subtracts without underflow.
func saturatingSub(left uint64, right uint64) uint64 {
	if left < right {
		return 0
	}
	return left - right
}

func ptr[T any](value T) *T {
	return &value
}

func writeAll(conn net.Conn, payload []byte, wait time.Duration) error {
	_ = conn.SetWriteDeadline(time.Now().Add(wait))
	_, err := conn.Write(payload)
	return err
}

func writeBuffer(writer *bufio.Writer, payload []byte) error {
	_, err := writer.Write(payload)
	return err
}
