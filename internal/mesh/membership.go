package mesh

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// Run discovers peers every `discovery` interval and keeps a dialer for each address until shutdown.
func (m *Mesh) Run() {
	for {
		m.discover()
		select {
		case <-time.After(m.config.Discovery):
		case <-m.discoverSignal:
		case <-m.halted.Done():
			return
		}
	}
}

// AddPeer appends a static peer address and dials it immediately.
func (m *Mesh) AddPeer(address string) {
	m.statics.Lock()
	m.staticsSet = append(m.staticsSet, address)
	m.statics.Unlock()
	m.notifyDiscover()
}

// discover resolves static addresses and the DNS name and starts a dialer for each new address.
func (m *Mesh) discover() {
	own, hasOwn := m.ownAddress()
	m.statics.Lock()
	statics := append([]string(nil), m.staticsSet...)
	m.statics.Unlock()
	type found struct {
		addr     netip.AddrPort
		isStatic bool
	}
	var targets []found
	for _, peer := range statics {
		host, port, err := net.SplitHostPort(peer)
		if err != nil {
			logDebug("could not resolve a mesh peer", map[string]any{"peer": peer, "error": err.Error()})
			continue
		}
		resolved, err := resolveTargets(host, port)
		if err != nil {
			logDebug("could not resolve a mesh peer", map[string]any{"peer": peer, "error": err.Error()})
			continue
		}
		for _, address := range resolved {
			targets = append(targets, found{address, true})
		}
	}
	resolved := true
	if name := m.config.DNS; name != nil && hasOwn {
		addresses, err := resolveTargets(*name, strconv.Itoa(int(own.Port())))
		if err != nil {
			resolved = false
			logDebug("could not resolve the mesh peers", map[string]any{"name": *name, "error": err.Error()})
		}
		for _, address := range addresses {
			targets = append(targets, found{address, false})
		}
	}
	var spawn []netip.AddrPort
	m.addresses.Lock()
	// Keep the previous results when resolution fails.
	if resolved {
		for _, known := range m.addressSet {
			known.current = known.isStatic
		}
	}
	for _, target := range targets {
		if hasOwn && target.addr == own {
			continue
		}
		known, exists := m.addressSet[target.addr]
		if !exists {
			known = &address{state: Connecting, current: true, isStatic: target.isStatic, seen: time.Now()}
			m.addressSet[target.addr] = known
			spawn = append(spawn, target.addr)
		}
		known.current = true
		known.isStatic = known.isStatic || target.isStatic
		known.seen = time.Now()
	}
	m.addresses.Unlock()
	for _, address := range spawn {
		go m.dialLoop(address)
	}
	m.updateGauges()
}

func (m *Mesh) setState(address netip.AddrPort, state AddressState) {
	m.addresses.Lock()
	if known, ok := m.addressSet[address]; ok {
		known.state = state
	}
	m.addresses.Unlock()
}

// dialLoop keeps a link to one address (dialing whenever there is none) until it leaves DNS for good.
func (m *Mesh) dialLoop(address netip.AddrPort) {
	higher := false
	if own, ok := m.ownAddress(); ok {
		higher = own.Compare(address) > 0
	}
	if higher {
		select {
		case <-time.After(HigherDialDelay):
		case <-m.halted.Done():
			return
		}
	}
	backoff := FirstBackoff
	for {
		if m.halted.Err() != nil {
			return
		}
		m.addresses.Lock()
		known, exists := m.addressSet[address]
		wanted := exists && (known.isStatic || known.current || time.Since(known.seen) < ForgetAfter)
		if !wanted {
			delete(m.addressSet, address)
			m.addresses.Unlock()
			return
		}
		m.addresses.Unlock()
		var wait time.Duration
		if m.linked(address) {
			m.setState(address, Up)
			backoff = FirstBackoff
			wait = 500 * time.Millisecond
		} else {
			err := m.Dial(address)
			if err == nil {
				backoff = FirstBackoff
				if m.linked(address) {
					wait = 0
				} else {
					m.setState(address, Connecting)
					wait = FirstBackoff
				}
			} else {
				if !m.linked(address) {
					m.setState(address, Unreachable)
				}
				logDebug("mesh dial failed", map[string]any{"address": address.String(), "error": err.Error()})
				wait = backoff
				backoff *= 2
				if backoff > MaxBackoff {
					backoff = MaxBackoff
				}
			}
		}
		m.updateGauges()
		select {
		case <-time.After(wait):
		case <-m.halted.Done():
			return
		}
	}
}

type addressState struct {
	addr  netip.AddrPort
	state AddressState
}

// addressStates returns the current state of every registered address.
func (m *Mesh) addressStates() []addressState {
	m.addresses.Lock()
	known := make([]addressState, 0, len(m.addressSet))
	for address, state := range m.addressSet {
		if state.current {
			known = append(known, addressState{addr: address, state: state.state})
		}
	}
	m.addresses.Unlock()
	states := make([]addressState, 0, len(known))
	for _, entry := range known {
		state := entry.state
		switch {
		case m.linked(entry.addr):
			state = Up
		case state == Up:
			state = Connecting
		}
		states = append(states, addressState{addr: entry.addr, state: state})
	}
	return states
}

func (m *Mesh) updateGauges() {
	up, connecting, unreachable := 0, 0, 0
	for _, entry := range m.addressStates() {
		switch entry.state {
		case Up:
			up++
		case Connecting:
			connecting++
		case Unreachable:
			unreachable++
		}
	}
	setMeshPeers(up, connecting, unreachable)
}

// Halt stops every link and dialer.
// `silent` keeps the sockets open without sending anything (like a frozen machine), so
// peers can only notice through a ping timeout.
func (m *Mesh) Halt(silent bool) {
	m.silent.Store(silent)
	m.halt()
}

// Partition is a test hook that cuts (or restores) links to one machine and refuses new links while cut.
func (m *Mesh) Partition(machineID string, cut bool) {
	m.partitioned.Lock()
	if !cut {
		delete(m.partitions, machineID)
		m.partitioned.Unlock()
		m.notifyDiscover()
		return
	}
	m.partitions[machineID] = struct{}{}
	m.partitioned.Unlock()
	m.remote.Lock()
	known, ok := m.remoteSet.peers[machineID]
	m.remote.Unlock()
	if ok {
		// Remove the subscriber before cancelling: otherwise a Publish racing the
		// partition can enqueue an event on a link whose peer is already cut off,
		// and the peer would apply it (the integration test caught this on Linux).
		m.unsubscribe(known.link)
		known.cancel()
	}
}

// Partitioned reports whether the test-only partition hook currently cuts any peer.
// Production meshes never set it; cluster reconcile uses it to avoid acting while
// an integration test holds a partition.
func (m *Mesh) Partitioned() bool {
	m.partitioned.Lock()
	defer m.partitioned.Unlock()
	return len(m.partitions) > 0
}

func (m *Mesh) partitionedMachine(machineID string) bool {
	m.partitioned.Lock()
	defer m.partitioned.Unlock()
	_, ok := m.partitions[machineID]
	return ok
}

func (m *Mesh) notifyDiscover() {
	select {
	case m.discoverSignal <- struct{}{}:
	default:
	}
}

// resolveTargets resolves a host and port to all of its addresses.
func resolveTargets(host string, port string) ([]netip.AddrPort, error) {
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), HandshakeTimeout)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, errors.New("no addresses")
	}
	ports := make([]netip.AddrPort, 0, len(addresses))
	for _, address := range addresses {
		// `LookupNetIP` reports IPv4 as `::ffff:` mapped addresses, so unmap them;
		// otherwise the same address would appear in two forms in the table and neither
		// links nor `complete` would recognize it.
		ports = append(ports, netip.AddrPortFrom(address.Unmap(), uint16(number)))
	}
	return ports, nil
}
