package mesh

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// Run 每隔 `discovery` 找一次对端，并为每个地址保持一个拨号器，直到停机，对齐上游 `run`。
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

// AddPeer 追加一个静态对端地址并立刻拨它，对齐上游 `add_peer`。
func (m *Mesh) AddPeer(address string) {
	m.statics.Lock()
	m.staticsSet = append(m.staticsSet, address)
	m.statics.Unlock()
	m.notifyDiscover()
}

// discover 解析静态地址与 DNS 名，给每个新地址起一个拨号器，对齐上游 `discover`。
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
	// 解析失败保留上一次找到的结果。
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

// dialLoop 为一个地址保持链路（没有链路时就去拨），直到它彻底离开 DNS，对齐上游 `dial_loop`。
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

// addressStates 返回此刻每个在册地址的状态，对齐上游 `address_states`。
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

// Halt 结束所有链路与拨号器，对齐上游 `halt`。
// `silent` 保持套接字打开且不发送任何东西（像一台冻结的机器），对端只能靠 ping 超时发现。
func (m *Mesh) Halt(silent bool) {
	m.silent.Store(silent)
	m.halt()
}

// Partition 是测试钩子：切断（或恢复）与一台机器的链路，切断期间拒绝再链接，对齐上游 `partition`。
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
		known.cancel()
	}
}

func (m *Mesh) notifyDiscover() {
	select {
	case m.discoverSignal <- struct{}{}:
	default:
	}
}

// resolveTargets 把主机名与端口解析成全部地址，对齐上游 `tokio::net::lookup_host`。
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
		// `LookupNetIP` 会把 IPv4 报成 `::ffff:` 映射形式，而上游 `lookup_host` 报纯 IPv4；
		// 不还原的话同一个地址在表里会有两种写法，链路与 `complete` 都认不出来。
		ports = append(ports, netip.AddrPortFrom(address.Unmap(), uint16(number)))
	}
	return ports, nil
}
