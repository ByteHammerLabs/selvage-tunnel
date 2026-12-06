package peerroom

import (
	"encoding/json"
	"sync"
	"time"

	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

type room struct {
	manager     *Manager
	key         string
	version     peerproto.Version
	code        string
	relayTokens [2]string

	mu             sync.Mutex
	creator        *peer
	joiner         *peer
	paired         bool
	pairSent       bool
	signalingAlive int
	relay          [2]*relayPeer
	closed         bool
	pairTimer      *time.Timer
	lifeTimer      *time.Timer
}

func (r *room) join(peer *peer) (*room, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, false, errClosed
	}
	if r.creator != nil && r.joiner != nil {
		return nil, false, errRoomFull
	}
	switch peer.role {
	case peerproto.RoleCreator:
		if r.creator != nil {
			return nil, false, errRoleTaken
		}
		r.creator = peer
	case peerproto.RoleJoiner:
		if r.joiner != nil {
			return nil, false, errRoleTaken
		}
		r.joiner = peer
	default:
		return nil, false, errInvalidRole
	}
	peer.room = r
	r.signalingAlive++
	newlyPaired := r.creator != nil && r.joiner != nil && !r.paired
	if newlyPaired {
		r.paired = true
		if r.pairTimer != nil {
			r.pairTimer.Stop()
			r.pairTimer = nil
		}
	}
	return r, newlyPaired, nil
}

func (r *room) pair() {
	r.mu.Lock()
	if r.closed || r.pairSent || r.creator == nil || r.joiner == nil {
		r.mu.Unlock()
		return
	}
	r.pairSent = true
	creator, joiner := r.creator, r.joiner
	common := peerproto.CommonTransports(creator.transports, joiner.transports)
	private := creator.private && joiner.private &&
		creator.privateVersion == joiner.privateVersion &&
		creator.privateVersion == peerproto.PrivateCellV2
	privateVersion := 0
	if private {
		privateVersion = peerproto.PrivateCellV2
	}
	r.mu.Unlock()

	creatorJoined, err := json.Marshal(peerproto.Joined{
		Type:           peerproto.TypeJoined,
		Peer:           joiner.id,
		Role:           peerproto.RoleCreator,
		Transports:     common,
		Private:        private,
		PrivateVersion: privateVersion,
	})
	if err != nil {
		r.close(1011, "internal error")
		return
	}
	joinerJoined, err := json.Marshal(peerproto.Joined{
		Type:           peerproto.TypeJoined,
		Peer:           creator.id,
		Role:           peerproto.RoleJoiner,
		Transports:     common,
		Private:        private,
		PrivateVersion: privateVersion,
	})
	if err != nil {
		r.close(1011, "internal error")
		return
	}
	creatorRelay, err := json.Marshal(peerproto.Relay{
		Type:     peerproto.TypeRelay,
		Endpoint: "/api/peer/" + r.code + "/relay",
		Token:    r.relayTokens[0],
	})
	if err != nil {
		r.close(1011, "internal error")
		return
	}
	joinerRelay, err := json.Marshal(peerproto.Relay{
		Type:     peerproto.TypeRelay,
		Endpoint: "/api/peer/" + r.code + "/relay",
		Token:    r.relayTokens[1],
	})
	if err != nil {
		r.close(1011, "internal error")
		return
	}
	if !creator.enqueue(outbound{kind: outText, text: string(creatorJoined)}) ||
		!creator.enqueue(outbound{kind: outText, text: string(creatorRelay)}) {
		r.close(1011, "signaling queue is full")
		return
	}
	if !joiner.enqueue(outbound{kind: outText, text: string(joinerJoined)}) ||
		!joiner.enqueue(outbound{kind: outText, text: string(joinerRelay)}) {
		r.close(1011, "signaling queue is full")
		return
	}
}

func (r *room) forward(from *peer, text string) {
	r.mu.Lock()
	if r.closed || !r.pairSent {
		r.mu.Unlock()
		return
	}
	var to *peer
	if from == r.creator {
		to = r.joiner
	} else {
		to = r.creator
	}
	r.mu.Unlock()
	if to == nil || to.gone.Load() || to.closing.Load() {
		return
	}
	if !to.enqueue(outbound{kind: outText, text: text}) {
		r.close(1011, "signaling queue is full")
	}
}

func (r *room) signalingGone() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	if r.signalingAlive > 0 {
		r.signalingAlive--
	}
	relayActive := r.relay[0] != nil || r.relay[1] != nil
	alive := r.signalingAlive
	r.mu.Unlock()
	if alive == 0 && !relayActive {
		r.close(1001, "peers disconnected")
	}
}

func (r *room) validRelay(token string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	return (r.relay[0] == nil && tokenEqual(token, r.relayTokens[0])) ||
		(r.relay[1] == nil && tokenEqual(token, r.relayTokens[1]))
}

func (r *room) attachRelay(relay *relayPeer, token string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errClosed
	}
	var slot int
	switch {
	case r.relay[0] == nil && tokenEqual(token, r.relayTokens[0]):
		slot = 0
	case r.relay[1] == nil && tokenEqual(token, r.relayTokens[1]):
		slot = 1
	case tokenEqual(token, r.relayTokens[0]) || tokenEqual(token, r.relayTokens[1]):
		return errRelayFull
	default:
		return errInvalidRelay
	}
	relay.room = r
	r.relay[slot] = relay
	if r.relay[0] != nil && r.relay[1] != nil {
		first, second := r.relay[0], r.relay[1]
		first.other.Store(second)
		second.other.Store(first)
		first.start()
		second.start()
	}
	return nil
}

func (r *room) relayGone() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	r.close(1001, "relay disconnected")
}

func (r *room) close(code uint16, reason string) {
	r.closeWithError("", "", code, reason)
}

// safeCloseCode maps reserved or zero close codes to a code that may be sent.
func safeCloseCode(code uint16) uint16 {
	switch {
	case code == 0, code == 1004, code == 1005, code == 1006, code == 1015,
		code >= 1016 && code <= 2999:
		return 1001
	default:
		return code
	}
}

func (r *room) closeWithError(errorCode, message string, closeCode uint16, reason string) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	creator, joiner := r.creator, r.joiner
	firstRelay, secondRelay := r.relay[0], r.relay[1]
	pairTimer, lifeTimer := r.pairTimer, r.lifeTimer
	r.pairTimer, r.lifeTimer = nil, nil
	r.signalingAlive = 0
	r.mu.Unlock()

	if pairTimer != nil {
		pairTimer.Stop()
	}
	if lifeTimer != nil {
		lifeTimer.Stop()
	}
	r.manager.remove(r)

	messageOut := outbound{kind: outClose, code: safeCloseCode(closeCode), reason: reason}
	if errorCode != "" {
		body, err := json.Marshal(peerproto.PeerError{
			Type:    peerproto.TypePeerError,
			Code:    errorCode,
			Message: message,
		})
		if err == nil {
			messageOut = outbound{kind: outError, text: string(body), code: safeCloseCode(closeCode), reason: errorCode}
		}
	}
	for _, peer := range []*peer{creator, joiner} {
		peer.close(messageOut)
	}
	for _, relay := range []*relayPeer{firstRelay, secondRelay} {
		relay.close(messageOut)
	}
}
