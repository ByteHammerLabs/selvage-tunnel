// Package peer_auth lets machines authenticate each other without sending the
// shared secret: every proof is an HMAC-SHA256 keyed by the internal token,
// covering a role label, both machine IDs, and a fresh random value. Forwarded
// visitor and control requests also bind a timestamp and a one-time nonce
// (accepted only once within the MaxSkewMS window).
//
// Boundary: pure functions and one bounded in-memory table; no I/O and no clock
// reads (all time values come from the caller).
package peer_auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"sync"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
)

// MaxSkewMS is the maximum allowed difference, in milliseconds, between a signed timestamp and the local clock.
const MaxSkewMS uint64 = 30_000

// maxNonces is the size limit of the used-nonce table; when full, expired entries are dropped first, then the oldest half.
const maxNonces = 100_000

// proofHexLimit is the maximum number of characters accepted before decoding a proof.
const proofHexLimit = 128

// Secret is an HMAC-SHA256 handle for a shared key.
type Secret struct {
	key []byte
}

// NewSecret returns a Secret keyed by token.
func NewSecret(token string) *Secret {
	if len(token) == 0 {
		panic("peer_auth: empty shared secret")
	}
	return &Secret{key: []byte(token)}
}

// Nonce returns 32 lowercase hex characters from a random value.
func Nonce() string {
	return crypto.Hex(crypto.RandomBytes(16))
}

// message prefixes each part with its 4-byte big-endian length before
// concatenating them, so two different part lists never sign the same bytes.
func message(parts []string) []byte {
	size := 0
	for _, part := range parts {
		size += len(part) + 4
	}
	message := make([]byte, 0, size)
	for _, part := range parts {
		message = binary.BigEndian.AppendUint32(message, uint32(len(part)))
		message = append(message, part...)
	}
	return message
}

// Sign returns the lowercase hex proof for parts (the first part is the
// purpose and role label).
func (s *Secret) Sign(parts ...string) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write(message(parts))
	return crypto.Hex(mac.Sum(nil))
}

// Verify compares proof with the signature of parts in constant time.
func (s *Secret) Verify(parts []string, proof string) bool {
	tag, ok := decodeHex(proof)
	if !ok {
		return false
	}
	mac := hmac.New(sha256.New, s.key)
	mac.Write(message(parts))
	return hmac.Equal(mac.Sum(nil), tag)
}

// decodeHex decodes hex with an even length of at most 128 characters.
func decodeHex(value string) ([]byte, bool) {
	if len(value)%2 != 0 || len(value) > proofHexLimit {
		return nil, false
	}
	tag := make([]byte, 0, len(value)/2)
	for index := 0; index < len(value); index += 2 {
		digit, ok := parseHexPair(value[index : index+2])
		if !ok {
			return nil, false
		}
		tag = append(tag, digit)
	}
	return tag, true
}

// parseHexPair parses two hex characters, allowing one leading '+'.
func parseHexPair(pair string) (byte, bool) {
	if pair[0] == '+' {
		return hexDigit(pair[1])
	}
	high, ok := hexDigit(pair[0])
	if !ok {
		return 0, false
	}
	low, ok := hexDigit(pair[1])
	if !ok {
		return 0, false
	}
	return high<<4 | low, true
}

// hexDigit converts one hex character to its numeric value.
func hexDigit(character byte) (byte, bool) {
	switch {
	case character >= '0' && character <= '9':
		return character - '0', true
	case character >= 'a' && character <= 'f':
		return character - 'a' + 10, true
	case character >= 'A' && character <= 'F':
		return character - 'A' + 10, true
	}
	return 0, false
}

// Fresh reports whether a signed timestamp is within MaxSkewMS of now.
func Fresh(timestamp, now uint64) bool {
	return absDiff(timestamp, now) <= MaxSkewMS
}

// absDiff returns the absolute difference of two values.
func absDiff(left, right uint64) uint64 {
	if left > right {
		return left - right
	}
	return right - left
}

// Nonces remembers nonces from accepted signed requests so an intercepted
// request cannot be replayed within its freshness window.
type Nonces struct {
	mu   sync.Mutex
	seen map[string]uint64
}

// FirstUse records nonce (signed at timestamp) and returns false if it was already seen.
func (n *Nonces) FirstUse(nonce string, timestamp, now uint64) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.seen == nil {
		n.seen = map[string]uint64{}
	}
	if len(n.seen) >= maxNonces {
		cutoff := saturatingSub(now, MaxSkewMS)
		for key, at := range n.seen {
			if at < cutoff {
				delete(n.seen, key)
			}
		}
		if len(n.seen) >= maxNonces {
			timestamps := make([]uint64, 0, len(n.seen))
			for _, at := range n.seen {
				timestamps = append(timestamps, at)
			}
			sort.Slice(timestamps, func(left, right int) bool {
				return timestamps[left] < timestamps[right]
			})
			median := timestamps[len(timestamps)/2]
			for key, at := range n.seen {
				if at <= median {
					delete(n.seen, key)
				}
			}
		}
	}
	if _, ok := n.seen[nonce]; ok {
		return false
	}
	n.seen[nonce] = timestamp
	return true
}

// saturatingSub returns left - right, clamped at zero.
func saturatingSub(left, right uint64) uint64 {
	if left < right {
		return 0
	}
	return left - right
}
