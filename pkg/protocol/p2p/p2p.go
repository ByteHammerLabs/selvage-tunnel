// Package p2p is the public wire contract for the selvage-tunnel peer mode
// (docs/P2P.md). It contains the shared wire types and the small v2 signaling
// AEAD helpers; it does not import the ICE/QUIC transport or the server room
// implementation.
//
// The v1 tunnel protocol is unchanged: these types live behind the separate
// subprotocols "selvage-tunnel.p2p.v1" and "selvage-tunnel.p2p.relay.v1". The
// upstream names remain accepted as legacy aliases so old peers keep working.
package p2p

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"time"
)

// Version is the peer-mode pairing protocol version.
type Version string

const (
	// VersionV2 separates the rendezvous room ID from the pairing secret and
	// binds the pairing HMAC to the TLS exporter (see ADR-016).
	VersionV2 Version = "v2"
	// VersionV3 uses a one-time random nameplate plus a separate secret, so the
	// server cannot link sessions through a stable room ID (see ADR-018).
	VersionV3 Version = "v3"
)

const (
	// CodeLength is the number of characters in a room code: 128 bits encoded
	// with Crockford base32 without padding.
	CodeLength = 26
	// CodeAlphabet is the lowercase Crockford base32 alphabet (no i/l/o/u).
	CodeAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"

	// RoleCreator creates a room; RoleJoiner joins it.
	RoleCreator = "creator"
	RoleJoiner  = "joiner"

	// TypeJoin is the first client message.
	TypeJoin = "join"
	// TypeJoined is the server's pairing response.
	TypeJoined = "joined"
	// TypeOffer is the creator's transport offer.
	TypeOffer = "offer"
	// TypeAnswer is the joiner's transport answer.
	TypeAnswer = "answer"
	// TypeReady says the controlled side is accepting.
	TypeReady = "ready"
	// TypePath is the controlling side's direct/relay decision.
	TypePath = "path"
	// TypeRelay is the server's relay endpoint.
	TypeRelay = "relay"
	// TypePeerError is a server-side room error.
	TypePeerError = "peer_error"
	// TypeClose ends the room/session.
	TypeClose = "close"

	// MaxSignalMessage is the signaling text-frame limit (64 KiB).
	MaxSignalMessage = 64 * 1024
	// MaxRelayFrame is the opaque relay binary-frame limit (32 KiB).
	MaxRelayFrame = 32 * 1024
	// MaxRooms is the in-memory room limit per server.
	MaxRooms = 1024
	// MaxTransports is the number of transport names accepted in join.
	MaxTransports = 16
	// MaxTransportName is the maximum transport name length in join.
	MaxTransportName = 64
	// MaxSignalingQueue is the per-peer outbound signaling queue length.
	MaxSignalingQueue = 32
	// JoinTimeout is how long the first join message may take.
	JoinTimeout = 10 * time.Second
	// PairTimeout is how long a room may wait for its second peer.
	PairTimeout = 2 * time.Minute
	// MaxLifetime is the maximum life of one room.
	MaxLifetime = time.Hour
	// PrivateCellV2 is the sealed-cell private mode version.
	PrivateCellV2 = 2
)

// Error codes carried by PeerError.Code.
const (
	CodeInvalidJoin        = "invalid_join"
	CodeInvalidCode        = "invalid_code"
	CodeRoleTaken          = "role_taken"
	CodeRoomFull           = "room_full"
	CodeTooManyRooms       = "too_many_rooms"
	CodeTooManyConnections = "too_many_connections"
	CodeInvalidMessage     = "invalid_message"
	CodePairTimeout        = "pair_timeout"
	CodeRoomExpired        = "room_expired"
	CodeInvalidRelay       = "invalid_relay_token"
	CodeRelayFull          = "relay_full"
	CodeInternal           = "internal"
	CodeJoinTimeout        = "join_timeout"
)

// Client is the optional client metadata in Join.
type Client struct {
	Version string `json:"version,omitempty"`
}

// Join is the first client message on a room signaling socket.
type Join struct {
	Type       string   `json:"type"`
	Role       string   `json:"role"`
	Transports []string `json:"transports,omitempty"`
	Client     Client   `json:"client,omitempty"`
	// Private asks for fixed-cell relay padding. Both peers must request it.
	Private bool `json:"private,omitempty"`
	// PrivateVersion is the requested private cell format; v2 is sealed.
	PrivateVersion int `json:"private_version,omitempty"`
	// Token is reserved; v1 ignores it. The room code is the capability.
	Token string `json:"token,omitempty"`
}

// Joined is sent to both peers after pairing. Peer is the other peer's ID.
type Joined struct {
	Type       string   `json:"type"`
	Peer       string   `json:"peer"`
	Role       string   `json:"role"`
	Transports []string `json:"transports,omitempty"`
	// Private is true only when both peers requested the same private version.
	Private bool `json:"private,omitempty"`
	// PrivateVersion is the agreed private cell format (2 = sealed).
	PrivateVersion int `json:"private_version,omitempty"`
}

// Relay is the server's fallback endpoint and per-room token.
type Relay struct {
	Type     string `json:"type"`
	Endpoint string `json:"endpoint"`
	Token    string `json:"token"`
}

// PeerError is a server-side room error, followed by a WebSocket close.
type PeerError struct {
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

// Close ends the room/session.
type Close struct {
	Type   string `json:"type"`
	Reason string `json:"reason,omitempty"`
}

// Envelope is the minimal shape used to dispatch a signaling message without
// interpreting the transport-specific payload.
type Envelope struct {
	Type string `json:"type"`
}

// RoleValid reports whether role is creator or joiner.
func RoleValid(role string) bool {
	return role == RoleCreator || role == RoleJoiner
}

// RoomIDLabel domain-separates the v2 rendezvous ID from the pairing secret.
const RoomIDLabel = "opentunnel.p2p.v2:room"

const (
	// NameplateLength is a 64-bit random nameplate encoded with Crockford
	// base32 without padding.
	NameplateLength = 13
	// CodeV3Length is nameplate + "-" + 128-bit secret.
	CodeV3Length = NameplateLength + 1 + CodeLength
)

// NewNameplate returns a fresh 64-bit one-time nameplate.
func NewNameplate() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	encoding := base32.NewEncoding(CodeAlphabet).WithPadding(base32.NoPadding)
	return encoding.EncodeToString(raw[:]), nil
}

// ValidNameplate reports whether nameplate is a canonical v3 nameplate.
func ValidNameplate(nameplate string) bool {
	if len(nameplate) != NameplateLength {
		return false
	}
	for index := 0; index < len(nameplate); index++ {
		if !isCodeCharacter(nameplate[index]) {
			return false
		}
	}
	return true
}

// NewCodeV3 returns nameplate-secret. The server sees only the nameplate; the
// 128-bit secret is the pairing key.
func NewCodeV3() (string, error) {
	nameplate, err := NewNameplate()
	if err != nil {
		return "", err
	}
	secret, err := NewCode()
	if err != nil {
		return "", err
	}
	return nameplate + "-" + secret, nil
}

// ParseCodeV3 splits a v3 code into its public nameplate and secret. Error
// messages never include the code.
func ParseCodeV3(code string) (string, string, error) {
	if len(code) != CodeV3Length || code[NameplateLength] != '-' {
		return "", "", errors.New("p2p: invalid v3 room code")
	}
	nameplate, secret := code[:NameplateLength], code[NameplateLength+1:]
	if !ValidNameplate(nameplate) || !ValidCode(secret) {
		return "", "", errors.New("p2p: invalid v3 room code")
	}
	return nameplate, secret, nil
}

// ValidCodeV3 reports whether code is a canonical v3 room code.
func ValidCodeV3(code string) bool {
	_, _, err := ParseCodeV3(code)
	return err == nil
}

// SignalKeyV3 derives the v3 signaling AEAD key from the secret and nameplate.
func SignalKeyV3(secret, nameplate string) [32]byte {
	return sha256.Sum256([]byte("opentunnel.p2p.v3:signal:" + nameplate + ":" + secret))
}

// RoomID derives the v2 rendezvous ID from a room code. The server only sees
// this value; the code itself remains the pairing secret and never leaves the
// two peers. The derivation is a preimage-resistant hash, not an encryption.
func RoomID(code string) (string, error) {
	if !ValidCode(code) {
		return "", errors.New("p2p: invalid room code")
	}
	sum := sha256.Sum256([]byte(RoomIDLabel + ":" + code))
	encoding := base32.NewEncoding(CodeAlphabet).WithPadding(base32.NoPadding)
	return encoding.EncodeToString(sum[:16]), nil
}

// SignalKeyLabel domain-separates the v2 signaling-encryption key from the
// pairing HMAC key.
const SignalKeyLabel = "opentunnel.p2p.v2:signal"

// SignalKey derives the v2 signaling AEAD key. The server does not know the
// code or the room ID's preimage, so it cannot decrypt offer/answer metadata.
func SignalKey(code, roomID string) [32]byte {
	return sha256.Sum256([]byte(SignalKeyLabel + ":" + roomID + ":" + code))
}

// SealSignal encrypts one v2 offer/answer payload. The returned blob is
// nonce || AES-256-GCM ciphertext.
func SealSignal(key [32]byte, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plaintext, nil), nil
}

// OpenSignal decrypts a v2 offer/answer payload.
func OpenSignal(key [32]byte, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("p2p: sealed signaling payload is short")
	}
	nonce := sealed[:aead.NonceSize()]
	return aead.Open(nil, nonce, sealed[aead.NonceSize():], nil)
}

// NewCode returns a fresh 128-bit room code in lowercase Crockford base32.
func NewCode() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	encoding := base32.NewEncoding(CodeAlphabet).WithPadding(base32.NoPadding)
	return encoding.EncodeToString(raw[:]), nil
}

// ValidCode reports whether code is a canonical-length lowercase Crockford
// base32 room code. It intentionally does not require a particular last-byte
// encoding; any 26-character string over the alphabet has at least 128 bits of
// entropy.
func ValidCode(code string) bool {
	if len(code) != CodeLength {
		return false
	}
	for index := 0; index < len(code); index++ {
		if !isCodeCharacter(code[index]) {
			return false
		}
	}
	return true
}

func isCodeCharacter(character byte) bool {
	for index := 0; index < len(CodeAlphabet); index++ {
		if CodeAlphabet[index] == character {
			return true
		}
	}
	return false
}

// NewPeerID returns a 16-character lowercase hex display/log identifier. It is
// not an authentication credential.
func NewPeerID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// CommonTransports returns the ordered intersection of creator and joiner,
// preserving the creator's priority and dropping duplicate/empty names.
func CommonTransports(creator, joiner []string) []string {
	present := make(map[string]struct{}, len(joiner))
	for _, name := range joiner {
		if name != "" {
			present[name] = struct{}{}
		}
	}
	seen := make(map[string]struct{}, len(creator))
	result := make([]string, 0, len(creator))
	for _, name := range creator {
		if name == "" {
			continue
		}
		if _, duplicate := seen[name]; duplicate {
			continue
		}
		seen[name] = struct{}{}
		if _, ok := present[name]; !ok {
			continue
		}
		result = append(result, name)
		if len(result) == MaxTransports {
			break
		}
	}
	return result
}
