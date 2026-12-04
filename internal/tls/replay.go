package tls

import (
	stdnet "net"
	"time"
)

// Replay first replays bytes already read during SNI sniffing (the ClientHello),
// then passes reads through to the underlying connection.
type Replay struct {
	prefix   []byte
	position int
	inner    *stdnet.TCPConn
}

// NewReplay returns a Replay that serves prefix before inner.
func NewReplay(prefix []byte, inner *stdnet.TCPConn) *Replay {
	return &Replay{prefix: prefix, inner: inner}
}

// Read replays at most min(remaining, len(buffer)) prefix bytes, then clears the
// prefix and resets the position; after that it reads from inner.
func (replay *Replay) Read(buffer []byte) (int, error) {
	if replay.position < len(replay.prefix) {
		remaining := replay.prefix[replay.position:]
		count := copy(buffer, remaining)
		replay.position += count
		if replay.position == len(replay.prefix) {
			replay.prefix = nil
			replay.position = 0
		}
		return count, nil
	}
	return replay.inner.Read(buffer)
}

// Write passes writes through to inner.
func (replay *Replay) Write(buffer []byte) (int, error) {
	return replay.inner.Write(buffer)
}

// Close closes the underlying connection.
func (replay *Replay) Close() error {
	return replay.inner.Close()
}

// CloseWrite half-closes the write side so `internal/net.Splice` can forward FIN.
func (replay *Replay) CloseWrite() error {
	return replay.inner.CloseWrite()
}

func (replay *Replay) LocalAddr() stdnet.Addr {
	return replay.inner.LocalAddr()
}

func (replay *Replay) RemoteAddr() stdnet.Addr {
	return replay.inner.RemoteAddr()
}

func (replay *Replay) SetDeadline(deadline time.Time) error {
	return replay.inner.SetDeadline(deadline)
}

func (replay *Replay) SetReadDeadline(deadline time.Time) error {
	return replay.inner.SetReadDeadline(deadline)
}

func (replay *Replay) SetWriteDeadline(deadline time.Time) error {
	return replay.inner.SetWriteDeadline(deadline)
}
