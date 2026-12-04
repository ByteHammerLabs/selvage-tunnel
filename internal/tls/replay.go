package tls

import (
	stdnet "net"
	"time"
)

// Replay 对齐上游 Replay：先回放 SNI 嗅探阶段已读的字节（ClientHello），
// 回放完毕后再透传底层连接。
type Replay struct {
	prefix   []byte
	position int
	inner    *stdnet.TCPConn
}

// NewReplay 对齐上游 Replay::new。
func NewReplay(prefix []byte, inner *stdnet.TCPConn) *Replay {
	return &Replay{prefix: prefix, inner: inner}
}

// Read 对齐上游 `AsyncRead::poll_read`：先按 `min(remaining, len(buffer))` 回放 prefix，
// 回放完毕清空 prefix 并归零 position；之后读 inner。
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

// Write 对齐上游 `AsyncWrite::poll_write`：直通 inner。
func (replay *Replay) Write(buffer []byte) (int, error) {
	return replay.inner.Write(buffer)
}

// Close 对齐上游 `AsyncWrite::poll_shutdown`：关闭底层连接。
func (replay *Replay) Close() error {
	return replay.inner.Close()
}

// CloseWrite 是半关闭写侧，供 `internal/net.Splice` 转发 FIN（D75）。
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
