//go:build darwin

package net

import (
	"errors"
	stdnet "net"
	"syscall"
	"time"
)

// Darwin TCP option numbers, taken from the XNU headers because syscall does not
// export all of them.
const (
	tcpKeepIdle     = 0x10
	tcpKeepInterval = 0x101
	tcpKeepCount    = 0x102
)

// tuneKeepalive supplies the interval and retry values the standard library does not set.
func tuneKeepalive(raw syscall.RawConn, idle, interval time.Duration, retries int) {
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepIdle, int(idle.Seconds()))
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepInterval, int(interval.Seconds()))
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepCount, retries)
	})
}

// LimitUnsent is a no-op outside Linux.
func LimitUnsent(conn *stdnet.TCPConn, bytes uint32) {}

// Unacked always reports false outside Linux.
func Unacked(conn *stdnet.TCPConn) (uint32, bool) {
	return 0, false
}

// isExhausted reports whether an accept failure was caused by descriptor exhaustion.
func isExhausted(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
}
