//go:build !linux && !darwin

package net

import (
	stdnet "net"
	"syscall"
	"time"
)

// On other platforms tuneKeepalive relies only on the standard library's idle and
// interval settings.
func tuneKeepalive(raw syscall.RawConn, idle, interval time.Duration, retries int) {}

// LimitUnsent is a no-op outside Linux.
func LimitUnsent(conn *stdnet.TCPConn, bytes uint32) {}

// Unacked always reports false outside Linux.
func Unacked(conn *stdnet.TCPConn) (uint32, bool) {
	return 0, false
}

// isExhausted does not distinguish descriptor exhaustion on other platforms.
func isExhausted(err error) bool {
	return false
}
