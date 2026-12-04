//go:build !linux && !darwin

package net

import (
	stdnet "net"
	"syscall"
	"time"
)

// tuneKeepalive 在其它平台只能依赖标准库的 idle / interval（D63）。
func tuneKeepalive(raw syscall.RawConn, idle, interval time.Duration, retries int) {}

// LimitUnsent 在非 Linux 平台是 no-op（与上游 `#[cfg(not(target_os = "linux"))]` 一致）。
func LimitUnsent(conn *stdnet.TCPConn, bytes uint32) {}

// Unacked 在非 Linux 平台返回 false（与上游 `None` 等价，D70）。
func Unacked(conn *stdnet.TCPConn) (uint32, bool) {
	return 0, false
}

// isExhausted 在其它平台不区分描述符耗尽。
func isExhausted(err error) bool {
	return false
}
