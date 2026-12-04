//go:build darwin

package net

import (
	"errors"
	stdnet "net"
	"syscall"
	"time"
)

// Darwin 的 TCP 选项编号（`syscall` 包未全部导出，故按 XNU 头文件取值）。
const (
	tcpKeepIdle     = 0x10
	tcpKeepInterval = 0x101
	tcpKeepCount    = 0x102
)

// tuneKeepalive 用原始常量补齐标准库没有的 interval / retries（D63）。
func tuneKeepalive(raw syscall.RawConn, idle, interval time.Duration, retries int) {
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepIdle, int(idle.Seconds()))
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepInterval, int(interval.Seconds()))
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepCount, retries)
	})
}

// LimitUnsent 在非 Linux 平台是 no-op（与上游 `#[cfg(not(target_os = "linux"))]` 一致）。
func LimitUnsent(conn *stdnet.TCPConn, bytes uint32) {}

// Unacked 在非 Linux 平台返回 false（与上游 `None` 等价，D70）。
func Unacked(conn *stdnet.TCPConn) (uint32, bool) {
	return 0, false
}

// isExhausted 判断 accept 失败是否由描述符耗尽引起。
func isExhausted(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
}
