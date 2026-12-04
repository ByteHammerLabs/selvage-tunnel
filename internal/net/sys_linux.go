//go:build linux

package net

import (
	"errors"
	stdnet "net"
	"syscall"
	"time"
	"unsafe"
)

// Linux TCP option numbers, taken from the kernel headers because syscall does not
// export all of them.
const (
	tcpKeepIdle     = 0x4
	tcpKeepInterval = 0x5
	tcpKeepCount    = 0x6
	tcpNotSentLowat = 0x19
	tioCOUTQ        = 0x5411
	maxInt32        = 1<<31 - 1
)

// tuneKeepalive supplies the interval and retry values the standard library does not set.
func tuneKeepalive(raw syscall.RawConn, idle, interval time.Duration, retries int) {
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepIdle, int(idle.Seconds()))
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepInterval, int(interval.Seconds()))
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepCount, retries)
	})
}

// LimitUnsent bounds the bytes left unsent in the send queue.
func LimitUnsent(conn *stdnet.TCPConn, bytes uint32) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	value := maxInt32
	if bytes <= maxInt32 {
		value = int(bytes)
	}
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotSentLowat, value)
	})
}

// Unacked returns the bytes in the send queue not yet acknowledged by the peer.
func Unacked(conn *stdnet.TCPConn) (uint32, bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, false
	}
	var queued int32
	var ioctlErr error
	if err := raw.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, tioCOUTQ, uintptr(unsafe.Pointer(&queued)))
		if errno != 0 {
			ioctlErr = errno
		}
	}); err != nil {
		return 0, false
	}
	if ioctlErr != nil || queued < 0 {
		return 0, false
	}
	return uint32(queued), true
}

// isExhausted reports whether an accept failure was caused by descriptor exhaustion.
func isExhausted(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
}
