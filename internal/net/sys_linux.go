//go:build linux

package net

import (
	"errors"
	stdnet "net"
	"syscall"
	"time"
	"unsafe"
)

// Linux 的 TCP 选项编号（`syscall` 包未全部导出，故按内核头文件取值）。
const (
	tcpKeepIdle     = 0x4
	tcpKeepInterval = 0x5
	tcpKeepCount    = 0x6
	tcpNotSentLowat = 0x19
	tioCOUTQ        = 0x5411
	maxInt32        = 1<<31 - 1
)

// tuneKeepalive 用原始常量补齐标准库没有的 interval / retries（D63）。
func tuneKeepalive(raw syscall.RawConn, idle, interval time.Duration, retries int) {
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepIdle, int(idle.Seconds()))
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepInterval, int(interval.Seconds()))
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepCount, retries)
	})
}

// LimitUnsent 对齐上游 limit_unsent：限制发送队列中未发出的字节数。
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

// Unacked 对齐上游 unacked：发送队列中尚未被对端 ACK 的字节数。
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

// isExhausted 判断 accept 失败是否由描述符耗尽引起。
func isExhausted(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
}
