//go:build darwin || linux

package net

import (
	stdnet "net"
	"syscall"
	"testing"
	"time"
)

// TestKeepaliveSetsIdleIntervalAndRetries checks the three keepalive socket parameters.
func TestKeepaliveSetsIdleIntervalAndRetries(t *testing.T) {
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	accepted := make(chan *stdnet.TCPConn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn.(*stdnet.TCPConn)
		}
	}()
	conn, err := stdnet.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	peer := <-accepted
	defer func() { _ = conn.Close() }()
	defer func() { _ = peer.Close() }()
	tcp := conn.(*stdnet.TCPConn)
	Keepalive(tcp)

	raw, err := tcp.SyscallConn()
	if err != nil {
		t.Fatalf("syscall conn: %v", err)
	}
	var idle, interval, retries int
	_ = raw.Control(func(fd uintptr) {
		idle, _ = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepIdle)
		interval, _ = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepInterval)
		retries, _ = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepCount)
	})
	if idle != int(KeepaliveTime/time.Second) || interval != int(KeepaliveInterval/time.Second) || retries != KeepaliveRetries {
		t.Fatalf("keepalive = idle %d / interval %d / retries %d, want %d / %d / %d",
			idle, interval, retries, int(KeepaliveTime/time.Second), int(KeepaliveInterval/time.Second), KeepaliveRetries)
	}
}
