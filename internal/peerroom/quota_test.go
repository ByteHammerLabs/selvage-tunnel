package peerroom

import (
	"net"
	"testing"
)

type fixedRemoteConn struct {
	net.Conn
	remote net.Addr
}

func (c fixedRemoteConn) RemoteAddr() net.Addr { return c.remote }

func TestPerIPQuotaAcquireRelease(t *testing.T) {
	manager := NewManager(Config{MaxConnectionsPerIP: 1})
	left, right := net.Pipe()
	defer func() { _ = left.Close() }()
	defer func() { _ = right.Close() }()
	remote := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}
	first := fixedRemoteConn{Conn: left, remote: remote}
	second := fixedRemoteConn{Conn: right, remote: remote}
	if !manager.acquireIP(first) {
		t.Fatal("first connection was rejected")
	}
	if manager.acquireIP(second) {
		t.Fatal("second connection exceeded the quota")
	}
	manager.releaseIP(first)
	if !manager.acquireIP(second) {
		t.Fatal("quota was not released")
	}
	manager.releaseIP(second)
}
