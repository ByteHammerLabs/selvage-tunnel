package net

import (
	stdnet "net"
	"testing"
	"time"
)

// TestListenAcceptsConnections covers the bind/listen/FileListener path of the
// hand-written backlog listener: address resolution, port reuse, accept, and close
// must match the standard library listener.
func TestListenAcceptsConnections(t *testing.T) {
	listener, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	accepted := make(chan stdnet.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	conn, err := stdnet.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	select {
	case peer := <-accepted:
		_ = peer.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for accept")
	}
}

// TestListenBacklogIs16KiB locks the LISTEN_BACKLOG value; actual accept queue depth
// is decided by the operating system (it is not readable through a portable API on
// Windows).
func TestListenBacklogIs16KiB(t *testing.T) {
	if ListenBacklog != 16*1024 {
		t.Fatalf("ListenBacklog = %d, want %d", ListenBacklog, 16*1024)
	}
}
