package net

import (
	stdnet "net"
	"testing"
	"time"
)

// TestListenAcceptsConnections 覆盖手写 backlog 监听器的 bind/listen/FileListener
// 路径：地址解析、端口复用、accept 与关闭都必须与标准库监听器一致。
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

// TestListenBacklogIs16KiB 锁定上游 LISTEN_BACKLOG 的参数值；实际的 accept
// 队列深度由操作系统决定（Windows 上不可通过可移植 API 读取）。
func TestListenBacklogIs16KiB(t *testing.T) {
	if ListenBacklog != 16*1024 {
		t.Fatalf("ListenBacklog = %d, want %d", ListenBacklog, 16*1024)
	}
}
