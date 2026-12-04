package net

import (
	"context"
	"errors"
	"io"
	stdnet "net"
	"runtime"
	"testing"
	"time"
)

// SHORT 与上游 `const SHORT: Timeouts` 一致：400ms 空闲、200ms 半关闭。
const (
	shortIdle      = 400 * time.Millisecond
	shortHalfClose = 200 * time.Millisecond
)

func shortTimeouts() Timeouts {
	return Timeouts{Idle: shortIdle, HalfClose: shortHalfClose}
}

// pair 对齐上游 `pair()`：在 127.0.0.1:0 上建立一条已连通的 TCP 连接，返回两端。
func pair(t *testing.T) (client, server *stdnet.TCPConn) {
	t.Helper()
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()

	type dialResult struct {
		conn *stdnet.TCPConn
		err  error
	}
	address := listener.Addr().String()
	dialed := make(chan dialResult, 1)
	go func() {
		conn, err := stdnet.Dial("tcp", address)
		if err != nil {
			dialed <- dialResult{err: err}
			return
		}
		dialed <- dialResult{conn: conn.(*stdnet.TCPConn)}
	}()

	accepted, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	result := <-dialed
	if result.err != nil {
		_ = accepted.Close()
		t.Fatalf("dial: %v", err)
	}
	return result.conn, accepted.(*stdnet.TCPConn)
}

// 对齐上游 `splice_carries_data_and_half_closes`。
func TestSpliceCarriesDataAndHalfCloses(t *testing.T) {
	visitor, near := pair(t)
	defer func() { _ = visitor.Close() }()
	defer func() { _ = near.Close() }()
	far, target := pair(t)
	defer func() { _ = far.Close() }()
	defer func() { _ = target.Close() }()

	splicing := make(chan error, 1)
	go func() { splicing <- Splice(near, far, shortTimeouts()) }()

	if _, err := visitor.Write([]byte("ping")); err != nil {
		t.Fatalf("visitor write: %v", err)
	}
	if err := visitor.CloseWrite(); err != nil {
		t.Fatalf("visitor shutdown: %v", err)
	}

	received, err := io.ReadAll(target)
	if err != nil {
		t.Fatalf("target read: %v", err)
	}
	if string(received) != "ping" {
		t.Fatalf("target received %q, want %q", received, "ping")
	}

	if _, err := target.Write([]byte("pong")); err != nil {
		t.Fatalf("target write: %v", err)
	}
	if err := target.CloseWrite(); err != nil {
		t.Fatalf("target shutdown: %v", err)
	}

	received, err = io.ReadAll(visitor)
	if err != nil {
		t.Fatalf("visitor read: %v", err)
	}
	if string(received) != "pong" {
		t.Fatalf("visitor received %q, want %q", received, "pong")
	}

	if err := <-splicing; err != nil {
		t.Fatalf("splice: %v", err)
	}
}

// 对齐上游 `splice_ends_idle_connections`。
func TestSpliceEndsIdleConnections(t *testing.T) {
	visitor, near := pair(t)
	defer func() { _ = visitor.Close() }()
	defer func() { _ = near.Close() }()
	far, target := pair(t)
	defer func() { _ = far.Close() }()
	defer func() { _ = target.Close() }()

	started := time.Now()
	err := Splice(near, far, shortTimeouts())
	if !errors.Is(err, ErrIdle) {
		t.Fatalf("splice: got %v, want %v", err, ErrIdle)
	}
	if elapsed := time.Since(started); elapsed < shortIdle {
		t.Fatalf("splice ended after %v, want at least %v", elapsed, shortIdle)
	}
	runtime.KeepAlive(visitor)
	runtime.KeepAlive(target)
}

// 对齐上游 `splice_ends_half_closed_connections`。
func TestSpliceEndsHalfClosedConnections(t *testing.T) {
	visitor, near := pair(t)
	defer func() { _ = near.Close() }()
	far, target := pair(t)
	defer func() { _ = far.Close() }()
	defer func() { _ = target.Close() }()

	// 访客离开；目标端保持打开且不发任何数据。
	_ = visitor.Close()

	started := time.Now()
	err := Splice(near, far, shortTimeouts())
	if !errors.Is(err, ErrIdle) {
		t.Fatalf("splice: got %v, want %v", err, ErrIdle)
	}
	if elapsed := time.Since(started); elapsed >= shortIdle {
		t.Fatalf("splice ended after %v, want less than %v", elapsed, shortIdle)
	}
	runtime.KeepAlive(target)
}

// 对齐上游 `activity_postpones_the_timeout`。
func TestActivityPostponesTheTimeout(t *testing.T) {
	activity := NewActivity()
	started := time.Now()
	touching := make(chan struct{})
	go func() {
		defer close(touching)
		for i := 0; i < 4; i++ {
			time.Sleep(150 * time.Millisecond)
			activity.Touch()
		}
	}()

	activity.Expired(context.Background(), shortTimeouts())
	<-touching

	if elapsed := time.Since(started); elapsed < 600*time.Millisecond+shortIdle {
		t.Fatalf("expired after %v, want at least %v", elapsed, 600*time.Millisecond+shortIdle)
	}
}

// TestFDHardTargetIsBoundedByNROpenAndNeverLowers 对齐上游
// fd_hard_target_is_bounded_by_nr_open_and_never_lowers。
func TestFDHardTargetIsBoundedByNROpenAndNeverLowers(t *testing.T) {
	value := func(v uint64) *uint64 { return &v }
	for _, testCase := range []struct {
		hard   uint64
		nrOpen *uint64
		want   uint64
	}{
		{10_240, value(1_048_576), 65_536},
		{10_240, nil, 65_536},
		{10_240, value(32_768), 32_768},
		{1_048_576, value(1_048_576), 1_048_576},
		{10_240, value(4_096), 10_240},
	} {
		if got := fdHardTarget(testCase.hard, testCase.nrOpen); got != testCase.want {
			t.Errorf("fdHardTarget(%d, %v) = %d, want %d", testCase.hard, testCase.nrOpen, got, testCase.want)
		}
	}
}
