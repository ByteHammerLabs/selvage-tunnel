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

// Short timeouts for tests: 400ms idle and 200ms half-close.
const (
	shortIdle      = 400 * time.Millisecond
	shortHalfClose = 200 * time.Millisecond
)

func shortTimeouts() Timeouts {
	return Timeouts{Idle: shortIdle, HalfClose: shortHalfClose}
}

// pair establishes a connected TCP pair on 127.0.0.1:0 and returns both ends.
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

// Check that Splice carries data and forwards half-closes.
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

// Check that Splice ends idle connections with ErrIdle.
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

// Check that half-closed connections end with the shorter timeout.
func TestSpliceEndsHalfClosedConnections(t *testing.T) {
	visitor, near := pair(t)
	defer func() { _ = near.Close() }()
	far, target := pair(t)
	defer func() { _ = far.Close() }()
	defer func() { _ = target.Close() }()

	// The visitor leaves; the target stays open and sends nothing.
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

// Check that activity postpones the timeout.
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

// TestFDHardTargetIsBoundedByNROpenAndNeverLowers checks that fdHardTarget respects
// fs.nr_open and never lowers the hard limit.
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
