//go:build unix

package main

import (
	"path/filepath"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
)

type fakeTunnel struct {
	status client.Status
	closed bool
}

func (f *fakeTunnel) Status() client.Status         { return f.status }
func (f *fakeTunnel) Close() error                  { f.closed = true; return nil }
func (f *fakeTunnel) SetRoutes(client.Routes) error { return nil }

func TestDaemonCheckClosesStoppedTunnel(t *testing.T) {
	lastError := "fatal attach error"
	tunnel := &fakeTunnel{status: client.Status{State: client.StateStopped, LastError: &lastError}}
	canceled := false
	daemon := &serviceDaemon{
		profile: "default",
		paths:   Paths{LastError: filepath.Join(t.TempDir(), "last-error")},
		provErr: make(chan error, 1),
		running: &runningTunnel{
			tunnel: tunnel,
			cancel: func() { canceled = true },
		},
	}
	daemon.check()
	if daemon.running != nil {
		t.Fatal("stopped tunnel was not cleared")
	}
	if !tunnel.closed {
		t.Fatal("stopped tunnel was not closed")
	}
	if !canceled {
		t.Fatal("event logger was not canceled")
	}
	if !daemon.stopped {
		t.Fatal("daemon did not enter stopped state")
	}
	if daemon.lastError != lastError {
		t.Fatalf("last error = %q, want %q", daemon.lastError, lastError)
	}
}
