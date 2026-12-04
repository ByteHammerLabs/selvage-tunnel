package peer_test

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/peerroom"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
	peerclient "github.com/ByteHammerLabs/selvage-tunnel/pkg/client/peer"
)

func newPeerServer(t *testing.T) (*httptest.Server, *client.Client) {
	t.Helper()
	manager := peerroom.NewManager(peerroom.Config{})
	server := httptest.NewServer(&api.App{Peer: manager})
	t.Cleanup(func() {
		manager.Close()
		server.Close()
	})
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	return server, client.NewClient(client.ClientOptions{API: base})
}

func pair(t *testing.T, transports []string) (*peerclient.Session, *peerclient.Session) {
	t.Helper()
	_, apiClient := newPeerServer(t)
	code, err := peerclient.NewCode()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	config := peerclient.Config{
		Client:       apiClient,
		Transports:   transports,
		DirectBudget: 10 * time.Second,
	}
	type result struct {
		session *peerclient.Session
		err     error
	}
	hostCh := make(chan result, 1)
	go func() {
		session, err := peerclient.Host(context.Background(), config, code)
		hostCh <- result{session: session, err: err}
	}()
	join, joinErr := peerclient.Join(context.Background(), config, code)
	host := <-hostCh
	if host.err != nil || joinErr != nil {
		if host.session != nil {
			_ = host.session.Close()
		}
		if join != nil {
			_ = join.Close()
		}
		t.Fatalf("pair: host=%v join=%v", host.err, joinErr)
	}
	t.Cleanup(func() {
		_ = host.session.Close()
		_ = join.Close()
	})
	return host.session, join
}

func checkSAS(t *testing.T, host, join *peerclient.Session) {
	t.Helper()
	if len(host.SAS()) != 6 || len(join.SAS()) != 6 {
		t.Fatalf("SAS length: %q/%q", host.SAS(), join.SAS())
	}
	if host.SAS() != join.SAS() {
		t.Fatalf("SAS mismatch: %q/%q", host.SAS(), join.SAS())
	}
	for _, character := range host.SAS() {
		if character < '0' || character > '9' {
			t.Fatalf("SAS is not numeric: %q", host.SAS())
		}
	}
}

func exchange(t *testing.T, host, join *peerclient.Session) {
	t.Helper()
	hostInReader, hostInWriter := io.Pipe()
	joinInReader, joinInWriter := io.Pipe()
	hostOut := &bytes.Buffer{}
	joinOut := &bytes.Buffer{}
	hostErr := make(chan error, 1)
	joinErr := make(chan error, 1)
	go func() { hostErr <- peerclient.Pump(host, hostInReader, hostOut) }()
	go func() { joinErr <- peerclient.Pump(join, joinInReader, joinOut) }()
	if _, err := io.WriteString(hostInWriter, "from-host"); err != nil {
		t.Fatalf("host write: %v", err)
	}
	if _, err := io.WriteString(joinInWriter, "from-join"); err != nil {
		t.Fatalf("join write: %v", err)
	}
	_ = hostInWriter.Close()
	_ = joinInWriter.Close()
	wait := func(name string, channel chan error) {
		select {
		case err := <-channel:
			if err != nil {
				t.Fatalf("%s pump: %v", name, err)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s pump timed out", name)
		}
	}
	wait("host", hostErr)
	wait("join", joinErr)
	if hostOut.String() != "from-join" {
		t.Fatalf("host output = %q", hostOut.String())
	}
	if joinOut.String() != "from-host" {
		t.Fatalf("join output = %q", joinOut.String())
	}
}

func TestPeerStdioDirect(t *testing.T) {
	host, join := pair(t, []string{"ice-quic"})
	if !host.Direct() || !join.Direct() {
		t.Fatalf("path: host=%v join=%v", host.Direct(), join.Direct())
	}
	checkSAS(t, host, join)
	exchange(t, host, join)
}

func TestPeerStdioRelay(t *testing.T) {
	host, join := pair(t, []string{})
	if host.Direct() || join.Direct() {
		t.Fatalf("path: host=%v join=%v", host.Direct(), join.Direct())
	}
	checkSAS(t, host, join)
	exchange(t, host, join)
}

func TestPeerInvalidCode(t *testing.T) {
	_, apiClient := newPeerServer(t)
	_, err := peerclient.Join(context.Background(), peerclient.Config{Client: apiClient}, "not-a-code")
	if err == nil {
		t.Fatal("invalid room code was accepted")
	}
	_, err = peerclient.Join(context.Background(), peerclient.Config{}, "not-a-code")
	if err == nil {
		t.Fatal("missing client was accepted")
	}
}
