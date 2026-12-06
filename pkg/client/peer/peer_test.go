package peer_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/peerroom"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
	peerclient "github.com/ByteHammerLabs/selvage-tunnel/pkg/client/peer"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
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
	return server, client.NewClient(client.ClientOptions{API: base, Storage: client.NewStorage(t.TempDir())})
}

func pair(t *testing.T, transports []string) (*peerclient.Session, *peerclient.Session) {
	t.Helper()
	_, apiClient := newPeerServer(t)
	code, err := peerclient.NewCodeV3()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	return pairCode(t, apiClient, code, transports)
}

func pairCode(t *testing.T, apiClient *client.Client, code string, transports []string) (*peerclient.Session, *peerclient.Session) {
	t.Helper()
	config := peerclient.Config{
		Client:       apiClient,
		Transports:   transports,
		DirectBudget: 10 * time.Second,
	}
	return pairWithConfig(t, code, config)
}

func pairWithConfig(t *testing.T, code string, config peerclient.Config) (*peerclient.Session, *peerclient.Session) {
	t.Helper()
	brand := config.Client.Brand()
	joinClient := client.NewClient(client.ClientOptions{
		API:     config.Client.API().Base(),
		Storage: client.NewStorage(t.TempDir()),
		Brand:   &brand,
	})
	joinConfig := config
	joinConfig.Client = joinClient
	type result struct {
		session *peerclient.Session
		err     error
	}
	hostCh := make(chan result, 1)
	go func() {
		session, err := peerclient.Host(context.Background(), config, code)
		hostCh <- result{session: session, err: err}
	}()
	join, joinErr := peerclient.Join(context.Background(), joinConfig, code)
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
	hostOutput, joinOutput := exchangeBytes(t, host, join, []byte("from-host"), []byte("from-join"))
	if !bytes.Equal(hostOutput, []byte("from-join")) {
		t.Fatalf("host output = %q", hostOutput)
	}
	if !bytes.Equal(joinOutput, []byte("from-host")) {
		t.Fatalf("join output = %q", joinOutput)
	}
}

func exchangeBytes(t *testing.T, host, join *peerclient.Session, hostPayload, joinPayload []byte) ([]byte, []byte) {
	t.Helper()
	hostInReader, hostInWriter := io.Pipe()
	joinInReader, joinInWriter := io.Pipe()
	hostOut := &bytes.Buffer{}
	joinOut := &bytes.Buffer{}
	hostErr := make(chan error, 1)
	joinErr := make(chan error, 1)
	go func() { hostErr <- peerclient.Pump(host, hostInReader, hostOut) }()
	go func() { joinErr <- peerclient.Pump(join, joinInReader, joinOut) }()
	if _, err := hostInWriter.Write(hostPayload); err != nil {
		t.Fatalf("host write: %v", err)
	}
	if _, err := joinInWriter.Write(joinPayload); err != nil {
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
	return append([]byte(nil), hostOut.Bytes()...), append([]byte(nil), joinOut.Bytes()...)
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

func TestPeerStdioPrivateMode(t *testing.T) {
	_, apiClient := newPeerServer(t)
	code, err := peerclient.NewCodeV3()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	host, join := pairWithConfig(t, code, peerclient.Config{
		Client:       apiClient,
		PrivateMode:  true,
		DirectBudget: 10 * time.Second,
	})
	if host.Direct() || join.Direct() {
		t.Fatalf("private mode path: host=%v join=%v", host.Direct(), join.Direct())
	}
	checkSAS(t, host, join)
	exchange(t, host, join)
}

func TestPeerStdioPrivateModeLarge(t *testing.T) {
	_, apiClient := newPeerServer(t)
	code, err := peerclient.NewCodeV3()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	host, join := pairWithConfig(t, code, peerclient.Config{
		Client:       apiClient,
		PrivateMode:  true,
		DirectBudget: 10 * time.Second,
	})
	if host.Direct() || join.Direct() {
		t.Fatalf("private mode path: host=%v join=%v", host.Direct(), join.Direct())
	}
	payload := bytes.Repeat([]byte("0123456789abcdef"), 65536)
	if len(payload) != 1<<20 {
		t.Fatalf("payload length = %d", len(payload))
	}
	hostOut, joinOut := exchangeBytes(t, host, join, payload, payload)
	if !bytes.Equal(hostOut, payload) {
		t.Fatalf("host received %d bytes, want %d", len(hostOut), len(payload))
	}
	if !bytes.Equal(joinOut, payload) {
		t.Fatalf("join received %d bytes, want %d", len(joinOut), len(payload))
	}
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

func TestPeerV2Pairing(t *testing.T) {
	_, apiClient := newPeerServer(t)
	code, err := peerclient.NewCode()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	config := peerclient.Config{
		Client:       apiClient,
		Transports:   []string{},
		DirectBudget: 10 * time.Second,
		V2Pairing:    true,
	}
	host, join := pairWithConfig(t, code, config)
	checkSAS(t, host, join)
	exchange(t, host, join)
}

type recordedPeerRequest struct {
	path          string
	query         string
	authorization string
}

type peerRequestRecorder struct {
	next http.Handler
	mu   sync.Mutex
	seen []recordedPeerRequest
}

func (r *peerRequestRecorder) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	r.mu.Lock()
	r.seen = append(r.seen, recordedPeerRequest{
		path:          request.URL.Path,
		query:         request.URL.RawQuery,
		authorization: request.Header.Get("Authorization"),
	})
	r.mu.Unlock()
	r.next.ServeHTTP(w, request)
}

func (r *peerRequestRecorder) requests() []recordedPeerRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedPeerRequest(nil), r.seen...)
}

func newRecordedPeerServer(t *testing.T) (*httptest.Server, *client.Client, *peerRequestRecorder) {
	t.Helper()
	manager := peerroom.NewManager(peerroom.Config{})
	recorder := &peerRequestRecorder{next: &api.App{Peer: manager}}
	server := httptest.NewServer(recorder)
	t.Cleanup(func() {
		manager.Close()
		server.Close()
	})
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	return server, client.NewClient(client.ClientOptions{API: base, Storage: client.NewStorage(t.TempDir())}), recorder
}

func TestPeerV2DoesNotLeakCode(t *testing.T) {
	_, apiClient, recorder := newRecordedPeerServer(t)
	code, err := peerclient.NewCode()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	roomID, err := peerproto.RoomID(code)
	if err != nil {
		t.Fatalf("room id: %v", err)
	}
	config := peerclient.Config{
		Client:       apiClient,
		Transports:   []string{},
		DirectBudget: 10 * time.Second,
		V2Pairing:    true,
	}
	host, join := pairWithConfig(t, code, config)
	checkSAS(t, host, join)
	exchange(t, host, join)
	requests := recorder.requests()
	sawRoom, sawRelayAuth := false, false
	for _, request := range requests {
		if strings.Contains(request.path, code) || strings.Contains(request.query, code) {
			t.Fatalf("request leaked the v2 code: %+v", request)
		}
		if strings.Contains(request.path, roomID) {
			sawRoom = true
		}
		if strings.Contains(request.path, "/relay") {
			if request.authorization == "" || strings.Contains(request.query, "token=") {
				t.Fatalf("v2 relay token handling is wrong: %+v", request)
			}
			sawRelayAuth = true
		}
	}
	if !sawRoom || !sawRelayAuth {
		t.Fatalf("v2 recorder = %+v", requests)
	}
}

func TestPeerV3DoesNotLeakCode(t *testing.T) {
	_, apiClient, recorder := newRecordedPeerServer(t)
	code, err := peerclient.NewCodeV3()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	nameplate, secret, err := peerproto.ParseCodeV3(code)
	if err != nil {
		t.Fatalf("parse code: %v", err)
	}
	host, join := pairCode(t, apiClient, code, []string{})
	checkSAS(t, host, join)
	exchange(t, host, join)

	requests := recorder.requests()
	sawRoom, sawRelayAuth := false, false
	for _, request := range requests {
		if strings.Contains(request.path, secret) || strings.Contains(request.query, secret) ||
			strings.Contains(request.path, code) || strings.Contains(request.query, code) {
			t.Fatalf("request leaked the pairing secret: %+v", request)
		}
		if strings.Contains(request.path, nameplate) {
			sawRoom = true
		}
		if strings.Contains(request.path, "/relay") {
			if request.authorization == "" {
				t.Fatalf("v3 relay request has no Authorization header: %+v", request)
			}
			if strings.Contains(request.query, "token=") {
				t.Fatalf("v3 relay request leaked the token in the query: %+v", request)
			}
			sawRelayAuth = true
		}
	}
	if !sawRoom {
		t.Fatalf("no request contained the nameplate %q: %+v", nameplate, requests)
	}
	if !sawRelayAuth {
		t.Fatalf("no v3 relay request was recorded: %+v", requests)
	}
}

func TestPeerRejectsWrongExpectedSAS(t *testing.T) {
	_, apiClient := newPeerServer(t)
	code, err := peerclient.NewCodeV3()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	config := peerclient.Config{
		Client:       apiClient,
		Transports:   []string{},
		DirectBudget: 10 * time.Second,
		ExpectedSAS:  "not-a-sas",
	}
	hostCh := make(chan error, 1)
	go func() {
		session, err := peerclient.Host(context.Background(), config, code)
		if session != nil {
			_ = session.Close()
		}
		hostCh <- err
	}()
	session, joinErr := peerclient.Join(context.Background(), config, code)
	if session != nil {
		_ = session.Close()
	}
	hostErr := <-hostCh
	if hostErr == nil || joinErr == nil {
		t.Fatalf("wrong expected SAS was accepted: host=%v join=%v", hostErr, joinErr)
	}
}
