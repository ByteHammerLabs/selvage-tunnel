package peerroom_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/logging"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/peerroom"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

var _ api.PeerHandler = (*peerroom.Manager)(nil)

func newTestServer(t *testing.T, cfg peerroom.Config) (*peerroom.Manager, *httptest.Server) {
	t.Helper()
	manager := peerroom.NewManager(cfg)
	server := httptest.NewServer(&api.App{Peer: manager})
	t.Cleanup(func() {
		manager.Close()
		server.Close()
	})
	return manager, server
}

func wsURL(server *httptest.Server, path string) string {
	return "ws" + strings.TrimPrefix(server.URL, "http") + path
}

func dial(t *testing.T, server *httptest.Server, code, subprotocol string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	return websocket.Dial(context.Background(), wsURL(server, "/api/peer/"+code+"/connect"), &websocket.DialOptions{
		Subprotocols: []string{subprotocol},
	})
}

func mustDial(t *testing.T, server *httptest.Server, code string) *websocket.Conn {
	t.Helper()
	conn, response, err := dial(t, server, code, protocol.DefaultBrand().Protocol.P2PSubprotocolV2)
	if err != nil {
		status := 0
		if response != nil {
			status = response.StatusCode
		}
		t.Fatalf("dial: %v (status %d)", err, status)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
}

func writeText(t *testing.T, conn *websocket.Conn, value any) {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, body); err != nil {
		t.Fatalf("write text: %v", err)
	}
}

func writeRawText(t *testing.T, conn *websocket.Conn, value string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, []byte(value)); err != nil {
		t.Fatalf("write text: %v", err)
	}
}

func readMessage(t *testing.T, conn *websocket.Conn) (websocket.MessageType, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	messageType, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return messageType, data
}

func readJSON[T any](t *testing.T, conn *websocket.Conn) T {
	t.Helper()
	messageType, data := readMessage(t, conn)
	if messageType != websocket.MessageText {
		t.Fatalf("message type = %v, want text", messageType)
	}
	var value T
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatalf("unmarshal %s: %v", data, err)
	}
	return value
}

func readClose(t *testing.T, conn *websocket.Conn) websocket.StatusCode {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		if _, _, err := conn.Read(ctx); err != nil {
			return websocket.CloseStatus(err)
		}
	}
}

func join(t *testing.T, conn *websocket.Conn, role string, transports []string) {
	t.Helper()
	writeText(t, conn, peerproto.Join{Type: peerproto.TypeJoin, Role: role, Transports: transports, Client: peerproto.Client{Version: "test"}})
}

func pair(t *testing.T, server *httptest.Server, code string) (*websocket.Conn, *websocket.Conn, peerproto.Relay, peerproto.Relay) {
	t.Helper()
	return pairV2(t, server, code)
}

func dialRelay(t *testing.T, server *httptest.Server, relay peerproto.Relay) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	return dialRelayV2(t, server, relay)
}

func mustDialV2(t *testing.T, server *httptest.Server, room string) *websocket.Conn {
	t.Helper()
	conn, response, err := dial(t, server, room, protocol.DefaultBrand().Protocol.P2PSubprotocolV2)
	if err != nil {
		status := 0
		if response != nil {
			status = response.StatusCode
		}
		t.Fatalf("v2 dial: %v (status %d)", err, status)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
}

func TestPrivateModeRequiresBothPeers(t *testing.T) {
	cases := []struct {
		name    string
		creator bool
		joiner  bool
		want    bool
	}{
		{name: "both", creator: true, joiner: true, want: true},
		{name: "creator only", creator: true, joiner: false, want: false},
		{name: "joiner only", creator: false, joiner: true, want: false},
		{name: "neither", creator: false, joiner: false, want: false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, server := newTestServer(t, peerroom.Config{})
			code, err := peerproto.NewCode()
			if err != nil {
				t.Fatalf("new code: %v", err)
			}
			creator := mustDialV2(t, server, code)
			joiner := mustDialV2(t, server, code)
			writeText(t, creator, peerproto.Join{Type: peerproto.TypeJoin, Role: peerproto.RoleCreator, Private: testCase.creator, Client: peerproto.Client{Version: "test"}})
			writeText(t, joiner, peerproto.Join{Type: peerproto.TypeJoin, Role: peerproto.RoleJoiner, Private: testCase.joiner, Client: peerproto.Client{Version: "test"}})
			creatorJoined := readJSON[peerproto.Joined](t, creator)
			joinerJoined := readJSON[peerproto.Joined](t, joiner)
			if creatorJoined.Private != testCase.want || joinerJoined.Private != testCase.want {
				t.Fatalf("private = %v/%v, want %v", creatorJoined.Private, joinerJoined.Private, testCase.want)
			}
		})
	}
}

func pairV2(t *testing.T, server *httptest.Server, room string) (*websocket.Conn, *websocket.Conn, peerproto.Relay, peerproto.Relay) {
	t.Helper()
	creator := mustDialV2(t, server, room)
	joiner := mustDialV2(t, server, room)
	join(t, creator, peerproto.RoleCreator, []string{"ice-quic"})
	join(t, joiner, peerproto.RoleJoiner, []string{"ice-quic"})
	creatorJoined := readJSON[peerproto.Joined](t, creator)
	joinerJoined := readJSON[peerproto.Joined](t, joiner)
	if creatorJoined.Role != peerproto.RoleCreator || joinerJoined.Role != peerproto.RoleJoiner {
		t.Fatalf("v2 roles = %q / %q", creatorJoined.Role, joinerJoined.Role)
	}
	creatorRelay := readJSON[peerproto.Relay](t, creator)
	joinerRelay := readJSON[peerproto.Relay](t, joiner)
	if creatorRelay.Token == "" || joinerRelay.Token == "" {
		t.Fatalf("v2 relay tokens are empty")
	}
	if creatorRelay.Token == joinerRelay.Token {
		t.Fatalf("v2 relay tokens are not per-role")
	}
	if creatorRelay.Endpoint != "/api/peer/"+room+"/relay" {
		t.Fatalf("v2 relay endpoint = %q", creatorRelay.Endpoint)
	}
	return creator, joiner, creatorRelay, joinerRelay
}

func mustDialV3(t *testing.T, server *httptest.Server, nameplate string) *websocket.Conn {
	t.Helper()
	conn, response, err := dial(t, server, nameplate, protocol.DefaultBrand().Protocol.P2PSubprotocolV3)
	if err != nil {
		status := 0
		if response != nil {
			status = response.StatusCode
		}
		t.Fatalf("v3 dial: %v (status %d)", err, status)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
}

func pairV3(t *testing.T, server *httptest.Server, nameplate string) (*websocket.Conn, *websocket.Conn, peerproto.Relay, peerproto.Relay) {
	t.Helper()
	creator := mustDialV3(t, server, nameplate)
	joiner := mustDialV3(t, server, nameplate)
	join(t, creator, peerproto.RoleCreator, []string{"ice-quic"})
	join(t, joiner, peerproto.RoleJoiner, []string{"ice-quic"})
	creatorJoined := readJSON[peerproto.Joined](t, creator)
	joinerJoined := readJSON[peerproto.Joined](t, joiner)
	if creatorJoined.Role != peerproto.RoleCreator || joinerJoined.Role != peerproto.RoleJoiner {
		t.Fatalf("v3 roles = %q / %q", creatorJoined.Role, joinerJoined.Role)
	}
	creatorRelay := readJSON[peerproto.Relay](t, creator)
	joinerRelay := readJSON[peerproto.Relay](t, joiner)
	if creatorRelay.Token == "" || joinerRelay.Token == "" || creatorRelay.Token == joinerRelay.Token {
		t.Fatalf("v3 relay tokens = %q / %q", creatorRelay.Token, joinerRelay.Token)
	}
	if creatorRelay.Endpoint != "/api/peer/"+nameplate+"/relay" {
		t.Fatalf("v3 relay endpoint = %q", creatorRelay.Endpoint)
	}
	return creator, joiner, creatorRelay, joinerRelay
}

func dialRelayV3(t *testing.T, server *httptest.Server, relay peerproto.Relay) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	target := wsURL(server, relay.Endpoint)
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+relay.Token)
	return websocket.Dial(context.Background(), target, &websocket.DialOptions{
		HTTPHeader:   headers,
		Subprotocols: []string{protocol.DefaultBrand().Protocol.P2PRelaySubprotocolV3},
	})
}

func mustDialRelayV3(t *testing.T, server *httptest.Server, relay peerproto.Relay) *websocket.Conn {
	t.Helper()
	conn, response, err := dialRelayV3(t, server, relay)
	if err != nil {
		status := 0
		if response != nil {
			status = response.StatusCode
		}
		t.Fatalf("v3 relay dial: %v (status %d)", err, status)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
}

func dialRelayV2(t *testing.T, server *httptest.Server, relay peerproto.Relay) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	target := wsURL(server, relay.Endpoint)
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+relay.Token)
	return websocket.Dial(context.Background(), target, &websocket.DialOptions{
		HTTPHeader:   headers,
		Subprotocols: []string{protocol.DefaultBrand().Protocol.P2PRelaySubprotocolV2},
	})
}

func mustDialRelayV2(t *testing.T, server *httptest.Server, relay peerproto.Relay) *websocket.Conn {
	t.Helper()
	conn, response, err := dialRelayV2(t, server, relay)
	if err != nil {
		status := 0
		if response != nil {
			status = response.StatusCode
		}
		t.Fatalf("v2 relay dial: %v (status %d)", err, status)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
}

func mustDialRelay(t *testing.T, server *httptest.Server, relay peerproto.Relay) *websocket.Conn {
	t.Helper()
	return mustDialRelayV2(t, server, relay)
}

func readBinaryN(t *testing.T, conn *websocket.Conn, size int) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out := make([]byte, 0, size)
	for len(out) < size {
		messageType, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("relay read: %v", err)
		}
		if messageType != websocket.MessageBinary {
			t.Fatalf("relay message type = %v, want binary", messageType)
		}
		out = append(out, data...)
	}
	if len(out) != size {
		t.Fatalf("relay read %d bytes, want %d", len(out), size)
	}
	return out
}

func TestJoinSignalAndRelay(t *testing.T) {
	_, server := newTestServer(t, peerroom.Config{})
	code, err := peerproto.NewCode()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	creator, joiner, creatorRelay, joinerRelay := pair(t, server, code)

	offer := `{"type":"offer","transport":"ice-quic","ufrag":"u","pwd":"p","candidates":[]}`
	writeRawText(t, creator, offer)
	if _, got := readMessage(t, joiner); string(got) != offer {
		t.Fatalf("offer = %q", got)
	}
	answer := `{"type":"answer","transport":"ice-quic","ufrag":"u2","pwd":"p2","candidates":[]}`
	writeRawText(t, joiner, answer)
	if _, got := readMessage(t, creator); string(got) != answer {
		t.Fatalf("answer = %q", got)
	}
	writeRawText(t, creator, `{"type":"ready","transport":"ice-quic"}`)
	if _, got := readMessage(t, joiner); !strings.Contains(string(got), "ready") {
		t.Fatalf("ready = %q", got)
	}
	writeRawText(t, joiner, `{"type":"path","direct":true}`)
	if _, got := readMessage(t, creator); !strings.Contains(string(got), "path") {
		t.Fatalf("path = %q", got)
	}

	// Unknown types are ignored and do not break forwarding.
	writeRawText(t, creator, `{"type":"future","value":1}`)
	writeRawText(t, creator, `{"type":"ready","transport":"ice-quic"}`)
	if _, got := readMessage(t, joiner); !strings.Contains(string(got), "ready") {
		t.Fatalf("ready after unknown = %q", got)
	}

	relayA := mustDialRelay(t, server, creatorRelay)
	relayB := mustDialRelay(t, server, joinerRelay)
	// Signaling may detach once the relay is active; the room and relay must
	// survive.
	_ = creator.Close(websocket.StatusNormalClosure, "")
	_ = joiner.Close(websocket.StatusNormalClosure, "")
	payload := make([]byte, 1<<20)
	for index := range payload {
		payload[index] = byte(index)
	}
	writeErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for offset := 0; offset < len(payload); offset += peerproto.MaxRelayFrame {
			end := offset + peerproto.MaxRelayFrame
			if end > len(payload) {
				end = len(payload)
			}
			if err := relayB.Write(ctx, websocket.MessageBinary, payload[offset:end]); err != nil {
				writeErr <- err
				return
			}
		}
		writeErr <- nil
	}()
	if got := readBinaryN(t, relayA, len(payload)); !bytes.Equal(got, payload) {
		t.Fatal("relay payload mismatch")
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("relay write: %v", err)
	}

	_ = relayA.Close(websocket.StatusNormalClosure, "")
	_ = relayB.Close(websocket.StatusNormalClosure, "")
}

func TestRelayWaitsForBothSidesBeforeForwarding(t *testing.T) {
	_, server := newTestServer(t, peerroom.Config{})
	code, err := peerproto.NewCode()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	_, _, creatorRelay, joinerRelay := pairV2(t, server, code)

	relayA := mustDialRelay(t, server, creatorRelay)
	first := []byte("early-frame")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	if err := relayA.Write(ctx, websocket.MessageBinary, first); err != nil {
		cancel()
		t.Fatalf("early write: %v", err)
	}
	cancel()
	// An eager relay reader would consume and drop this frame before relayB
	// attaches; the production TLS ClientHello is exactly this pattern.
	time.Sleep(100 * time.Millisecond)

	relayB := mustDialRelay(t, server, joinerRelay)
	if got := readBinaryN(t, relayB, len(first)); !bytes.Equal(got, first) {
		t.Fatalf("early frame = %q, want %q", got, first)
	}

	second := []byte("reply-frame")
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := relayB.Write(ctx, websocket.MessageBinary, second); err != nil {
		t.Fatalf("reply write: %v", err)
	}
	if got := readBinaryN(t, relayA, len(second)); !bytes.Equal(got, second) {
		t.Fatalf("reply frame = %q, want %q", got, second)
	}
}

func TestRelayRejectsBadTokenAndOversizeFrame(t *testing.T) {
	t.Run("bad token", func(t *testing.T) {
		_, server := newTestServer(t, peerroom.Config{})
		code, _ := peerproto.NewCode()
		_, _, relay, _ := pairV2(t, server, code)
		bad := relay
		bad.Token += "00"
		_, response, err := dialRelay(t, server, bad)
		if err == nil || response == nil || response.StatusCode != http.StatusNotFound {
			t.Fatalf("bad token err=%v response=%v", err, response)
		}
	})
	t.Run("oversize frame", func(t *testing.T) {
		_, server := newTestServer(t, peerroom.Config{})
		code, _ := peerproto.NewCode()
		_, _, creatorRelay, joinerRelay := pairV2(t, server, code)
		relayA := mustDialRelay(t, server, creatorRelay)
		relayB := mustDialRelay(t, server, joinerRelay)
		// The server closes the origin as soon as it reads the frame length;
		// the origin's write may therefore fail with a broken pipe. The other
		// relay is the one that observes the 1009 close.
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = relayA.Write(ctx, websocket.MessageBinary, make([]byte, peerproto.MaxRelayFrame+1))
		}()
		if status := readClose(t, relayB); status != websocket.StatusMessageTooBig {
			t.Fatalf("close status = %d, want %d", status, websocket.StatusMessageTooBig)
		}
	})
}

func TestRejectsThirdPeerAndDuplicateRole(t *testing.T) {
	t.Run("third peer", func(t *testing.T) {
		_, server := newTestServer(t, peerroom.Config{})
		code, _ := peerproto.NewCode()
		pair(t, server, code)
		third := mustDial(t, server, code)
		join(t, third, peerproto.RoleCreator, []string{"ice-quic"})
		value := readJSON[peerproto.PeerError](t, third)
		if value.Code != peerproto.CodeRoomFull {
			t.Fatalf("peer error = %+v", value)
		}
		if status := readClose(t, third); status != websocket.StatusPolicyViolation {
			t.Fatalf("close status = %d", status)
		}
	})
	t.Run("duplicate role", func(t *testing.T) {
		_, server := newTestServer(t, peerroom.Config{})
		code, _ := peerproto.NewCode()
		first := mustDial(t, server, code)
		join(t, first, peerproto.RoleCreator, []string{"ice-quic"})
		second := mustDial(t, server, code)
		join(t, second, peerproto.RoleCreator, []string{"ice-quic"})
		value := readJSON[peerproto.PeerError](t, second)
		if value.Code != peerproto.CodeRoleTaken {
			t.Fatalf("peer error = %+v", value)
		}
		if status := readClose(t, second); status != websocket.StatusPolicyViolation {
			t.Fatalf("close status = %d", status)
		}
	})
}

func TestJoinAndPairTimeouts(t *testing.T) {
	t.Run("join timeout", func(t *testing.T) {
		_, server := newTestServer(t, peerroom.Config{JoinTimeout: 50 * time.Millisecond})
		code, _ := peerproto.NewCode()
		conn := mustDial(t, server, code)
		value := readJSON[peerproto.PeerError](t, conn)
		if value.Code != peerproto.CodeJoinTimeout {
			t.Fatalf("peer error = %+v", value)
		}
		if status := readClose(t, conn); status != websocket.StatusPolicyViolation {
			t.Fatalf("close status = %d", status)
		}
	})
	t.Run("pair timeout", func(t *testing.T) {
		_, server := newTestServer(t, peerroom.Config{PairTimeout: 50 * time.Millisecond})
		code, _ := peerproto.NewCode()
		conn := mustDial(t, server, code)
		join(t, conn, peerproto.RoleCreator, []string{"ice-quic"})
		value := readJSON[peerproto.PeerError](t, conn)
		if value.Code != peerproto.CodePairTimeout {
			t.Fatalf("peer error = %+v", value)
		}
		if status := readClose(t, conn); status != websocket.StatusPolicyViolation {
			t.Fatalf("close status = %d", status)
		}
	})
}

func TestPerIPConnectionLimit(t *testing.T) {
	_, server := newTestServer(t, peerroom.Config{MaxConnectionsPerIP: 1})
	code, err := peerproto.NewCode()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	first := mustDialV2(t, server, code)
	second := mustDialV2(t, server, code)
	value := readJSON[peerproto.PeerError](t, second)
	if value.Code != peerproto.CodeTooManyConnections {
		t.Fatalf("peer error = %+v", value)
	}
	if status := readClose(t, second); status != websocket.StatusTryAgainLater {
		t.Fatalf("close status = %d, want %d", status, websocket.StatusTryAgainLater)
	}
	_ = first.Close(websocket.StatusNormalClosure, "")
}

func TestRoomLimitAndManagerClose(t *testing.T) {
	manager, server := newTestServer(t, peerroom.Config{MaxRooms: 1})
	codeA, _ := peerproto.NewCode()
	codeB, _ := peerproto.NewCode()
	first := mustDial(t, server, codeA)
	join(t, first, peerproto.RoleCreator, []string{"ice-quic"})
	second := mustDial(t, server, codeB)
	join(t, second, peerproto.RoleCreator, []string{"ice-quic"})
	value := readJSON[peerproto.PeerError](t, second)
	if value.Code != peerproto.CodeTooManyRooms {
		t.Fatalf("peer error = %+v", value)
	}
	if status := readClose(t, second); status != websocket.StatusTryAgainLater {
		t.Fatalf("close status = %d, want %d", status, websocket.StatusTryAgainLater)
	}
	manager.Close()
	manager.Close()
	if status := readClose(t, first); status != websocket.StatusGoingAway {
		t.Fatalf("close status = %d, want %d", status, websocket.StatusGoingAway)
	}
	if manager.ValidRelay(peerproto.VersionV2, codeA, strings.Repeat("0", 64)) {
		t.Fatal("ValidRelay accepted a closed manager")
	}
}

func TestAPIRejectsInvalidPeerRequests(t *testing.T) {
	t.Run("nil handler", func(t *testing.T) {
		server := httptest.NewServer(&api.App{})
		defer server.Close()
		code, _ := peerproto.NewCode()
		response, err := http.Get(server.URL + "/api/peer/" + code + "/connect")
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d", response.StatusCode)
		}
	})
	t.Run("invalid code", func(t *testing.T) {
		_, server := newTestServer(t, peerroom.Config{})
		response, err := http.Get(server.URL + "/api/peer/not-a-code/connect")
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("status = %d", response.StatusCode)
		}
	})
	t.Run("wrong subprotocol", func(t *testing.T) {
		_, server := newTestServer(t, peerroom.Config{})
		code, _ := peerproto.NewCode()
		conn, response, err := dial(t, server, code, "wrong-subprotocol")
		if err == nil {
			_ = conn.CloseNow()
			t.Fatal("wrong subprotocol was accepted")
		}
		if response == nil || response.StatusCode != http.StatusUpgradeRequired {
			t.Fatalf("response = %v", response)
		}
	})
}

func TestOversizeSignalFrame(t *testing.T) {
	_, server := newTestServer(t, peerroom.Config{MaxSignal: 128})
	code, _ := peerproto.NewCode()
	conn := mustDial(t, server, code)
	payload := bytes.Repeat([]byte("x"), 256)
	writeText(t, conn, map[string]string{"type": "join", "role": peerproto.RoleCreator, "padding": string(payload)})
	if status := readClose(t, conn); status != websocket.StatusMessageTooBig {
		t.Fatalf("close status = %d, want %d", status, websocket.StatusMessageTooBig)
	}
}

func TestV2PairUsesDistinctRoleTokensAndHeader(t *testing.T) {
	_, server := newTestServer(t, peerroom.Config{})
	room, err := peerproto.NewCode()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	creator, joiner, creatorRelay, joinerRelay := pairV2(t, server, room)
	relayA := mustDialRelayV2(t, server, creatorRelay)
	relayB := mustDialRelayV2(t, server, joinerRelay)
	_ = creator.Close(websocket.StatusNormalClosure, "")
	_ = joiner.Close(websocket.StatusNormalClosure, "")
	payload := []byte("v2-role-token")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := relayA.Write(ctx, websocket.MessageBinary, payload); err != nil {
		t.Fatalf("relay write: %v", err)
	}
	if got := readBinaryN(t, relayB, len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("relay payload = %q", got)
	}
	_ = relayA.Close(websocket.StatusNormalClosure, "")
	_ = relayB.Close(websocket.StatusNormalClosure, "")
}

func TestV2RoomCannotBeReused(t *testing.T) {
	_, server := newTestServer(t, peerroom.Config{})
	room, err := peerproto.NewCode()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	creator, joiner, _, _ := pairV2(t, server, room)
	_ = creator.Close(websocket.StatusNormalClosure, "")
	_ = joiner.Close(websocket.StatusNormalClosure, "")
	time.Sleep(100 * time.Millisecond)
	conn := mustDialV2(t, server, room)
	join(t, conn, peerproto.RoleCreator, []string{"ice-quic"})
	value := readJSON[peerproto.PeerError](t, conn)
	if value.Code != peerproto.CodeRoomExpired {
		t.Fatalf("reused room error = %+v", value)
	}
}

func TestV3PairUsesDistinctRoleTokensAndHeader(t *testing.T) {
	_, server := newTestServer(t, peerroom.Config{})
	nameplate, err := peerproto.NewNameplate()
	if err != nil {
		t.Fatalf("new nameplate: %v", err)
	}
	creator, joiner, creatorRelay, joinerRelay := pairV3(t, server, nameplate)
	relayA := mustDialRelayV3(t, server, creatorRelay)
	relayB := mustDialRelayV3(t, server, joinerRelay)
	_ = creator.Close(websocket.StatusNormalClosure, "")
	_ = joiner.Close(websocket.StatusNormalClosure, "")
	payload := []byte("v3-nameplate")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := relayA.Write(ctx, websocket.MessageBinary, payload); err != nil {
		t.Fatalf("relay write: %v", err)
	}
	if got := readBinaryN(t, relayB, len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("relay payload = %q", got)
	}
	_ = relayA.Close(websocket.StatusNormalClosure, "")
	_ = relayB.Close(websocket.StatusNormalClosure, "")
}

func TestV3RoomCannotBeReused(t *testing.T) {
	_, server := newTestServer(t, peerroom.Config{})
	nameplate, err := peerproto.NewNameplate()
	if err != nil {
		t.Fatalf("new nameplate: %v", err)
	}
	creator, joiner, _, _ := pairV3(t, server, nameplate)
	_ = creator.Close(websocket.StatusNormalClosure, "")
	_ = joiner.Close(websocket.StatusNormalClosure, "")
	time.Sleep(100 * time.Millisecond)
	conn := mustDialV3(t, server, nameplate)
	join(t, conn, peerproto.RoleCreator, []string{"ice-quic"})
	value := readJSON[peerproto.PeerError](t, conn)
	if value.Code != peerproto.CodeRoomExpired {
		t.Fatalf("reused v3 room error = %+v", value)
	}
}

func TestPeerRoomDoesNotLogNameplateOrSecret(t *testing.T) {
	var logs bytes.Buffer
	logging.InitWith(&logs, logging.FormatText, "", "", logging.ParseFilter("debug"))
	t.Cleanup(func() {
		logging.InitWith(os.Stderr, logging.FormatText, "", "", logging.ParseFilter("info"))
	})
	code, err := peerproto.NewCodeV3()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	nameplate, secret, err := peerproto.ParseCodeV3(code)
	if err != nil {
		t.Fatalf("parse code: %v", err)
	}
	_, server := newTestServer(t, peerroom.Config{})
	creator, joiner, _, _ := pairV3(t, server, nameplate)
	_ = creator.Close(websocket.StatusNormalClosure, "")
	_ = joiner.Close(websocket.StatusNormalClosure, "")
	if strings.Contains(logs.String(), nameplate) || strings.Contains(logs.String(), secret) {
		t.Fatalf("P2P logs leaked the nameplate/secret: %q", logs.String())
	}
}
