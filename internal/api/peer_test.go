package api

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

type fakePeerHandler struct {
	connects    int
	relays      int
	valid       bool
	wantVersion peerproto.Version
	wantToken   string
	seenVersion peerproto.Version
	seenToken   string
}

func (f *fakePeerHandler) Connect(context.Context, peerproto.Version, string, net.Conn) {
	f.connects++
}
func (f *fakePeerHandler) Relay(context.Context, peerproto.Version, string, string, net.Conn) {
	f.relays++
}
func (f *fakePeerHandler) ValidRelay(version peerproto.Version, _ string, token string) bool {
	f.seenVersion = version
	f.seenToken = token
	if f.wantVersion != "" && version != f.wantVersion {
		return false
	}
	if f.wantToken != "" && token != f.wantToken {
		return false
	}
	return f.valid
}

func peerTestServer(t *testing.T, handler PeerHandler) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(&App{Peer: handler, PeerAllowV1: true})
	t.Cleanup(server.Close)
	return server
}

func peerTestRequest(t *testing.T, method, target string, headers map[string]string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	return response
}

func TestPeerNilHandler(t *testing.T) {
	server := peerTestServer(t, nil)
	code, _ := peerproto.NewCode()
	response := peerTestRequest(t, http.MethodGet, server.URL+"/api/peer/"+code+"/connect", nil)
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", response.StatusCode)
	}
	body, _ := io.ReadAll(response.Body)
	if !strings.Contains(string(body), "ServiceUnavailableError") {
		t.Fatalf("body = %s", body)
	}
}

func TestPeerInvalidCode(t *testing.T) {
	server := peerTestServer(t, &fakePeerHandler{})
	response := peerTestRequest(t, http.MethodGet, server.URL+"/api/peer/not-a-code/connect", nil)
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d", response.StatusCode)
	}
}

func TestPeerConnectRequiresUpgrade(t *testing.T) {
	server := peerTestServer(t, &fakePeerHandler{})
	code, _ := peerproto.NewCode()
	response := peerTestRequest(t, http.MethodGet, server.URL+"/api/peer/"+code+"/connect", nil)
	if response.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("status = %d", response.StatusCode)
	}
}

func TestPeerConnectSubprotocolAndKey(t *testing.T) {
	server := peerTestServer(t, &fakePeerHandler{})
	code, _ := peerproto.NewCode()
	target := server.URL + "/api/peer/" + code + "/connect"
	wrong := map[string]string{
		"Upgrade":                "websocket",
		"Connection":             "Upgrade",
		"Sec-WebSocket-Protocol": "wrong-subprotocol",
		"Sec-WebSocket-Key":      "dGhlIHNhbXBsZSBub25jZQ==",
	}
	if response := peerTestRequest(t, http.MethodGet, target, wrong); response.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("wrong subprotocol status = %d", response.StatusCode)
	}
	missingKey := map[string]string{
		"Upgrade":                "websocket",
		"Connection":             "Upgrade",
		"Sec-WebSocket-Protocol": protocol.DefaultBrand().Protocol.P2PSubprotocol,
	}
	if response := peerTestRequest(t, http.MethodGet, target, missingKey); response.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing key status = %d", response.StatusCode)
	}
	// A valid upgrade would hijack the connection; this test only checks the
	// pre-upgrade error contract and leaves the real handshake to peerroom.
}

func TestPeerRelayRejectsInvalidToken(t *testing.T) {
	server := peerTestServer(t, &fakePeerHandler{valid: false})
	code, _ := peerproto.NewCode()
	response := peerTestRequest(t, http.MethodGet, server.URL+"/api/peer/"+code+"/relay?token=nope", nil)
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d", response.StatusCode)
	}
}

func TestPeerRelayRequiresSubprotocol(t *testing.T) {
	server := peerTestServer(t, &fakePeerHandler{valid: true})
	code, _ := peerproto.NewCode()
	target := server.URL + "/api/peer/" + code + "/relay?token=ok"
	headers := map[string]string{
		"Upgrade":                "websocket",
		"Connection":             "Upgrade",
		"Sec-WebSocket-Protocol": protocol.DefaultBrand().Protocol.P2PSubprotocol,
		"Sec-WebSocket-Key":      "dGhlIHNhbXBsZSBub25jZQ==",
	}
	if response := peerTestRequest(t, http.MethodGet, target, headers); response.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("status = %d", response.StatusCode)
	}
}

func TestPeerConnectV2Subprotocol(t *testing.T) {
	server := peerTestServer(t, &fakePeerHandler{})
	code, _ := peerproto.NewCode()
	target := server.URL + "/api/peer/" + code + "/connect"
	headers := map[string]string{
		"Upgrade":                "websocket",
		"Connection":             "Upgrade",
		"Sec-WebSocket-Protocol": protocol.DefaultBrand().Protocol.P2PSubprotocolV2,
	}
	if response := peerTestRequest(t, http.MethodGet, target, headers); response.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing key status = %d", response.StatusCode)
	}
}

func TestPeerRelayV2UsesAuthorization(t *testing.T) {
	handler := &fakePeerHandler{
		valid:       true,
		wantVersion: peerproto.VersionV2,
		wantToken:   "ok",
	}
	server := peerTestServer(t, handler)
	code, _ := peerproto.NewCode()
	target := server.URL + "/api/peer/" + code + "/relay"
	headers := map[string]string{
		"Upgrade":                "websocket",
		"Connection":             "Upgrade",
		"Sec-WebSocket-Protocol": protocol.DefaultBrand().Protocol.P2PRelaySubprotocolV2,
		"Authorization":          "Bearer ok",
	}
	if response := peerTestRequest(t, http.MethodGet, target, headers); response.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing key status = %d", response.StatusCode)
	}
	if handler.seenVersion != peerproto.VersionV2 || handler.seenToken != "ok" {
		t.Fatalf("seen version/token = %q/%q", handler.seenVersion, handler.seenToken)
	}
}

func TestPeerRelayV2RejectsQueryToken(t *testing.T) {
	handler := &fakePeerHandler{
		valid:       true,
		wantVersion: peerproto.VersionV2,
		wantToken:   "ok",
	}
	server := peerTestServer(t, handler)
	code, _ := peerproto.NewCode()
	target := server.URL + "/api/peer/" + code + "/relay?token=ok"
	headers := map[string]string{
		"Upgrade":                "websocket",
		"Connection":             "Upgrade",
		"Sec-WebSocket-Protocol": protocol.DefaultBrand().Protocol.P2PRelaySubprotocolV2,
	}
	if response := peerTestRequest(t, http.MethodGet, target, headers); response.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d", response.StatusCode)
	}
	if handler.seenToken != "" {
		t.Fatalf("v2 relay used the query token %q", handler.seenToken)
	}
}

func TestPeerV1DisabledByDefault(t *testing.T) {
	handler := &fakePeerHandler{}
	server := httptest.NewServer(&App{Peer: handler})
	t.Cleanup(server.Close)
	code, _ := peerproto.NewCode()
	target := server.URL + "/api/peer/" + code + "/connect"
	headers := map[string]string{
		"Upgrade":                "websocket",
		"Connection":             "Upgrade",
		"Sec-WebSocket-Protocol": protocol.DefaultBrand().Protocol.P2PSubprotocol,
	}
	if response := peerTestRequest(t, http.MethodGet, target, headers); response.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("v1 status = %d, want %d", response.StatusCode, http.StatusUpgradeRequired)
	}
}

func TestPeerConnectV3Subprotocol(t *testing.T) {
	server := peerTestServer(t, &fakePeerHandler{})
	nameplate, _ := peerproto.NewNameplate()
	target := server.URL + "/api/peer/" + nameplate + "/connect"
	headers := map[string]string{
		"Upgrade":                "websocket",
		"Connection":             "Upgrade",
		"Sec-WebSocket-Protocol": protocol.DefaultBrand().Protocol.P2PSubprotocolV3,
	}
	if response := peerTestRequest(t, http.MethodGet, target, headers); response.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing key status = %d", response.StatusCode)
	}
	code, _ := peerproto.NewCode()
	target = server.URL + "/api/peer/" + code + "/connect"
	if response := peerTestRequest(t, http.MethodGet, target, headers); response.StatusCode != http.StatusNotFound {
		t.Fatalf("v2 code on v3 status = %d", response.StatusCode)
	}
}

func TestPeerRelayV3UsesAuthorization(t *testing.T) {
	handler := &fakePeerHandler{
		valid:       true,
		wantVersion: peerproto.VersionV3,
		wantToken:   "ok",
	}
	server := peerTestServer(t, handler)
	nameplate, _ := peerproto.NewNameplate()
	target := server.URL + "/api/peer/" + nameplate + "/relay"
	headers := map[string]string{
		"Upgrade":                "websocket",
		"Connection":             "Upgrade",
		"Sec-WebSocket-Protocol": protocol.DefaultBrand().Protocol.P2PRelaySubprotocolV3,
		"Authorization":          "Bearer ok",
	}
	if response := peerTestRequest(t, http.MethodGet, target, headers); response.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing key status = %d", response.StatusCode)
	}
	if handler.seenVersion != peerproto.VersionV3 || handler.seenToken != "ok" {
		t.Fatalf("seen version/token = %q/%q", handler.seenVersion, handler.seenToken)
	}
}
