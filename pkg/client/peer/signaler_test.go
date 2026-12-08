package peer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/p2p"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

func TestSignalerReads64KiBMessage(t *testing.T) {
	brand := protocol.DefaultBrand()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		conn, err := websocket.Accept(writer, request, &websocket.AcceptOptions{
			Subprotocols: []string{brand.Protocol.P2PSubprotocolV2},
		})
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		ctx, cancel := context.WithTimeout(request.Context(), 5*time.Second)
		defer cancel()
		if _, _, err := conn.Read(ctx); err != nil {
			return
		}
		joined, err := json.Marshal(map[string]any{
			"type":       "joined",
			"peer":       "peer",
			"role":       "creator",
			"transports": []string{"ice-quic"},
			"pad":        strings.Repeat("x", 40*1024),
		})
		if err != nil {
			return
		}
		if err := conn.Write(ctx, websocket.MessageText, joined); err != nil {
			return
		}
		relay, _ := json.Marshal(map[string]any{
			"type":     "relay",
			"endpoint": "/api/peer/room/relay",
			"token":    "token",
		})
		_ = conn.Write(ctx, websocket.MessageText, relay)
		_, _, _ = conn.Read(ctx)
	}))
	t.Cleanup(server.Close)
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	apiClient := client.NewClient(client.ClientOptions{
		API:     base,
		Storage: client.NewStorage(t.TempDir()),
		Brand:   &brand,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	signaler, err := dialSignaler(ctx, apiClient, "room", "code", true, []string{"ice-quic"}, p2p.VersionV2, false, nil)
	if err != nil {
		t.Fatalf("dialSignaler: %v", err)
	}
	signaler.Close()
}

func TestSignalerPrivateModeNegotiation(t *testing.T) {
	cases := []struct {
		name          string
		serverFlag    bool
		serverVersion int
		wantPrivate   bool
		wantError     bool
	}{
		{name: "accepted", serverFlag: true, serverVersion: peerproto.PrivateCellV2, wantPrivate: true},
		{name: "old server", serverFlag: false, wantError: true},
		{name: "v1 private", serverFlag: true, wantError: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			brand := protocol.DefaultBrand()
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				conn, err := websocket.Accept(writer, request, &websocket.AcceptOptions{
					Subprotocols: []string{brand.Protocol.P2PSubprotocolV2},
				})
				if err != nil {
					return
				}
				defer func() { _ = conn.CloseNow() }()
				ctx, cancel := context.WithTimeout(request.Context(), 5*time.Second)
				defer cancel()
				_, data, err := conn.Read(ctx)
				if err != nil {
					return
				}
				var join peerproto.Join
				if err := json.Unmarshal(data, &join); err != nil || !join.Private {
					return
				}
				joined, _ := json.Marshal(peerproto.Joined{
					Type:           peerproto.TypeJoined,
					Peer:           "peer",
					Role:           peerproto.RoleCreator,
					Transports:     []string{},
					Private:        testCase.serverFlag,
					PrivateVersion: testCase.serverVersion,
				})
				relay, _ := json.Marshal(peerproto.Relay{Type: peerproto.TypeRelay, Endpoint: "/api/peer/room/relay", Token: "token"})
				if err := conn.Write(ctx, websocket.MessageText, joined); err != nil {
					return
				}
				_ = conn.Write(ctx, websocket.MessageText, relay)
				_, _, _ = conn.Read(ctx)
			}))
			t.Cleanup(server.Close)
			base, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			apiClient := client.NewClient(client.ClientOptions{
				API:     base,
				Storage: client.NewStorage(t.TempDir()),
				Brand:   &brand,
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			signaler, err := dialSignaler(ctx, apiClient, "room", "code", true, nil, p2p.VersionV2, true, nil)
			if testCase.wantError {
				if err == nil {
					signaler.Close()
					t.Fatal("private mode silently downgraded")
				}
				if !strings.Contains(err.Error(), "private mode") {
					t.Fatalf("error = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("dialSignaler: %v", err)
			}
			defer signaler.Close()
			if !signaler.private {
				t.Fatal("signaler did not record private mode")
			}
		})
	}
}

func TestRelayPoolTarget(t *testing.T) {
	base, err := url.Parse("https://api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		value   string
		want    string
		wantErr bool
	}{
		{name: "relative prefix", value: "/mirror", want: "wss://api.example.com/mirror/api/peer/x/relay"},
		{name: "absolute prefix", value: "https://relay.example.com/edge", want: "wss://relay.example.com/edge/api/peer/x/relay"},
		{name: "wss origin", value: "wss://relay.example.com", want: "wss://relay.example.com/api/peer/x/relay"},
		{name: "loopback ws", value: "ws://127.0.0.1:8080", want: "ws://127.0.0.1:8080/api/peer/x/relay"},
		{name: "loopback http", value: "http://localhost:8080", want: "ws://localhost:8080/api/peer/x/relay"},
		{name: "remote ws", value: "ws://relay.example.com", wantErr: true},
		{name: "remote http", value: "http://relay.example.com", wantErr: true},
		{name: "bad scheme", value: "ftp://relay.example.com", wantErr: true},
		{name: "no host", value: "wss://", wantErr: true},
		{name: "userinfo only", value: "wss://@", wantErr: true},
		{name: "userinfo", value: "wss://user:secret@relay.example.com", wantErr: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := relayPoolTarget(base, testCase.value, "/api/peer/x/relay")
			if testCase.wantErr {
				if err == nil {
					t.Fatalf("target = %q, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("relayPoolTarget: %v", err)
			}
			if got != testCase.want {
				t.Fatalf("target = %q, want %q", got, testCase.want)
			}
		})
	}
}

func TestRelayPoolTargetsDeduplicates(t *testing.T) {
	base, err := url.Parse("https://api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	targets, configErrs := relayPoolTargets(base, "/api/peer/x/relay", []string{
		"https://api.example.com",
		"https://api.example.com/",
		"",
		"https://relay.example.com",
	})
	if len(configErrs) != 0 {
		t.Fatalf("relayPoolTargets config errors: %v", configErrs)
	}
	want := []string{
		"wss://api.example.com/api/peer/x/relay",
		"wss://relay.example.com/api/peer/x/relay",
	}
	if len(targets) != len(want) || targets[0] != want[0] || targets[1] != want[1] {
		t.Fatalf("targets = %q, want %q", targets, want)
	}
}

func TestRelayPoolFallsBack(t *testing.T) {
	brand := protocol.DefaultBrand()
	seen := make(chan string, 1)
	relayServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer secret-token" {
			http.Error(writer, "bad token", http.StatusUnauthorized)
			return
		}
		conn, err := websocket.Accept(writer, request, &websocket.AcceptOptions{
			Subprotocols: []string{brand.Protocol.P2PRelaySubprotocolV2},
		})
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		seen <- conn.Subprotocol()
		ctx, cancel := context.WithTimeout(request.Context(), 5*time.Second)
		defer cancel()
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}))
	t.Cleanup(relayServer.Close)
	control := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(control.Close)
	base, err := url.Parse(control.URL)
	if err != nil {
		t.Fatal(err)
	}
	signaler := &signaler{
		base:          base,
		httpClient:    control.Client(),
		wire:          brand.Protocol,
		version:       p2p.VersionV2,
		relayEndpoint: "/api/peer/room/relay",
		relayToken:    "secret-token",
		relayURLs:     []string{"ftp://relay.example.com", relayServer.URL},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := signaler.dialRelay(ctx)
	if err != nil {
		t.Fatalf("dialRelay: %v", err)
	}
	defer func() { _ = conn.Close() }()
	select {
	case got := <-seen:
		if got != brand.Protocol.P2PRelaySubprotocolV2 {
			t.Fatalf("subprotocol = %q", got)
		}
	case <-ctx.Done():
		t.Fatal("relay did not receive the connection")
	}
}

func TestRelayDialersIncludesInvalidCandidates(t *testing.T) {
	control := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(control.Close)
	base, err := url.Parse(control.URL)
	if err != nil {
		t.Fatal(err)
	}
	signaler := &signaler{
		base:          base,
		httpClient:    control.Client(),
		wire:          protocol.DefaultBrand().Protocol,
		version:       p2p.VersionV2,
		relayEndpoint: "/api/peer/room/relay",
		relayToken:    "secret-token",
		relayURLs:     []string{"ftp://relay.example.com"},
	}
	dialers := signaler.relayDialers()
	if len(dialers) < 2 {
		t.Fatalf("dialers = %d, want primary + invalid candidate", len(dialers))
	}
	var failures []error
	for _, dial := range dialers {
		if _, err := dial(context.Background()); err != nil {
			failures = append(failures, err)
		}
	}
	joined := errors.Join(failures...)
	if joined == nil || !strings.Contains(joined.Error(), "unsupported relay URL scheme") {
		t.Fatalf("joined error = %v, want unsupported relay URL scheme", joined)
	}
}

func TestRelayPoolAllFailWithoutToken(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Error(writer, "no relay", http.StatusServiceUnavailable)
	}))
	t.Cleanup(bad.Close)
	control := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(control.Close)
	base, err := url.Parse(control.URL)
	if err != nil {
		t.Fatal(err)
	}
	signaler := &signaler{
		base:          base,
		httpClient:    control.Client(),
		wire:          protocol.DefaultBrand().Protocol,
		version:       p2p.VersionV2,
		relayEndpoint: "/api/peer/room/relay",
		relayToken:    "secret-token",
		relayURLs:     []string{bad.URL},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = signaler.dialRelay(ctx)
	if err == nil {
		t.Fatal("all relay candidates failed but dialRelay succeeded")
	}
	if strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("error leaked the token: %v", err)
	}
	if !strings.Contains(err.Error(), "relay candidate 2") {
		t.Fatalf("error = %v, want the fallback candidate", err)
	}
}

func TestRelayPoolTargetsKeepsAPIBasePath(t *testing.T) {
	base, err := url.Parse("https://api.example.com/prefix")
	if err != nil {
		t.Fatal(err)
	}
	targets, configErrs := relayPoolTargets(base, "/api/peer/x/relay", []string{"https://relay.example.com/edge"})
	if len(configErrs) != 0 {
		t.Fatalf("config errors: %v", configErrs)
	}
	want := []string{
		"wss://api.example.com/prefix/api/peer/x/relay",
		"wss://relay.example.com/edge/api/peer/x/relay",
	}
	if len(targets) != len(want) || targets[0] != want[0] || targets[1] != want[1] {
		t.Fatalf("targets = %q, want %q", targets, want)
	}
}

func TestPeerSignalingUsesAPIBasePath(t *testing.T) {
	brand := protocol.DefaultBrand()
	pathSeen := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		pathSeen <- request.URL.Path
		if request.URL.Path != "/prefix/api/peer/room/connect" {
			http.NotFound(writer, request)
			return
		}
		conn, err := websocket.Accept(writer, request, &websocket.AcceptOptions{
			Subprotocols: []string{brand.Protocol.P2PSubprotocolV2},
		})
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		ctx, cancel := context.WithTimeout(request.Context(), 5*time.Second)
		defer cancel()
		if _, _, err := conn.Read(ctx); err != nil {
			return
		}
		joined, _ := json.Marshal(peerproto.Joined{
			Type:       peerproto.TypeJoined,
			Peer:       "peer",
			Role:       peerproto.RoleCreator,
			Transports: []string{},
		})
		relay, _ := json.Marshal(peerproto.Relay{Type: peerproto.TypeRelay, Endpoint: "/api/peer/room/relay", Token: "token"})
		_ = conn.Write(ctx, websocket.MessageText, joined)
		_ = conn.Write(ctx, websocket.MessageText, relay)
		_, _, _ = conn.Read(ctx)
	}))
	t.Cleanup(server.Close)
	base, err := url.Parse(server.URL + "/prefix")
	if err != nil {
		t.Fatal(err)
	}
	apiClient := client.NewClient(client.ClientOptions{
		API:     base,
		Storage: client.NewStorage(t.TempDir()),
		Brand:   &brand,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	signaler, err := dialSignaler(ctx, apiClient, "room", "code", true, nil, p2p.VersionV2, false, nil)
	if err != nil {
		t.Fatalf("dialSignaler: %v", err)
	}
	signaler.Close()
	select {
	case path := <-pathSeen:
		if path != "/prefix/api/peer/room/connect" {
			t.Fatalf("signaling path = %q", path)
		}
	default:
		t.Fatal("signaling server was not reached")
	}
}

func TestRelayPoolDoesNotLeakURL(t *testing.T) {
	control := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(control.Close)
	base, err := url.Parse(control.URL)
	if err != nil {
		t.Fatal(err)
	}
	signaler := &signaler{
		base:          base,
		httpClient:    control.Client(),
		wire:          protocol.DefaultBrand().Protocol,
		version:       p2p.VersionV2,
		relayEndpoint: "/api/peer/room/relay",
		relayToken:    "secret-token",
		relayURLs:     []string{"wss://user:super-secret@relay.example.com/%zz"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = signaler.dialRelay(ctx)
	if err == nil {
		t.Fatal("malformed relay URL was accepted")
	}
	for _, secret := range []string{"super-secret", "user:"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaks %q: %v", secret, err)
		}
	}
}
