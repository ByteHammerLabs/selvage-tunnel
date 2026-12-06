package peer

import (
	"context"
	"encoding/json"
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
	signaler, err := dialSignaler(ctx, apiClient, "room", "code", true, []string{"ice-quic"}, p2p.VersionV2, false)
	if err != nil {
		t.Fatalf("dialSignaler: %v", err)
	}
	signaler.Close()
}

func TestSignalerPrivateModeNegotiation(t *testing.T) {
	cases := []struct {
		name        string
		serverFlag  bool
		wantPrivate bool
		wantError   bool
	}{
		{name: "accepted", serverFlag: true, wantPrivate: true},
		{name: "old server", serverFlag: false, wantError: true},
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
					Type:       peerproto.TypeJoined,
					Peer:       "peer",
					Role:       peerproto.RoleCreator,
					Transports: []string{},
					Private:    testCase.serverFlag,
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
			signaler, err := dialSignaler(ctx, apiClient, "room", "code", true, nil, p2p.VersionV2, true)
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
