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
	signaler, err := dialSignaler(ctx, apiClient, "room", "code", true, []string{"ice-quic"}, p2p.VersionV2)
	if err != nil {
		t.Fatalf("dialSignaler: %v", err)
	}
	signaler.Close()
}
