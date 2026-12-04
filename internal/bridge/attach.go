package bridge

import (
	"context"
	"log/slog"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

func countAttach(outcome string) {
	metrics.BridgeAttach(outcome)
}

// attach handles the first control message. It reports whether attachment succeeded
// and, on success, returns the follow-up bookkeeping task.
func attach(ctx context.Context, svc *service.Service, id string, bridge *service.Bridge, control map[string]any) (bool, <-chan struct{}) {
	if kind, _ := control["type"].(string); kind != "attach" {
		bridge.Close(1008, "attach required")
		return false, nil
	}
	token, ok := control["token"].(string)
	if !ok {
		bridge.Close(1008, "attach required")
		return false, nil
	}
	routes := []string{"@"}
	if list, ok := control["routes"].([]any); ok {
		if len(list) > MaxRoutes {
			countAttach("too_many_routes")
			send(bridge, ServerControl{Kind: ControlAttachError, Code: "too_many_routes"}.ControlMessage())
			bridge.Close(1008, "too many routes")
			return false, nil
		}
		routes = make([]string, 0, len(list))
		seen := make(map[string]struct{}, len(list))
		for _, entry := range list {
			route, ok := entry.(string)
			if !ok {
				continue
			}
			if _, duplicate := seen[route]; duplicate {
				continue
			}
			seen[route] = struct{}{}
			routes = append(routes, route)
		}
	}
	var maxConns *uint64
	if client, ok := control["client"].(map[string]any); ok {
		if value, ok := asUint64(client["max_conns"]); ok {
			maxConns = &value
		}
	}
	result, err := svc.Attach(ctx, id, bridge, token, routes, maxConns)
	if err != nil {
		countAttach("error")
		slog.Default().Warn("bridge attach failed", "tunnel", id, "error", err)
		bridge.Close(1011, "internal error")
		return false, nil
	}
	if result.Kind != service.AttachAttached {
		countAttach(result.Code)
		send(bridge, ServerControl{Kind: ControlAttachError, Code: result.Code}.ControlMessage())
		bridge.Close(1008, result.Reason)
		return false, nil
	}
	countAttach("ok")
	send(bridge, ServerControl{
		Kind:          ControlAttached,
		Session:       result.Session,
		Routes:        result.Routes,
		HeartbeatMS:   protocol.HeartbeatMS,
		IdleTimeoutMS: protocol.IdleTimeoutMS,
	}.ControlMessage())
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.AfterAttach(ctx, id, bridge, result.Followup)
	}()
	return true, done
}
