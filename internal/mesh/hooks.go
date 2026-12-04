package mesh

import (
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
)

var Logger func(level string, message string, fields map[string]any)

func meshLink(direction string) {
	metrics.MeshLink(direction)
}

func setMeshTable(machine string, bridges *int) {
	metrics.SetMeshTable(machine, bridges)
}

func meshSnapshot(bridges int, delay time.Duration) {
	metrics.MeshSnapshot(bridges, delay)
}

func meshPropagation(kind string, delay time.Duration) {
	metrics.MeshPropagation(kind, delay)
}

func setMeshPeers(up int, connecting int, unreachable int) {
	metrics.SetMeshPeers([]metrics.PeerCount{
		{State: "up", Count: up},
		{State: "connecting", Count: connecting},
		{State: "unreachable", Count: unreachable},
	})
}

func logDebug(message string, fields map[string]any) {
	if Logger != nil {
		Logger("debug", message, fields)
	}
}

func logInfo(message string, fields map[string]any) {
	if Logger != nil {
		Logger("info", message, fields)
	}
}

func logWarn(message string, fields map[string]any) {
	if Logger != nil {
		Logger("warn", message, fields)
	}
}
