package relay

import (
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
)

func visitor(outcome string) {
	metrics.Visitor(outcome)
}

// visitorFinished records a finished public connection.
func visitorFinished(duration time.Duration, bytesIn uint64, bytesOut uint64) {
	metrics.VisitorFinished(duration, bytesIn, bytesOut)
}

// RejectedOutcome returns the result name used when service.route rejects a
// connection.
func RejectedOutcome(tunnelExists bool, outcome string) string {
	return metrics.RejectedOutcome(tunnelExists, outcome)
}
