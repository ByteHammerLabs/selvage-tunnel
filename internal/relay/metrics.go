package relay

import (
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
)

func visitor(outcome string) {
	metrics.Visitor(outcome)
}

// visitorFinished 记一次结束的公共连接，对齐上游 metrics::visitor_finished。
func visitorFinished(duration time.Duration, bytesIn uint64, bytesOut uint64) {
	metrics.VisitorFinished(duration, bytesIn, bytesOut)
}

// RejectedOutcome 返回 service.route 拒掉一条连接时用的结果名，对齐上游 metrics::rejected_outcome。
func RejectedOutcome(tunnelExists bool, outcome string) string {
	return metrics.RejectedOutcome(tunnelExists, outcome)
}
