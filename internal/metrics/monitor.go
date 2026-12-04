package metrics

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	selvagenet "github.com/ByteHammerLabs/selvage-tunnel/internal/net"
)

// Logger 是结构化日志钩子，nil 时为空操作，对齐上游 tracing（由 main 接线）。
var Logger func(level string, message string, fields map[string]any)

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

// JobCounter 是 `RunMonitor` 需要的存储能力，对齐上游 `run_monitor(store, clock)` 的 `store.job_counts`。
type JobCounter interface {
	JobCounts(ctx context.Context, since uint64) (pending uint64, failed uint64, err error)
}

// HeaderReadTimeout 对齐上游 `header_read_timeout`（10s）。
const HeaderReadTimeout = 10 * time.Second

// respond 对齐上游 `respond`：只服务 `GET /metrics`，其余一律 404。
func respond(sampler Sampler, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/metrics" {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "not found\n")
		return
	}
	w.Header().Set("Content-Type", Content)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, Render(sampler()))
}

// Serve 对齐上游 `serve`：在 listener 上服务 `GET /metrics`，直到 listener 失败。
// 无认证：它绑定的是任何 `[[services]]` 都不暴露的端口，只有 Fly 的 scraper 与私有网络能到达。
func Serve(listener net.Listener, sampler Sampler) {
	acceptErrors := selvagenet.NewAcceptErrors("metrics accept failed")
	acceptErrors.Report = AcceptError
	acceptErrors.Log = func(failure selvagenet.AcceptFailure) {
		logWarn("accept failed", map[string]any{
			"what":        failure.What,
			"error":       failure.Error.Error(),
			"error_class": failure.ErrorClass,
			"suppressed":  failure.Suppressed,
		})
	}
	server := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { respond(sampler, w, r) }),
		ReadHeaderTimeout: HeaderReadTimeout,
	}
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logDebug("metrics listener failed", map[string]any{"error": err.Error()})
	}
}

// Bind 对齐上游 `bind`：`METRICS_LISTEN` 为空或 `off` 时返回 `nil`。
func Bind(address string) (net.Listener, error) {
	if address == "" || address == "off" {
		return nil, nil
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	logInfo("serving metrics at /metrics", map[string]any{"address": address})
	return listener, nil
}

// fdLevel 对齐上游 `fd_level`：低于一半为 0，一半起为 1，80% 起为 2。
func fdLevel(open uint64, limit uint64) uint8 {
	if limit == 0 {
		return 0
	}
	switch percent := open * 100 / limit; {
	case percent >= 80:
		return 2
	case percent >= 50:
		return 1
	}
	return 0
}

// MonitorInterval 是监控循环的 tick 间隔，对齐上游 `tokio::time::interval(15s)`。
const MonitorInterval = 15 * time.Second

// MonitorRepeat 是同一档位告警的重复间隔，对齐上游 `REPEAT`。
const MonitorRepeat = 10 * time.Minute

// TrimInterval 是堆归还的间隔，对齐上游 `TRIM_INTERVAL`。
const TrimInterval = time.Minute

// JobsInterval 是证书 job 计数的刷新间隔。
const JobsInterval = time.Minute

// RunMonitor 对齐上游 `run_monitor`：描述符越过一半与 80% 时告警（停留时每十分钟重复一次），
// 每分钟刷新证书 job 计数并归还堆内存。ctx 结束时返回。
func RunMonitor(ctx context.Context, store JobCounter, clk clock.Clock) {
	ticker := time.NewTicker(MonitorInterval)
	defer ticker.Stop()
	var (
		level     uint8
		warnedAt  time.Time
		jobsAt    time.Time
		trimmedAt time.Time
	)
	for {
		// 上游 `tokio::time::interval` 的首个 tick 立即就绪，故先跑一轮再等 tick。
		if open, ok := selvagenet.OpenFDs(); ok {
			if limit, ok := fdLimit(); ok {
				openCount := uint64(open)
				current := fdLevel(openCount, limit)
				repeat := warnedAt.IsZero() || time.Since(warnedAt) >= MonitorRepeat
				if current > level || (current > 0 && repeat) {
					divisor := limit
					if divisor == 0 {
						divisor = 1
					}
					logWarn("open file descriptors are at "+levelText(current)+"% of the limit", map[string]any{
						"fds":     openCount,
						"limit":   limit,
						"percent": openCount * 100 / divisor,
						"tasks":   runtime.NumGoroutine(),
					})
					warnedAt = time.Now()
				} else if current < level {
					logInfo("open file descriptors are back down", map[string]any{
						"fds":   openCount,
						"limit": limit,
					})
				}
				level = current
			}
		}
		if trimmedAt.IsZero() || time.Since(trimmedAt) >= TrimInterval {
			trimmedAt = time.Now()
			trimHeap()
		}
		if jobsAt.IsZero() || time.Since(jobsAt) >= JobsInterval {
			jobsAt = time.Now()
			since := clk.NowMS()
			if since > clock.DayMS {
				since -= clock.DayMS
			} else {
				since = 0
			}
			pending, failed, err := store.JobCounts(ctx, since)
			if err != nil {
				logDebug("counting certificate jobs failed", map[string]any{"error": err.Error()})
			} else {
				SetCertificateJobs(pending, failed)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// levelText 把档位映射成日志里报的百分比，对齐上游 `if current == 2 { 80 } else { 50 }`。
func levelText(level uint8) string {
	if level == 2 {
		return "80"
	}
	return "50"
}
