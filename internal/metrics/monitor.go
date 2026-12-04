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

// Logger is the structured logging hook; nil means no-op.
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

// JobCounter is the storage capability `RunMonitor` needs.
type JobCounter interface {
	JobCounts(ctx context.Context, since uint64) (pending uint64, failed uint64, err error)
}

// HeaderReadTimeout is the metrics server's header read timeout (10s).
const HeaderReadTimeout = 10 * time.Second

// respond serves only `GET /metrics`; everything else is 404.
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

// Serve serves `GET /metrics` on the listener until it fails.
// It has no authentication: it binds a port no public service exposes, reachable only by the Fly scraper and the private network.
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

// Bind returns nil when `METRICS_LISTEN` is empty or `off`.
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

// fdLevel maps descriptor usage to 0 below half, 1 from half, and 2 from 80%.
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

// MonitorInterval is the monitor loop tick interval.
const MonitorInterval = 15 * time.Second

// MonitorRepeat is how often a continuing warning repeats.
const MonitorRepeat = 10 * time.Minute

// TrimInterval is how often the heap is returned to the OS.
const TrimInterval = time.Minute

// JobsInterval is how often certificate job counts are refreshed.
const JobsInterval = time.Minute

// RunMonitor warns when descriptors cross half and 80% (repeating every ten minutes while they stay high),
// refreshes certificate job counts every minute, and returns heap memory. It returns when ctx ends.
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
		// The first tick arrives immediately, so run one round before waiting.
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

// levelText maps a level to the percentage reported in logs.
func levelText(level uint8) string {
	if level == 2 {
		return "80"
	}
	return "50"
}
