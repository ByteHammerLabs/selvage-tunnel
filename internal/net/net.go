// Package net manages connection lifetimes. Every public, internal, and outbound
// connection must end even when the peer sends neither FIN nor RST (NAT timeout,
// mobile client, crashed machine) or only half-closes.
//
//   - Enable TCP keepalive on every socket so the kernel notices dead peers.
//   - Bearing connections have an idle timeout (no traffic in either direction);
//     after either direction ends, switch to a shorter half-close timeout.
//   - Raise the file-descriptor soft limit to the hard limit, and back off when the
//     accept loop runs out of descriptors.
package net

import (
	"context"
	"errors"
	"io"
	stdnet "net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Socket parameters.
const (
	// KeepaliveTime is the idle period before the first keepalive probe.
	KeepaliveTime = 60 * time.Second
	// KeepaliveInterval is the time between probes.
	KeepaliveInterval = 15 * time.Second
	// KeepaliveRetries is the maximum number of probes before giving up.
	KeepaliveRetries = 4
	// CopyBuffer is the one-way copy buffer size.
	CopyBuffer = 32 * 1024
	// ListenBacklog is the requested listen queue depth; Go's net.Listen does not
	// expose this parameter.
	ListenBacklog = 16 * 1024
	// fdHardLimit is the highest hard limit we try to set: 65,536.
	fdHardLimit uint64 = 65_536
	// AcceptLogInterval throttles accept failure logs.
	AcceptLogInterval = 10 * time.Second
	// AcceptPauseExhausted is the backoff after descriptor exhaustion (EMFILE / ENFILE).
	AcceptPauseExhausted = 500 * time.Millisecond
	// AcceptPauseOther is the backoff after any other accept failure.
	AcceptPauseOther = 50 * time.Millisecond
)

// ErrIdle reports that a connection stayed idle longer than allowed.
var ErrIdle = errors.New("connection idle")

// Tune enables keepalive and disables Nagle so small writes do not wait for delayed ACKs.
func Tune(conn *stdnet.TCPConn) {
	Keepalive(conn)
	_ = conn.SetNoDelay(true)
}

// Keepalive sets the idle, interval, and retry parameters, ignoring failures.
func Keepalive(conn *stdnet.TCPConn) {
	_ = conn.SetKeepAlive(true)
	_ = conn.SetKeepAlivePeriod(KeepaliveTime)
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	tuneKeepalive(raw, KeepaliveTime, KeepaliveInterval, KeepaliveRetries)
}

// Timeouts bounds how long a bearing connection may stay silent.
type Timeouts struct {
	// Idle is the limit when neither direction has traffic (idle but valid connections
	// such as WebSocket and keep-alive).
	Idle time.Duration
	// HalfClose is the limit for the other direction to make progress after one
	// direction ends.
	HalfClose time.Duration
}

// DefaultTimeouts returns 15 minutes idle and 60 seconds half-close.
func DefaultTimeouts() Timeouts {
	return Timeouts{Idle: 15 * time.Minute, HalfClose: time.Minute}
}

// Activity tracks the last activity shared by both directions.
type Activity struct {
	start      time.Time
	last       atomic.Uint64
	halfClosed atomic.Bool
}

// NewActivity returns an Activity starting now.
func NewActivity() *Activity {
	return &Activity{start: time.Now()}
}

// Touch records activity and never moves the timestamp backwards.
func (activity *Activity) Touch() {
	elapsed := uint64(time.Since(activity.start).Milliseconds())
	for {
		previous := activity.last.Load()
		if elapsed <= previous || activity.last.CompareAndSwap(previous, elapsed) {
			return
		}
	}
}

// HalfClose marks one direction as finished.
func (activity *Activity) HalfClose() {
	activity.Touch()
	activity.halfClosed.Store(true)
}

// Expired returns once the connection has been silent longer than allowed. Each
// wait is capped at HalfClose, so a half-close shortens the wait immediately.
func (activity *Activity) Expired(ctx context.Context, timeouts Timeouts) {
	for {
		limit := timeouts.Idle
		if activity.halfClosed.Load() {
			limit = timeouts.HalfClose
		}
		deadline := activity.start.
			Add(time.Duration(activity.last.Load()) * time.Millisecond).
			Add(limit)
		now := time.Now()
		if !now.Before(deadline) {
			return
		}
		wake := deadline
		if capped := now.Add(timeouts.HalfClose); wake.After(capped) {
			wake = capped
		}
		timer := time.NewTimer(wake.Sub(now))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// Splice copies in both directions until both sides finish. FIN is forwarded as a
// half-close. An error in either direction or a silent timeout returns an error
// (ErrIdle for timeouts). This function closes both sides on timeout or error.
func Splice(a, b io.ReadWriteCloser, timeouts Timeouts) error {
	activity := NewActivity()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := make(chan error, 2)
	go func() { results <- copyDirection(a, b, activity) }()
	go func() { results <- copyDirection(b, a, activity) }()
	expired := make(chan struct{})
	go func() {
		activity.Expired(ctx, timeouts)
		close(expired)
	}()
	remaining := 2
	for remaining > 0 {
		select {
		case err := <-results:
			if err != nil {
				_ = a.Close()
				_ = b.Close()
				return err
			}
			remaining--
		case <-expired:
			_ = a.Close()
			_ = b.Close()
			return ErrIdle
		}
	}
	return nil
}

// closeWriter is the half-close capability (*net.TCPConn.CloseWrite).
type closeWriter interface {
	CloseWrite() error
}

// copyDirection reads until EOF, marks the half-close, and forwards FIN to the peer.
func copyDirection(reader io.Reader, writer io.ReadWriteCloser, activity *Activity) error {
	buffer := make([]byte, CopyBuffer)
	for {
		count, readErr := reader.Read(buffer)
		if count > 0 {
			if _, writeErr := writer.Write(buffer[:count]); writeErr != nil {
				return writeErr
			}
			activity.Touch()
		}
		if readErr == nil {
			continue
		}
		if errors.Is(readErr, io.EOF) {
			activity.HalfClose()
			if half, ok := writer.(closeWriter); ok {
				return half.CloseWrite()
			}
			return nil
		}
		return readErr
	}
}

// OpenFDs reports the number of descriptors open in this process on Linux; other
// platforms return false.
func OpenFDs() (int, bool) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0, false
	}
	return len(entries), true
}

// MemoryLimit returns the smaller of machine memory and the cgroup limit on Linux;
// other platforms return false.
func MemoryLimit() (uint64, bool) {
	content, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, false
	}
	total := uint64(0)
	for _, line := range strings.Split(string(content), "\n") {
		value, found := strings.CutPrefix(line, "MemTotal:")
		if !found {
			continue
		}
		value = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(value), "kB"))
		kilobytes, parseErr := strconv.ParseUint(value, 10, 64)
		if parseErr != nil {
			return 0, false
		}
		total = kilobytes * 1024
		break
	}
	if total == 0 {
		return 0, false
	}
	if cgroup, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		if limit, parseErr := strconv.ParseUint(strings.TrimSpace(string(cgroup)), 10, 64); parseErr == nil && limit < total {
			total = limit
		}
	}
	return total, true
}

// FDLimit is the observable result of RaiseFDLimit.
type FDLimit struct {
	Previous uint64
	Soft     uint64
	Hard     uint64
}

// RaiseFDLimit raises the soft limit to the hard limit and, when allowed, raises the
// hard limit to 65,536.
func RaiseFDLimit() (FDLimit, error) {
	return raiseFDLimit()
}

// fdHardTarget requests 65,536 but never exceeds fs.nr_open and never lowers the
// current hard limit.
func fdHardTarget(hard uint64, nrOpen *uint64) uint64 {
	target := fdHardLimit
	if nrOpen != nil && *nrOpen < target {
		target = *nrOpen
	}
	if hard > target {
		target = hard
	}
	return target
}

// AcceptFailure is one recorded accept failure.
type AcceptFailure struct {
	What       string
	Error      error
	ErrorClass string
	Suppressed uint64
}

// AcceptErrors backs off after accept failures and throttles logs to once every 10
// seconds while counting suppressed failures. Report and Log are injection hooks.
type AcceptErrors struct {
	What       string
	Report     func(error)
	Log        func(AcceptFailure)
	loggedAt   time.Time
	suppressed uint64
}

// NewAcceptErrors returns an AcceptErrors for the given operation.
func NewAcceptErrors(what string) *AcceptErrors {
	return &AcceptErrors{What: what}
}

// Failed counts the failure, logs under the throttle, and backs off, returning early
// when ctx is done.
func (accept *AcceptErrors) Failed(ctx context.Context, err error) {
	exhausted := isExhausted(err)
	if accept.Report != nil {
		accept.Report(err)
	}
	now := time.Now()
	if accept.loggedAt.IsZero() || now.Sub(accept.loggedAt) >= AcceptLogInterval {
		errorClass := "other"
		if exhausted {
			errorClass = "emfile"
		}
		if accept.Log != nil {
			accept.Log(AcceptFailure{
				What:       accept.What,
				Error:      err,
				ErrorClass: errorClass,
				Suppressed: accept.suppressed,
			})
		}
		accept.loggedAt = now
		accept.suppressed = 0
	} else {
		accept.suppressed++
	}
	pause := AcceptPauseOther
	if exhausted {
		pause = AcceptPauseExhausted
	}
	timer := time.NewTimer(pause)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
