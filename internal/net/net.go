// 每个对外、内部与出站连接都必须结束，即使对端既不发 FIN 也不发 RST（NAT 超时、移动端、
// 崩溃的机器），或只做了半关闭。
//
//   - 每个 socket 开 TCP keepalive，让内核发现死掉的对端；
//   - 承载连接有空闲超时（两个方向都没流量），任一方向结束后换成更短的半关闭超时；
//   - 文件描述符软限提高到硬限，accept 循环在耗尽时退避。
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

// 套接字参数，对齐上游 KEEPALIVE_* / COPY_BUFFER / LISTEN_BACKLOG 与内联常量。
const (
	// KeepaliveTime 是首次 keepalive 探测前的静默时长（上游 KEEPALIVE_TIME）。
	KeepaliveTime = 60 * time.Second
	// KeepaliveInterval 是两次探测的间隔（上游 KEEPALIVE_INTERVAL）。
	KeepaliveInterval = 15 * time.Second
	// KeepaliveRetries 是放弃前的最多探测次数（上游 KEEPALIVE_RETRIES）。
	KeepaliveRetries = 4
	// CopyBuffer 是单向拷贝缓冲区大小（上游 COPY_BUFFER）。
	CopyBuffer = 32 * 1024
	// ListenBacklog 是上游要求的监听队列深度；Go 的 net.Listen 不暴露该参数（D64）。
	ListenBacklog = 16 * 1024
	// fdHardLimit 是上游 FD_LIMIT：允许把硬限提高到 65,536。
	fdHardLimit uint64 = 65_536
	// AcceptLogInterval 是 accept 失败日志的节流间隔（上游内联 10s）。
	AcceptLogInterval = 10 * time.Second
	// AcceptPauseExhausted 是描述符耗尽（EMFILE / ENFILE）后的退避时长。
	AcceptPauseExhausted = 500 * time.Millisecond
	// AcceptPauseOther 是其它 accept 失败后的退避时长。
	AcceptPauseOther = 50 * time.Millisecond
)

// ErrIdle 对应上游 `io::ErrorKind::TimedOut`（D65）。
var ErrIdle = errors.New("connection idle")

// Tune 对齐上游 tune：keepalive 加上关闭 Nagle（小写入不再等对端的延迟 ACK）。
func Tune(conn *stdnet.TCPConn) {
	Keepalive(conn)
	_ = conn.SetNoDelay(true)
}

// Keepalive 对齐上游 keepalive：idle / interval / retries 三个参数，失败静默。
func Keepalive(conn *stdnet.TCPConn) {
	_ = conn.SetKeepAlive(true)
	_ = conn.SetKeepAlivePeriod(KeepaliveTime)
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	tuneKeepalive(raw, KeepaliveTime, KeepaliveInterval, KeepaliveRetries)
}

// Timeouts 对齐上游 Timeouts：承载连接允许的静默时长。
type Timeouts struct {
	// Idle 是两方向都没流量时的上限（WebSocket、keep-alive 等空闲但合法的连接）。
	Idle time.Duration
	// HalfClose 是任一方向结束后另一方向必须动起来的上限。
	HalfClose time.Duration
}

// DefaultTimeouts 对齐上游 `Timeouts::default()`：15 分钟空闲、60 秒半关闭。
func DefaultTimeouts() Timeouts {
	return Timeouts{Idle: 15 * time.Minute, HalfClose: time.Minute}
}

// Activity 对齐上游 Activity：两个方向共享的「最后一次活动」。
type Activity struct {
	start      time.Time
	last       atomic.Uint64
	halfClosed atomic.Bool
}

// NewActivity 对齐上游 `Activity::default()`（D69）。
func NewActivity() *Activity {
	return &Activity{start: time.Now()}
}

// Touch 记录一次活动，对齐上游 touch 的 `fetch_max`（单调不减）。
func (activity *Activity) Touch() {
	elapsed := uint64(time.Since(activity.start).Milliseconds())
	for {
		previous := activity.last.Load()
		if elapsed <= previous || activity.last.CompareAndSwap(previous, elapsed) {
			return
		}
	}
}

// HalfClose 标记一个方向已结束，对齐上游 half_close。
func (activity *Activity) HalfClose() {
	activity.Touch()
	activity.halfClosed.Store(true)
}

// Expired 在连接静默超过允许时长后返回，对齐上游 `Activity::expired`。
// 每次最多睡 HalfClose，因此半关闭能立刻把等待缩短。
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

// Splice 对齐上游 splice：双向拷贝直到两边都结束；FIN 作为半关闭转发；
// 任一方向出错或静默超时则返回错误（超时返回 ErrIdle）。超时/出错路径由本函数关闭两侧
// （上游由调用方 reset，D66）。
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

// closeWriter 是半关闭能力（*net.TCPConn 的 CloseWrite）。
type closeWriter interface {
	CloseWrite() error
}

// copyDirection 对齐上游 copy：读到 EOF 则标记半关闭并把 FIN 传给对端。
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

// OpenFDs 对齐上游 open_fds：本进程打开的描述符数（Linux），其它平台返回 false。
func OpenFDs() (int, bool) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0, false
	}
	return len(entries), true
}

// MemoryLimit 对齐上游 memory_limit：机器内存与 cgroup 限制取小（Linux），其它平台 false。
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

// FDLimit 是 raise_fd_limit 的可观测结果（上游用 info! 记录，D67）。
type FDLimit struct {
	Previous uint64
	Soft     uint64
	Hard     uint64
}

// RaiseFDLimit 对齐上游 raise_fd_limit：把软限提高到硬限，并在允许时把硬限提高到 65,536。
func RaiseFDLimit() (FDLimit, error) {
	return raiseFDLimit()
}

// fdHardTarget 对齐上游 fd_hard_target：请求 65,536，但不超过内核 fs.nr_open，也不降低当前硬限。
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

// AcceptFailure 是一次被记录的 accept 失败（上游 warn! 的字段）。
type AcceptFailure struct {
	What       string
	Error      error
	ErrorClass string
	Suppressed uint64
}

// AcceptErrors 对齐上游 AcceptErrors：accept 失败后退避，日志按 10s 节流并统计被抑制的次数。
// Report / Log 是注入钩子（对应上游 metrics::accept_error 与 warn!，D68）。
type AcceptErrors struct {
	What       string
	Report     func(error)
	Log        func(AcceptFailure)
	loggedAt   time.Time
	suppressed uint64
}

// NewAcceptErrors 对齐上游 AcceptErrors::new。
func NewAcceptErrors(what string) *AcceptErrors {
	return &AcceptErrors{What: what}
}

// Failed 对齐上游 AcceptErrors::failed：计数、节流日志、退避（可被 ctx 打断）。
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
