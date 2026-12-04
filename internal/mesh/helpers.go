package mesh

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

// isTimeout 判断读错误是否来自读超时，对齐上游 `tokio::time::timeout` 的 `Elapsed` 分支。
func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// rustDuration 复刻 Rust `Duration` 的 `{:?}` 形状（`60s` 而不是 `1m0s`），让错误串与上游一致。
func rustDuration(duration time.Duration) string {
	switch {
	case duration >= time.Second:
		seconds := duration / time.Second
		rest := duration % time.Second
		if rest == 0 {
			return fmt.Sprintf("%ds", seconds)
		}
		return duration.String()
	case duration >= time.Millisecond:
		return fmt.Sprintf("%dms", duration/time.Millisecond)
	case duration >= time.Microsecond:
		return fmt.Sprintf("%dµs", duration/time.Microsecond)
	}
	return fmt.Sprintf("%dns", duration)
}
