package mesh

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

// isTimeout reports whether a read failed because its deadline elapsed.
func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// rustDuration formats a duration compactly (`60s` rather than `1m0s`).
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
