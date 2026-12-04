//go:build unix

package metrics

import (
	"errors"
	"syscall"
)

// fdLimit returns the `RLIMIT_NOFILE` soft limit, or false when unavailable.
func fdLimit() (uint64, bool) {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		return 0, false
	}
	return uint64(limit.Cur), true
}

// exhausted reports descriptor exhaustion (`EMFILE` / `ENFILE`).
func exhausted(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
}

// refused reports `ConnectionRefused` or `HostUnreachable`.
func refused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH)
}
