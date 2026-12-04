//go:build unix

package metrics

import (
	"errors"
	"syscall"
)

// fdLimit 对齐上游 `fd_limit`：返回 `RLIMIT_NOFILE` 的软限，取不到时返回 `false`。
func fdLimit() (uint64, bool) {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		return 0, false
	}
	return uint64(limit.Cur), true
}

// exhausted 对齐上游 `accept_error` 的描述符耗尽判定（`EMFILE` / `ENFILE`）。
func exhausted(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
}

// refused 对齐上游 `forward_error_reason` 的 `ConnectionRefused | HostUnreachable` 判定。
func refused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH)
}
