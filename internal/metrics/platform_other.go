//go:build !unix

package metrics

// fdLimit 在非 Unix 平台取不到软限（与上游 `fd_limit` 的 Unix 前提一致）。
func fdLimit() (uint64, bool) { return 0, false }

// exhausted 在非 Unix 平台不做描述符耗尽判定。
func exhausted(error) bool { return false }

// refused 在非 Unix 平台不做连接拒绝 / 主机不可达判定。
func refused(error) bool { return false }
