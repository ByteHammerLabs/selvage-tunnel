//go:build !linux

package metrics

// residentMemory 在非 Linux 平台没有 `/proc/self/statm`，返回 `false`（上游同样只支持 Linux）。
func residentMemory() (uint64, bool) { return 0, false }
