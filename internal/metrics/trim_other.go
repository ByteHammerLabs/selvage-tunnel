//go:build !linux

package metrics

// trimHeap 在非 Linux 平台是 no-op（上游同样只在 linux-gnu 上调用 `malloc_trim`）。
func trimHeap() {}
