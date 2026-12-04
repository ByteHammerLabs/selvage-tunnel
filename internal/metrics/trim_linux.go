//go:build linux

package metrics

import "runtime/debug"

// trimHeap 对齐上游 `trim_heap`：把堆里已释放的内存归还给内核。
func trimHeap() {
	debug.FreeOSMemory()
}
