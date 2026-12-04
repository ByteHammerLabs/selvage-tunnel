//go:build linux

package metrics

import "runtime/debug"

// trimHeap returns freed heap memory to the kernel.
func trimHeap() {
	debug.FreeOSMemory()
}
