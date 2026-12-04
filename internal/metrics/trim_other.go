//go:build !linux

package metrics

// trimHeap is a no-op on non-Linux platforms.
func trimHeap() {}
