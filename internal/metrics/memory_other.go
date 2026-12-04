//go:build !linux

package metrics

// residentMemory has no `/proc/self/statm` on non-Linux platforms, so it returns false.
func residentMemory() (uint64, bool) { return 0, false }
