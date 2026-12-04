//go:build linux

package metrics

import (
	"os"
	"strconv"
	"strings"
)

// residentMemory 对齐上游 `resident_memory`：从 `/proc/self/statm` 读常驻页数，乘以页大小。
func residentMemory() (uint64, bool) {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0, false
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return pages * uint64(os.Getpagesize()), true
}
