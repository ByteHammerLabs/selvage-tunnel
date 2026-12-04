//go:build unix

package client

import (
	"os"
	"strconv"
)

// currentUID 对齐上游 `getuid().to_string()`。
func currentUID() string { return strconv.Itoa(os.Getuid()) }
