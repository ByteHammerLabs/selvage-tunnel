//go:build unix

package client

import (
	"os"
	"strconv"
)

// currentUID returns the current numeric user ID.
func currentUID() string { return strconv.Itoa(os.Getuid()) }
