//go:build !unix

package client

import "os"

// currentUID falls back to the USERNAME environment variable on non-Unix platforms.
func currentUID() string {
	if value := os.Getenv("USERNAME"); value != "" {
		return value
	}
	return "user"
}
