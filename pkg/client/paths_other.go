//go:build !unix

package client

import "os"

// currentUID 在非 Unix 平台对齐上游 `USERNAME` 回退。
func currentUID() string {
	if value := os.Getenv("USERNAME"); value != "" {
		return value
	}
	return "user"
}
