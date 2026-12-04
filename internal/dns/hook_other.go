//go:build !unix

package dns

import (
	"fmt"
	"os/exec"
)

// exitStatusText 在非 Unix 平台没有 wait status 信号语义；保留上游的 exit code 形态。
func exitStatusText(err *exec.ExitError) string {
	if code := err.ExitCode(); code >= 0 {
		return fmt.Sprintf("exit status: %d", code)
	}
	return err.Error()
}
