//go:build !unix

package dns

import (
	"fmt"
	"os/exec"
)

// exitStatusText has no wait-status signal semantics on non-Unix platforms; it keeps the exit-code form.
func exitStatusText(err *exec.ExitError) string {
	if code := err.ExitCode(); code >= 0 {
		return fmt.Sprintf("exit status: %d", code)
	}
	return err.Error()
}
