package dns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
	"unicode/utf8"
)

// hookTimeout is the maximum runtime of a hook; the process is killed on timeout.
const hookTimeout = 60 * time.Second

// hookTimeoutText is the literal form used in timeout errors.
const hookTimeoutText = "60s"

// hookStderrLimit is how many trailing **bytes** of stderr are kept in an error.
const hookStderrLimit = 500

// runHook executes `<hook> <action> <name> <value>` with stdin and stdout empty.
func runHook(ctx context.Context, hook, action, name, value string) error {
	hookCtx, cancel := context.WithTimeout(ctx, hookTimeout)
	defer cancel()
	command := exec.CommandContext(hookCtx, hook, action, name, value)
	command.Stdin = nil
	command.Stdout = nil
	var stderr bytes.Buffer
	command.Stderr = &stderr
	err := command.Run()
	switch {
	case errors.Is(hookCtx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("DNS hook %s timed out after %s", action, hookTimeoutText)
	case err == nil:
		return nil
	}
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) {
		return fmt.Errorf("running DNS hook %s: %w", hook, err)
	}
	text := stderrTail(strings.TrimSpace(stderr.String()))
	if text == "" {
		return fmt.Errorf("DNS hook %s failed: %s", action, exitStatusText(exitError))
	}
	return fmt.Errorf("DNS hook %s failed: %s: %s", action, exitStatusText(exitError), text)
}

func stderrTail(text string) string {
	start := 0
	if len(text) > hookStderrLimit {
		start = len(text) - hookStderrLimit
	}
	for start < len(text) && !utf8.RuneStart(text[start]) {
		start++
	}
	return text[start:]
}
