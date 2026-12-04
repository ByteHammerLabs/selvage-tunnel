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

// hookTimeout 对齐上游 `HOOK_TIMEOUT`：hook 最多跑这么久，超时杀进程。
const hookTimeout = 60 * time.Second

// hookTimeoutText 是 Rust `{HOOK_TIMEOUT:?}`（`Duration::from_secs(60)` 的 Debug）的逐字形态。
const hookTimeoutText = "60s"

// hookStderrLimit 对齐上游 `HOOK_STDERR_LIMIT`：错误里保留的 stderr 末尾**字节**数。
const hookStderrLimit = 500

// runHook 对齐上游 `run_hook`：执行 `<hook> <action> <name> <value>`，stdin/stdout 置空、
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
