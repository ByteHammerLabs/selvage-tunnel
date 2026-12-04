//go:build unix

package dns

import (
	"fmt"
	"os/exec"
	"syscall"
)

// A signal termination looks like `signal: 9 (SIGKILL)`.
func exitStatusText(err *exec.ExitError) string {
	if code := err.ExitCode(); code >= 0 {
		return fmt.Sprintf("exit status: %d", code)
	}
	status, ok := err.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() {
		return err.Error()
	}
	if name, named := signalName(status.Signal()); named {
		return fmt.Sprintf("signal: %d (%s)", int(status.Signal()), name)
	}
	return fmt.Sprintf("signal: %d", int(status.Signal()))
}

// signalName renders a signal name as `SIGxxx`.
func signalName(signal syscall.Signal) (string, bool) {
	names := map[syscall.Signal]string{
		syscall.SIGHUP:    "SIGHUP",
		syscall.SIGINT:    "SIGINT",
		syscall.SIGQUIT:   "SIGQUIT",
		syscall.SIGILL:    "SIGILL",
		syscall.SIGTRAP:   "SIGTRAP",
		syscall.SIGABRT:   "SIGABRT",
		syscall.SIGBUS:    "SIGBUS",
		syscall.SIGFPE:    "SIGFPE",
		syscall.SIGKILL:   "SIGKILL",
		syscall.SIGUSR1:   "SIGUSR1",
		syscall.SIGSEGV:   "SIGSEGV",
		syscall.SIGUSR2:   "SIGUSR2",
		syscall.SIGPIPE:   "SIGPIPE",
		syscall.SIGALRM:   "SIGALRM",
		syscall.SIGTERM:   "SIGTERM",
		syscall.SIGCHLD:   "SIGCHLD",
		syscall.SIGCONT:   "SIGCONT",
		syscall.SIGSTOP:   "SIGSTOP",
		syscall.SIGTSTP:   "SIGTSTP",
		syscall.SIGTTIN:   "SIGTTIN",
		syscall.SIGTTOU:   "SIGTTOU",
		syscall.SIGURG:    "SIGURG",
		syscall.SIGXCPU:   "SIGXCPU",
		syscall.SIGXFSZ:   "SIGXFSZ",
		syscall.SIGVTALRM: "SIGVTALRM",
		syscall.SIGPROF:   "SIGPROF",
		syscall.SIGWINCH:  "SIGWINCH",
		syscall.SIGIO:     "SIGIO",
		syscall.SIGSYS:    "SIGSYS",
	}
	name, ok := names[signal]
	return name, ok
}
