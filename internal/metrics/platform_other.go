//go:build !unix

package metrics

// fdLimit has no soft limit available on non-Unix platforms.
func fdLimit() (uint64, bool) { return 0, false }

// exhausted does not classify descriptor exhaustion on non-Unix platforms.
func exhausted(error) bool { return false }

// refused does not detect connection refusal or host unreachability on non-Unix platforms.
func refused(error) bool { return false }
