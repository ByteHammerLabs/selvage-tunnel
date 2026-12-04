//go:build !unix && !windows

package net

import stdnet "net"

// listenWithBacklog has no portable backlog API on other platforms, so it defers to
// the standard library.
func listenWithBacklog(address string) (stdnet.Listener, bool, error) {
	return nil, false, nil
}
