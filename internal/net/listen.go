package net

import stdnet "net"

// Listen uses LISTEN_BACKLOG for the listen queue instead of the kernel default
// chosen implicitly by Go's net.Listen. Unix and Windows use a hand-written socket;
// other platforms fall back to the standard library because they have no portable
// backlog API.
func Listen(address string) (stdnet.Listener, error) {
	if listener, handled, err := listenWithBacklog(address); handled {
		return listener, err
	}
	return stdnet.Listen("tcp", address)
}
