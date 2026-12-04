//go:build !unix && !windows

package net

import stdnet "net"

// listenWithBacklog 在其它平台没有可移植的 backlog API，交给标准库。
func listenWithBacklog(address string) (stdnet.Listener, bool, error) {
	return nil, false, nil
}
