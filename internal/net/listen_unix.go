//go:build unix

package net

import (
	stdnet "net"
	"os"
	"syscall"
)

// listenWithBacklog binds a raw Unix socket and sets a 16 KiB backlog. The standard
// library does not expose backlog, so this performs socket/bind/listen itself and
// hands the result back as a net.Listener.
func listenWithBacklog(address string) (stdnet.Listener, bool, error) {
	addr, err := stdnet.ResolveTCPAddr("tcp", address)
	if err != nil {
		return nil, true, err
	}
	family := syscall.AF_INET
	var sockaddr syscall.Sockaddr
	if addr.IP != nil && addr.IP.To4() == nil {
		family = syscall.AF_INET6
		var ip [16]byte
		copy(ip[:], addr.IP.To16())
		sockaddr = &syscall.SockaddrInet6{Port: addr.Port, Addr: ip}
	} else {
		var ip [4]byte
		if addr.IP != nil {
			copy(ip[:], addr.IP.To4())
		}
		sockaddr = &syscall.SockaddrInet4{Port: addr.Port, Addr: ip}
	}
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, true, err
	}
	closeFD := func() { _ = syscall.Close(fd) }
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		closeFD()
		return nil, true, err
	}
	if err := syscall.Bind(fd, sockaddr); err != nil {
		closeFD()
		return nil, true, err
	}
	if err := syscall.Listen(fd, ListenBacklog); err != nil {
		closeFD()
		return nil, true, err
	}
	file := os.NewFile(uintptr(fd), "tcp-listener")
	listener, err := stdnet.FileListener(file)
	_ = file.Close()
	if err != nil {
		closeFD()
		return nil, true, err
	}
	return listener, true, nil
}
