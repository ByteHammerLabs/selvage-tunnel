//go:build unix

package net

import (
	stdnet "net"
	"os"
	"syscall"
)

// listenWithBacklog 在 Unix 上用原始 socket 绑定并设置 16 KiB backlog。
// 上游用 socket2 的 TcpSocket + listen(LISTEN_BACKLOG)；标准库不暴露 backlog，
// 所以要自己完成 socket/bind/listen，再交回 net.Listener。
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
