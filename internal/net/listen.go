package net

import stdnet "net"

// Listen 对齐上游 `net::listen`：监听队列使用 `LISTEN_BACKLOG`，而不是
// Go `net.Listen` 隐式使用的内核默认值。Unix/Windows 走手写 socket；
// 其它平台退化为标准库（无 portable backlog API，见 D64）。
func Listen(address string) (stdnet.Listener, error) {
	if listener, handled, err := listenWithBacklog(address); handled {
		return listener, err
	}
	return stdnet.Listen("tcp", address)
}
