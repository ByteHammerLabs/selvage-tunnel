// Package protocol 是 上游 v1 wire protocol 在 Go 侧的唯一实现，
//
// 边界：本包只含纯函数与 wire 类型，不做 I/O、不持有状态、不引第三方依赖。
// server / client / 其他语言客户端都必须复用本包，禁止各自复制一份协议实现。
package protocol
