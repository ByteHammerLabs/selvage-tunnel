// Package client 对齐上游 client 实现（pin 见 docs/BASELINE.md）：
// 创建、持久化并运行一条 Strand Tunnel——API 控制面 + bridge WebSocket + 本地 TLS 终止。
//
// 边界：本包是公开可嵌入库，不装 signal handler、不写 stdout、不调用 os.Exit；
// 进程级行为（信号、stdout、服务安装）只在 cmd/strandtunnel。逐符号结论见
// docs/FEATURE_PARITY.md §2.39，差异 D199~D210 已登记 §3。
package client

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// APIError 对齐上游 `Error::Api`：API 返回的错误体，或状态码的 Cloudflare 文案。
type APIError struct {
	Status  int
	Tag     string
	Message string
}

// Error 对齐上游 `"{tag}: {message} (HTTP {status})"`。
func (e *APIError) Error() string {
	return fmt.Sprintf("%s: %s (HTTP %d)", e.Tag, e.Message, e.Status)
}

// IOError 对齐上游 `Error::Io`：带上下文的文件/网络 IO 错误。
type IOError struct {
	Context string
	Err     error
}

// Error 对齐上游 `"{context}: {source}"`。
func (e *IOError) Error() string { return e.Context + ": " + e.Err.Error() }

// Unwrap 暴露底层错误。
func (e *IOError) Unwrap() error { return e.Err }

// CorruptError 对齐上游 `Error::Corrupt`：JSON 存储文件损坏。
type CorruptError struct {
	Path string
	Err  error
}

// Error 对齐上游 `"invalid stored data in {path}: {source}"`。
func (e *CorruptError) Error() string {
	return "invalid stored data in " + e.Path + ": " + e.Err.Error()
}

// Unwrap 暴露底层 JSON 错误。
func (e *CorruptError) Unwrap() error { return e.Err }

// AttachError 对齐上游 `Error::Attach`：bridge 的 attach_error 码。
type AttachError struct{ Code string }

// Error 对齐上游 `"bridge attach failed: {0}"`。
func (e *AttachError) Error() string { return "bridge attach failed: " + e.Code }

// BridgeError 对齐上游 `Error::Bridge`：WebSocket 会话错误。
// cause 保留底层错误链，供 TLS 验证失败等 fatal 分类使用；Error() 文案不变。
type BridgeError struct {
	Message string
	cause   error
}

// Error 对齐上游 `"bridge error: {0}"`。
func (e *BridgeError) Error() string { return "bridge error: " + e.Message }

// Unwrap 暴露底层错误，保持 errors.Is / errors.As 可用。
func (e *BridgeError) Unwrap() error { return e.cause }

// CertificateError 对齐上游 `Error::CertificateFailed`。
type CertificateError struct{ Reason string }

// Error 对齐上游 `"certificate issuance failed: {0}"`。
func (e *CertificateError) Error() string { return "certificate issuance failed: " + e.Reason }

// InvalidError 对齐上游 `Error::Invalid`：本地输入/存储不完整。
type InvalidError struct{ Message string }

// Error 对齐上游 `"{0}"`。
func (e *InvalidError) Error() string { return e.Message }

// CryptoError 对齐上游 `Error::Crypto`。
type CryptoError struct{ Message string }

// Error 对齐上游 `"crypto error: {0}"`。
func (e *CryptoError) Error() string { return "crypto error: " + e.Message }

// invalid 构造一个 InvalidError。
func invalid(format string, args ...any) error {
	return &InvalidError{Message: fmt.Sprintf(format, args...)}
}

// ioError 对齐上游 `Error::io(context)`。
func ioError(context string, err error) error {
	if err == nil {
		return nil
	}
	return &IOError{Context: context, Err: err}
}

// isTLSVerificationError reports whether err is a certificate verification
// failure. Such failures are configuration/security errors: retrying them or
// falling back to a cached certificate would hide the problem.
func isTLSVerificationError(err error) bool {
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) {
		return true
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return true
	}
	var hostname x509.HostnameError
	if errors.As(err, &hostname) {
		return true
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) {
		return true
	}
	var systemRoots x509.SystemRootsError
	return errors.As(err, &systemRoots)
}

// IsTransient 对齐上游 `Error::is_transient`：API 可重试状态，或连接/超时/请求阶段的
// HTTP 失败。仅供 Client.ensure 判断「API 不可达但本地证书仍可用」。
// TLS 证书验证失败是 fatal，绝不允许回落到本地旧证书。
func IsTransient(err error) bool {
	if isTLSVerificationError(err) {
		return false
	}
	var api *APIError
	if errors.As(err, &api) {
		return protocol.RetryableStatus(uint16(api.Status), protocol.RepeatIdempotent)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return opErr.Op == "dial"
	}
	var urlErr *url.Error
	return errors.As(err, &urlErr)
}
