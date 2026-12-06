// Package client creates, stores, and runs a Selvage Tunnel: API control plane, bridge WebSocket, and local TLS termination.
//
// Boundary: this package is a public embeddable library; it does not install signal handlers, write to stdout, or call os.Exit. Process-level behavior (signals, stdout, service installation) lives only in cmd/selvage-tunnel.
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

// APIError is an API error body or a Cloudflare description for a status code.
type APIError struct {
	Status  int
	Tag     string
	Message string
}

// Error formats the message as "{tag}: {message} (HTTP {status})".
func (e *APIError) Error() string {
	return fmt.Sprintf("%s: %s (HTTP %d)", e.Tag, e.Message, e.Status)
}

// IOError is a file or network I/O error with context.
type IOError struct {
	Context string
	Err     error
}

// Error formats the message as "{context}: {source}".
func (e *IOError) Error() string { return e.Context + ": " + e.Err.Error() }

// Unwrap exposes the underlying error.
func (e *IOError) Unwrap() error { return e.Err }

// CorruptError indicates a corrupt JSON storage file.
type CorruptError struct {
	Path string
	Err  error
}

// Error formats the message as "invalid stored data in {path}: {source}".
func (e *CorruptError) Error() string {
	return "invalid stored data in " + e.Path + ": " + e.Err.Error()
}

// Unwrap exposes the underlying JSON error.
func (e *CorruptError) Unwrap() error { return e.Err }

// AttachError carries a bridge attach_error code.
type AttachError struct{ Code string }

// Error formats the message as "bridge attach failed: {code}".
func (e *AttachError) Error() string { return "bridge attach failed: " + e.Code }

// BridgeError is a WebSocket session error. cause preserves the underlying
// error chain for fatal classification; the rendered message is unchanged.
type BridgeError struct {
	Message string
	cause   error
}

// Error formats the message as "bridge error: {message}".
func (e *BridgeError) Error() string { return "bridge error: " + e.Message }

// Unwrap exposes the underlying error to errors.Is / errors.As.
func (e *BridgeError) Unwrap() error { return e.cause }

// CertificateError is a certificate issuance failure.
type CertificateError struct{ Reason string }

// Error formats the message as "certificate issuance failed: {reason}".
func (e *CertificateError) Error() string { return "certificate issuance failed: " + e.Reason }

// InvalidError indicates incomplete local input or storage.
type InvalidError struct{ Message string }

// Error returns the message.
func (e *InvalidError) Error() string { return e.Message }

// CryptoError is a cryptographic failure.
type CryptoError struct{ Message string }

// Error formats the message as "crypto error: {message}".
func (e *CryptoError) Error() string { return "crypto error: " + e.Message }

// invalid constructs an InvalidError.
func invalid(format string, args ...any) error {
	return &InvalidError{Message: fmt.Sprintf(format, args...)}
}

// ioError wraps an I/O error with context.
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

// isFatalRedirectError reports whether an HTTP client redirect policy rejected
// the request. Redirect policy failures are deterministic and must not retry.
func isFatalRedirectError(err error) bool {
	return errors.Is(err, errCrossOriginRedirect) || errors.Is(err, errTooManyRedirects)
}

// IsTransient reports whether an error is an API retryable status or an HTTP
// connection, timeout, or request-stage failure. Client.ensure uses it to decide whether a local certificate remains usable while the API is unreachable.
// Certificate verification and redirect policy failures are fatal.
func IsTransient(err error) bool {
	if isTLSVerificationError(err) || isFatalRedirectError(err) {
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
