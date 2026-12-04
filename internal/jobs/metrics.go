package jobs

import (
	"errors"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/analytics"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/retry"
)

func ErrorClass(err error) string {
	return metrics.ErrorClass(err)
}

// PublicReason gives tenants only the failure kind, never the CA's raw text.
func PublicReason(err error) string {
	full := chainText(err)
	status := problemStatus(err)
	var detail string
	switch analytics.CertificateFailure(full) {
	case "config":
		detail = "the server's ACME settings are required but missing"
	case "acme_rate_limit":
		detail = "the certificate authority rateLimited the request (HTTP 429)"
	case "dns":
		detail = "the DNS challenge record could not be set"
	case "acme_authorization":
		detail = "the certificate authority did not validate the authorization"
	case "acme_order":
		detail = "the ACME order did not complete"
	case "persist":
		detail = "Failed to persist certificate state"
	case "acme_http":
		if status != nil {
			detail = "the certificate authority answered HTTP " + uint16Text(*status)
		} else if digits, ok := httpDigits(full); ok {
			detail = "the certificate authority answered HTTP " + digits
		} else {
			detail = "the certificate authority answered with an error"
		}
	default:
		detail = "the certificate authority could not be used (" + ErrorClass(err) + ")"
	}
	return "Certificate issuance failed: " + detail
}

// problemOnlyStatus returns the status of the first ACME problem in the error chain.
// It mirrors `chain().find_map(...Problem...).map(|problem| problem.status)`.
func problemOnlyStatus(err error) *uint16 {
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		if problem, ok := cause.(*retry.Problem); ok {
			value := problem.Status
			return &value
		}
	}
	return nil
}

// problemStatus returns the first status code anywhere in the error chain:
// a problem status, or an HTTP error status.
func problemStatus(err error) *uint16 {
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		switch typed := cause.(type) {
		case *retry.Problem:
			value := typed.Status
			return &value
		case *retry.HTTPError:
			if typed.Status != 0 {
				value := typed.Status
				return &value
			}
		}
	}
	return nil
}

// httpDigits returns the first three-digit number after "HTTP ".
func httpDigits(full string) (string, bool) {
	offset := 0
	for offset < len(full) {
		index := strings.Index(full[offset:], "HTTP ")
		if index < 0 {
			return "", false
		}
		start := offset + index + len("HTTP ")
		end := start + 3
		if end <= len(full) && allDigits(full[start:end]) {
			return full[start:end], true
		}
		offset = start
	}
	return "", false
}

// allDigits reports whether a three-character status snippet is all ASCII digits.
func allDigits(text string) bool {
	for index := 0; index < len(text); index++ {
		if text[index] < '0' || text[index] > '9' {
			return false
		}
	}
	return true
}

// uint16Text renders a status code as decimal text without fmt formatting differences.
func uint16Text(value uint16) string {
	if value == 0 {
		return "0"
	}
	digits := make([]byte, 0, 3)
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}

func acmeAttempt(kind string, outcome string, started time.Time) {
	metrics.AcmeAttempt(kind, outcome, time.Since(started))
}

// acmeFailure records a failed issuance attempt.
func acmeFailure(kind string, class string) {
	metrics.AcmeFailure(kind, class)
}

// acmeCooldown records a CA cool-down started by this machine.
func acmeCooldown() {
	metrics.AcmeCooldown()
}

// chainText joins the messages of an error chain with `": "`.
func chainText(err error) string {
	var parts []string
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		parts = append(parts, cause.Error())
	}
	return strings.Join(parts, ": ")
}
