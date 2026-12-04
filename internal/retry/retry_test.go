package retry

import (
	"errors"
	"fmt"
	"math"
	"testing"
	"time"
)

var productionFailures = []string{
	"ACME server returned no nonce",
	"error decoding response body for url (https://acme.zerossl.com/v2/DV90): expected value at line 1 column 1",
	"fetching the ACME directory: error sending request for url (https://acme.zerossl.com/v2/DV90): operation timed out",
	"HTTP status server error (502 Bad Gateway) for url (https://acme.zerossl.com/v2/DV90)",
	`ACME request to https://acme.zerossl.com/v2/DV90/authz/PW1xyIA7-tJ_s2xqgqJ7lA failed | HTTP 502 | <html>\n<head><title>502 Bad Gateway</title></head>`,
	"ACME authorization ended in pending",
	"An identical record already exists.",
}

func TestRetriesEveryTransientFailureSeenInProduction(t *testing.T) {
	for _, reason := range productionFailures {
		if got, want := ClassifyReason(reason), (Class{Kind: KindTransient}); got != want {
			t.Errorf("ClassifyReason(%q) = %+v; want %+v", reason, got, want)
		}
		if got := Classify(errors.New(reason)); got.Kind != KindTransient {
			t.Errorf("Classify(%q) = %+v; want transient", reason, got)
		}
	}
}

func TestFailsFastOnPermanentErrors(t *testing.T) {
	for _, reason := range []string{
		"urn:ietf:params:acme:error:rejectedIdentifier: DNS identifier is invalid [selvage-tunnel.example] | HTTP 400 | {}",
		"urn:ietf:params:acme:error:badCSR: bad | HTTP 400 | {}",
		"ACME_EAB_KID and ACME_EAB_HMAC_KEY are required",
		"ACME_ACCOUNT_KEY_JWK is not a P-256 private JWK",
		"Failed to persist certificate state: tunnel or certificate not found",
	} {
		if got, want := ClassifyReason(reason), (Class{Kind: KindPermanent}); got != want {
			t.Errorf("ClassifyReason(%q) = %+v; want %+v", reason, got, want)
		}
	}
	if got, want := ClassifyReason("ACME authorization ended in invalid"), (Class{Kind: KindUnknown}); got != want {
		t.Errorf("ClassifyReason(invalid) = %+v; want %+v", got, want)
	}
	if got, want := ClassifyReason("ACME request to x failed | HTTP 404 | nope"), (Class{Kind: KindUnknown}); got != want {
		t.Errorf("ClassifyReason(HTTP 404) = %+v; want %+v", got, want)
	}
	if got, want := ClassifyReason("urn:ietf:params:acme:error:rateLimited: slow down | HTTP 429 | {}"), (Class{Kind: KindTransient}); got != want {
		t.Errorf("ClassifyReason(rateLimited) = %+v; want %+v", got, want)
	}
}

func TestClassifiesTypedErrors(t *testing.T) {
	problem := func(status uint16, kind string, after *time.Duration) error {
		return fmt.Errorf("issuing: %w", &Problem{
			Status:     status,
			Kind:       "urn:ietf:params:acme:error:" + kind,
			RetryAfter: after,
			Message:    "x",
		})
	}
	after := 90 * time.Second
	for _, test := range []struct {
		name string
		err  error
		want Class
	}{
		{"rateLimited 429", problem(429, "rateLimited", &after), Class{Kind: KindTransient, After: after, HasAfter: true}},
		{"empty kind 503", problem(503, "", nil), Class{Kind: KindTransient}},
		{"badNonce 400", problem(400, "badNonce", nil), Class{Kind: KindTransient}},
		{"rejectedIdentifier 400", problem(400, "rejectedIdentifier", nil), Class{Kind: KindPermanent}},
		{"unauthorized 403", problem(403, "unauthorized", nil), Class{Kind: KindUnknown}},
		{"transient", &Transient{Message: "ACME server returned no nonce (HTTP 503)"}, Class{Kind: KindTransient}},
	} {
		if got := Classify(test.err); got != test.want {
			t.Errorf("%s: Classify = %+v; want %+v", test.name, got, test.want)
		}
	}
}

// TestBackoffSaturatesNonFiniteJitter checks that NaN jitter saturates to 0
// (leaving only half) and jitter above 1 is clamped to 1.
func TestBackoffSaturatesNonFiniteJitter(t *testing.T) {
	if got := Backoff(15000, 1, math.NaN()); got != 7500 {
		t.Fatalf("Backoff(NaN) = %d, want 7500", got)
	}
	if got := Backoff(15000, 1, 2.0); got != 15000 {
		t.Fatalf("Backoff(2.0) = %d, want 15000", got)
	}
}

func TestBacksOffExponentiallyWithJitterUpToAnHour(t *testing.T) {
	const base = 15000
	for _, test := range []struct {
		name     string
		attempts uint32
		jitter   float64
		want     uint64
	}{
		{"first with max jitter", 1, 0.999999, 14999},
		{"first without jitter", 1, 0.0, 7500},
		{"second", 2, 0.0, 15000},
		{"third", 3, 0.0, 30000},
		{"ninth", 9, 0.0, MaxDelayMS / 2},
		{"NaN jitter saturates to half", 1, math.NaN(), 7500},
		{"jitter above one clamps", 1, 2.0, 15000},
	} {
		if got := Backoff(base, test.attempts, test.jitter); got != test.want {
			t.Errorf("%s: Backoff = %d; want %d", test.name, got, test.want)
		}
	}
	if got := Backoff(base, 40, 0.999999); got <= MaxDelayMS-10 || got >= MaxDelayMS {
		t.Errorf("Backoff(40) = %d; want in (%d, %d)", got, MaxDelayMS-10, MaxDelayMS)
	}
	for attempts := uint32(1); attempts < 60; attempts++ {
		for _, jitter := range []float64{0.0, 0.3, 0.999} {
			delay := Backoff(base, attempts, jitter)
			if delay < 3750 || delay > MaxDelayMS {
				t.Errorf("Backoff(%d, %v) = %d; want in [3750, %d]", attempts, jitter, delay, MaxDelayMS)
			}
		}
	}
	if value := Jitter(); value < 0.0 || value >= 1.0 {
		t.Errorf("Jitter = %v; want in [0, 1)", value)
	}
}

func TestRetriesTransientFailuresForADay(t *testing.T) {
	transient := Class{Kind: KindTransient}
	const (
		base   = 15000
		queued = 1000000
	)
	now, attempts := uint64(queued), uint32(1)
	for {
		at, ok := NextAttempt(transient, attempts, base, queued, now, 0.999999)
		if !ok {
			break
		}
		if at-now > MaxDelayMS {
			t.Errorf("attempt %d waits %d ms; want <= %d", attempts, at-now, MaxDelayMS)
		}
		now = at
		attempts++
	}
	if now-queued > RetryWindowMS {
		t.Errorf("retried for %d ms; want <= %d", now-queued, RetryWindowMS)
	}
	if now-queued <= RetryWindowMS-MaxDelayMS {
		t.Errorf("retried for %d ms; want > %d", now-queued, RetryWindowMS-MaxDelayMS)
	}
	if attempts <= 25 || attempts >= 40 {
		t.Errorf("attempts = %d; want in (25, 40)", attempts)
	}

	after := 600 * time.Second
	if got, ok := NextAttempt(Class{Kind: KindTransient, After: after, HasAfter: true}, 1, base, queued, queued, 0.0); !ok || got != queued+600000 {
		t.Errorf("Retry-After 600s = %d, %v; want %d, true", got, ok, queued+600000)
	}
	long := 86400 * time.Second
	if got, ok := NextAttempt(Class{Kind: KindTransient, After: long, HasAfter: true}, 1, base, queued, queued, 0.0); !ok || got != queued+MaxDelayMS {
		t.Errorf("Retry-After 86400s = %d, %v; want %d, true", got, ok, queued+MaxDelayMS)
	}
	if got, ok := NextAttempt(Class{Kind: KindPermanent}, 1, base, queued, queued, 0.0); ok || got != 0 {
		t.Errorf("permanent = %d, %v; want 0, false", got, ok)
	}
	if got, ok := NextAttempt(Class{Kind: KindUnknown}, 2, base, queued, queued, 0.0); !ok || got != queued+15000 {
		t.Errorf("unknown attempt 2 = %d, %v; want %d, true", got, ok, queued+15000)
	}
	if got, ok := NextAttempt(Class{Kind: KindUnknown}, 3, base, queued, queued, 0.0); ok || got != 0 {
		t.Errorf("unknown attempt 3 = %d, %v; want 0, false", got, ok)
	}
}

// TestClassifiesEveryReasonNeedle checks that each of the 7 permanent
// and 10 transient needles maps to the right category.
func TestClassifiesEveryReasonNeedle(t *testing.T) {
	permanent := []string{
		"Failed to persist certificate state",
		" are required",
		"is not a P-256 private JWK",
		"is not base64url",
		"CSR is not PEM",
		"did not offer dns-01",
		"a certificate for another key",
	}
	transient := []string{
		"returned no nonce",
		"error decoding response body",
		"error sending request",
		"operation timed out",
		"connection closed",
		"connection reset",
		"status server error",
		"authorization ended in pending",
		"An identical record already exists",
		"ACME directory",
	}
	for _, needle := range permanent {
		if got := ClassifyReason("prefix " + needle + " suffix"); got.Kind != KindPermanent {
			t.Errorf("ClassifyReason(%q) = %v, want permanent", needle, got.Kind)
		}
	}
	for _, needle := range transient {
		if got := ClassifyReason("prefix " + needle + " suffix"); got.Kind != KindTransient {
			t.Errorf("ClassifyReason(%q) = %v, want transient", needle, got.Kind)
		}
	}
}
