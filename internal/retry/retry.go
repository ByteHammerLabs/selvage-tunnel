package retry

import (
	"encoding/binary"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
)

const (
	RetryWindowMS uint64 = 86400000
	MaxDelayMS    uint64 = 3600000
)

const unknownAttempts uint32 = 3

type Kind int

const (
	KindTransient Kind = iota
	KindPermanent
	KindUnknown
)

type Class struct {
	Kind     Kind
	After    time.Duration
	HasAfter bool
}

type Problem struct {
	Status     uint16
	Kind       string
	RetryAfter *time.Duration
	Message    string
}

func (problem *Problem) Error() string {
	return problem.Message
}

type Transient struct {
	Message    string
	RetryAfter *time.Duration
}

func (transient *Transient) Error() string {
	return transient.Message
}

type HTTPError struct {
	Status  uint16
	Timeout bool
	Connect bool
	Request bool
	Body    bool
	Decode  bool
}

func (httpError *HTTPError) Error() string {
	return "http error"
}

var permanentProblems = []string{
	"rejectedIdentifier",
	"unsupportedIdentifier",
	"badCSR",
	"caa",
	"badSignatureAlgorithm",
	"badPublicKey",
	"externalAccountRequired",
	"accountDoesNotExist",
	"invalidContact",
	"unsupportedContact",
	"malformed",
}

var transientProblems = []string{"badNonce", "rateLimited", "serverInternal"}

var reasonPermanent = []string{
	"Failed to persist certificate state",
	" are required",
	"is not a P-256 private JWK",
	"is not base64url",
	"CSR is not PEM",
	"did not offer dns-01",
	"a certificate for another key",
}

var reasonTransient = []string{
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

func Classify(err error) Class {
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		switch typed := cause.(type) {
		case *Transient:
			return classOf(KindTransient, typed.RetryAfter)
		case *Problem:
			return classifyProblem(typed)
		case *HTTPError:
			if typed.Status != 0 {
				return classifyStatus(typed.Status, nil)
			}
			if typed.Timeout || typed.Connect || typed.Request || typed.Body || typed.Decode {
				return Class{Kind: KindTransient}
			}
		}
	}
	return ClassifyReason(chainText(err))
}

func classifyProblem(problem *Problem) Class {
	kind := problem.Kind
	if index := strings.LastIndex(kind, ":"); index >= 0 {
		kind = kind[index+1:]
	}
	if contains(permanentProblems, kind) {
		return Class{Kind: KindPermanent}
	}
	if contains(transientProblems, kind) {
		return classOf(KindTransient, problem.RetryAfter)
	}
	return classifyStatus(problem.Status, problem.RetryAfter)
}

func classifyStatus(status uint16, after *time.Duration) Class {
	switch {
	case status == 429 || (status >= 500 && status <= 599):
		return classOf(KindTransient, after)
	case status == 408:
		return Class{Kind: KindTransient}
	}
	return Class{Kind: KindUnknown}
}

func ClassifyReason(reason string) Class {
	if containsAny(reason, reasonPermanent) {
		return Class{Kind: KindPermanent}
	}
	for _, problem := range permanentProblems {
		if strings.Contains(reason, "acme:error:"+problem) {
			return Class{Kind: KindPermanent}
		}
	}
	for _, problem := range transientProblems {
		if strings.Contains(reason, "acme:error:"+problem) {
			return Class{Kind: KindTransient}
		}
	}
	if containsAny(reason, reasonTransient) {
		return Class{Kind: KindTransient}
	}
	if index := strings.Index(reason, "| HTTP "); index >= 0 {
		rest := []rune(reason[index+len("| HTTP "):])
		if len(rest) > 3 {
			rest = rest[:3]
		}
		if status, err := strconv.ParseUint(string(rest), 10, 16); err == nil {
			return classifyStatus(uint16(status), nil)
		}
	}
	return Class{Kind: KindUnknown}
}

func Backoff(baseMS uint64, attempts uint32, jitter float64) uint64 {
	exponent := attempts
	if exponent > 0 {
		exponent--
	}
	if exponent > 32 {
		exponent = 32
	}
	var delay uint64
	if baseMS != 0 && baseMS > math.MaxUint64>>exponent {
		delay = MaxDelayMS
	} else {
		delay = baseMS << exponent
	}
	if delay == 0 {
		delay = 1
	}
	if delay > MaxDelayMS {
		delay = MaxDelayMS
	}
	half := delay / 2
	return half + uint64(float64(half)*clampJitter(jitter))
}

func NextAttempt(class Class, attempts uint32, baseMS, queuedAt, now uint64, jitter float64) (uint64, bool) {
	switch class.Kind {
	case KindPermanent:
		return 0, false
	case KindUnknown:
		if attempts >= unknownAttempts {
			return 0, false
		}
		return now + Backoff(baseMS, attempts, jitter), true
	}
	delay := Backoff(baseMS, attempts, jitter)
	if class.HasAfter {
		after := uint64(class.After.Milliseconds())
		if after > MaxDelayMS {
			after = MaxDelayMS
		}
		if after > delay {
			delay = after
		}
	}
	at := now + delay
	if at <= queuedAt+RetryWindowMS {
		return at, true
	}
	return 0, false
}

func Jitter() float64 {
	value := binary.LittleEndian.Uint32(crypto.RandomBytes(4))
	return float64(value) / (float64(math.MaxUint32) + 1.0)
}

func classOf(kind Kind, after *time.Duration) Class {
	if after == nil {
		return Class{Kind: kind}
	}
	return Class{Kind: kind, After: *after, HasAfter: true}
}

func chainText(err error) string {
	var parts []string
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		parts = append(parts, cause.Error())
	}
	return strings.Join(parts, ": ")
}

func clampJitter(jitter float64) float64 {
	if math.IsNaN(jitter) {
		// Converting a NaN product to an integer is implementation-defined in Go; use 0 (just the half).
		return 0
	}
	if jitter < 0 {
		return 0
	}
	if jitter > 1 {
		return 1
	}
	return jitter
}

func contains(haystack []string, needle string) bool {
	for _, value := range haystack {
		if value == needle {
			return true
		}
	}
	return false
}

func containsAny(text string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}
