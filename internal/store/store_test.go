package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// TestRequiresTLSForRemoteDatabases verifies that a remote database without sslmode defaults
// to verify-full, that an explicit disable or prefer is always rejected, and that loopback and
// socket connections may skip TLS.
func TestRequiresTLSForRemoteDatabases(t *testing.T) {
	remote, err := ConnectOptions("postgres://u:p@db.example.com/db")
	if err != nil {
		t.Fatalf("remote without sslmode: %v", err)
	}
	if remote.TLSMode != "verify-full" || remote.Local {
		t.Fatalf("remote default = (%q, local=%v), want verify-full and not local", remote.TLSMode, remote.Local)
	}
	verified, err := ConnectOptions("postgres://u:p@db.example.com/db?sslmode=verify-full")
	if err != nil {
		t.Fatalf("remote verify-full: %v", err)
	}
	if verified.TLSMode != "verify-full" {
		t.Fatalf("explicit verify-full = %q", verified.TLSMode)
	}
	if _, err := ConnectOptions("postgres://u:p@db.example.com/db?ssl-mode=DISABLED"); err == nil {
		t.Fatal("remote with ssl-mode=DISABLED must fail")
	}
	if _, err := ConnectOptions("postgres://u:p@db.example.com/db?sslmode=preferred"); err == nil {
		t.Fatal("remote with sslmode=preferred must fail")
	}
	if _, err := ConnectOptions("postgres://u:p@127.0.0.1:5432/db?ssl-mode=DISABLED"); err != nil {
		t.Fatalf("loopback with ssl-mode=DISABLED: %v", err)
	}
	if _, err := ConnectOptions("postgres://u:p@localhost/db"); err != nil {
		t.Fatalf("localhost: %v", err)
	}
	if _, err := ConnectOptions("postgres://u:p@[::1]:5432/db?ssl-mode=DISABLED"); err != nil {
		t.Fatalf("ipv6 loopback: %v", err)
	}
	if _, err := ConnectOptions("mysql://u:p@localhost/db"); err == nil {
		t.Fatal("mysql:// must fail: this server requires PostgreSQL")
	}
}

// TestAllowsPlaintextOnPrivateNetworks covers the plaintext exception: private-network IP
// literals may explicitly set sslmode=disable (for a self-hosted internal database); host names
// and public addresses still reject plaintext, and prefer is rejected on any host.
func TestAllowsPlaintextOnPrivateNetworks(t *testing.T) {
	for _, url := range []string{
		"postgres://u:p@10.0.0.10:5432/db?sslmode=disable",
		"postgres://u:p@10.1.2.3:5432/db?ssl-mode=DISABLED",
		"postgres://u:p@172.16.5.9:5432/db?sslmode=disable",
		"postgres://u:p@[fd00::1]:5432/db?sslmode=disable",
		"postgres://u:p@169.254.1.1:5432/db?sslmode=disable",
	} {
		options, err := ConnectOptions(url)
		if err != nil {
			t.Fatalf("private network %s: %v", url, err)
		}
		if options.TLSMode != "disable" || options.Local {
			t.Fatalf("private network %s = (%q, local=%v), want disable and not local",
				url, options.TLSMode, options.Local)
		}
	}
	for _, url := range []string{
		"postgres://u:p@pg.lan:5432/db?sslmode=disable",
		"postgres://u:p@8.8.8.8:5432/db?sslmode=disable",
		"postgres://u:p@10.0.0.10:5432/db?sslmode=prefer",
	} {
		if _, err := ConnectOptions(url); err == nil {
			t.Fatalf("%s must fail: plaintext needs an explicit private-network opt-in", url)
		}
	}
	unset, err := ConnectOptions("postgres://u:p@10.0.0.10:5432/db")
	if err != nil {
		t.Fatalf("private network without sslmode: %v", err)
	}
	if unset.TLSMode != "verify-full" {
		t.Fatalf("private network default = %q, want verify-full", unset.TLSMode)
	}
	required, err := ConnectOptions("postgres://u:p@10.0.0.10:5432/db?sslmode=require")
	if err != nil {
		t.Fatalf("private network with sslmode=require: %v", err)
	}
	if required.TLSMode != "require" {
		t.Fatalf("private network explicit require = %q", required.TLSMode)
	}
}

// TestLiteralOnlyPlainValues covers literal's whitelist: only short values from the generator's character set use literals; everything else must be parameter-bound.
func TestLiteralOnlyPlainValues(t *testing.T) {
	cases := []struct {
		value string
		ok    bool
	}{
		{"abcdefghijkl", true},
		{"tun_1-2.3@example", true},
		{"", false},
		{"it's", false},
		{"a b", false},
		{"x;DROP", false},
		{string(make([]byte, maxIdentifier+1)), false},
	}
	for _, testCase := range cases {
		rendered, ok := literal(testCase.value)
		if ok != testCase.ok {
			t.Fatalf("literal(%q) ok = %v, want %v", testCase.value, ok, testCase.ok)
		}
		if ok && rendered != "'"+testCase.value+"'" {
			t.Fatalf("literal(%q) = %q", testCase.value, rendered)
		}
	}
}

// TestJobKindRoundTripsLowercase verifies the lowercase JSON shape and that unknown values fall back to issue.
func TestJobKindRoundTripsLowercase(t *testing.T) {
	kinds := map[JobKind]string{JobIssue: "issue", JobRenew: "renew", JobServer: "server"}
	for kind, want := range kinds {
		encoded, err := json.Marshal(kind)
		if err != nil {
			t.Fatalf("marshal %v: %v", kind, err)
		}
		if string(encoded) != `"`+want+`"` {
			t.Fatalf("marshal %v = %s, want %q", kind, encoded, want)
		}
		var decoded JobKind
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatalf("unmarshal %s: %v", encoded, err)
		}
		if decoded != kind {
			t.Fatalf("round trip %v = %v", kind, decoded)
		}
	}
	if parseJobKind("unknown") != JobIssue {
		t.Fatal("unknown kind must fall back to issue")
	}
}

// TestRecordFlagsDeriveDeletedAndIssuing verifies that the deleted flag comes from deletedAt and
// issuing comes from a renewal or a certificate state of issuing / challenge.
func TestRecordFlagsDeriveDeletedAndIssuing(t *testing.T) {
	plain := record.StoredTunnel{ID: "abcdefghijkl", Hostname: "abcdefghijkl.example"}
	if deleted, issuing := recordFlags(&plain); deleted || issuing {
		t.Fatalf("plain = (deleted=%v, issuing=%v)", deleted, issuing)
	}
	deletedAt := "2026-01-01T00:00:00.000Z"
	deleted := plain
	deleted.DeletedAt = &deletedAt
	if flagged, issuing := recordFlags(&deleted); !flagged || issuing {
		t.Fatalf("deleted = (deleted=%v, issuing=%v)", flagged, issuing)
	}
	renewing := plain
	renewing.Renewal = &record.Renewal{CertificateID: "cert_1", StartedAt: "2026-01-01T00:00:00.000Z"}
	if flagged, issuing := recordFlags(&renewing); flagged || !issuing {
		t.Fatalf("renewing = (deleted=%v, issuing=%v)", flagged, issuing)
	}
	challenging := plain
	challenging.Certificate = &protocol.CertificateInfo{ID: "cert_1", State: protocol.CertificateState{Type: protocol.CertificateChallenge}}
	if flagged, issuing := recordFlags(&challenging); flagged || !issuing {
		t.Fatalf("challenging = (deleted=%v, issuing=%v)", flagged, issuing)
	}
	ready := plain
	ready.Certificate = &protocol.CertificateInfo{ID: "cert_1", State: protocol.CertificateState{Type: protocol.CertificateReady}}
	if flagged, issuing := recordFlags(&ready); flagged || issuing {
		t.Fatalf("ready = (deleted=%v, issuing=%v)", flagged, issuing)
	}
}

// sqlStateError is a test error carrying a SQLSTATE, used to cover isRetryable classification.
type sqlStateError struct {
	state string
}

func (e sqlStateError) Error() string { return "sqlstate " + e.state }

func (e sqlStateError) SQLState() string { return e.state }

// TestIsRetryableClassifiesPostgresStates verifies retryable classification for the PostgreSQL states 23505 / 55P03 / 40P01.
func TestIsRetryableClassifiesPostgresStates(t *testing.T) {
	for _, state := range []string{"23505", "55P03", "40P01"} {
		if !isRetryable(fmt.Errorf("wrapped: %w", sqlStateError{state})) {
			t.Fatalf("state %s must be retryable", state)
		}
	}
	for _, state := range []string{"42P01", "08006", "57014", ""} {
		if isRetryable(sqlStateError{state}) {
			t.Fatalf("state %s must not be retryable", state)
		}
	}
}

// TestRejectsIdentifiersOver191Bytes verifies the 191-byte identifier limit:
// 191 bytes passes and 192 bytes returns the typed ErrTooLong.
func TestRejectsIdentifiersOver191Bytes(t *testing.T) {
	if err := validateIdentifier("id", strings.Repeat("a", 191)); err != nil {
		t.Fatalf("191 bytes rejected: %v", err)
	}
	if err := validateIdentifier("id", strings.Repeat("a", 192)); !errors.Is(err, ErrTooLong) {
		t.Fatalf("192 bytes = %v, want ErrTooLong", err)
	}
}

// TestCountsTimeoutIsLongerThanQueryTimeout locks the admin counts budget:
// the 60s full-table COUNT must be longer than the usual 10s statement timeout.
func TestCountsTimeoutIsLongerThanQueryTimeout(t *testing.T) {
	if CountsTimeout <= QueryTimeout {
		t.Fatalf("CountsTimeout = %v, want > QueryTimeout %v", CountsTimeout, QueryTimeout)
	}
}

func TestDatabaseURLRejectsNonSocketHost(t *testing.T) {
	for _, raw := range []string{
		"postgres://u:p@db.example.com/db?host=evil.example",
		"postgres://u:p@db.example.com/db?host=/var/run/postgresql,db.example.com",
		"postgres://u:p@db.example.com/db?host=@abstract",
		"postgres://u:p@db.example.com/db?host=/var/run/postgresql&host=db.example.com",
		"postgres://u:p@db.example.com/db?host=/var/run/postgresql,",
	} {
		if _, err := ConnectOptions(raw); err == nil {
			t.Fatalf("invalid host= was accepted: %s", raw)
		}
	}
	options, err := ConnectOptions("postgres://u:p@db.example.com/db?host=/var/run/postgresql&sslmode=disable")
	if err != nil {
		t.Fatalf("absolute socket path: %v", err)
	}
	if !options.Local {
		t.Fatal("socket host was not marked local")
	}
	if _, err := ConnectOptions("postgres://u:p@db.example.com/db?host=/var/run/postgresql,/tmp&sslmode=disable"); err != nil {
		t.Fatalf("multiple socket paths: %v", err)
	}
}
