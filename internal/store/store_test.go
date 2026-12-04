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

// TestRequiresTLSForRemoteDatabases 对齐上游 store.rs::requires_tls_for_remote_databases：
// 远程数据库未设 sslmode 时默认 verify-full，显式关闭或 prefer 一律拒绝，环回与 socket 可免 TLS。
// 与上游的唯一差异是 scheme：上游要求 mysql://，本仓库按 ADR-004 要求 postgres://。
func TestRequiresTLSForRemoteDatabases(t *testing.T) {
	remote, err := ConnectOptions("postgres://u:p@db.example.com/上游")
	if err != nil {
		t.Fatalf("remote without sslmode: %v", err)
	}
	if remote.TLSMode != "verify-full" || remote.Local {
		t.Fatalf("remote default = (%q, local=%v), want verify-full and not local", remote.TLSMode, remote.Local)
	}
	verified, err := ConnectOptions("postgres://u:p@db.example.com/上游?sslmode=verify-full")
	if err != nil {
		t.Fatalf("remote verify-full: %v", err)
	}
	if verified.TLSMode != "verify-full" {
		t.Fatalf("explicit verify-full = %q", verified.TLSMode)
	}
	if _, err := ConnectOptions("postgres://u:p@db.example.com/上游?ssl-mode=DISABLED"); err == nil {
		t.Fatal("remote with ssl-mode=DISABLED must fail")
	}
	if _, err := ConnectOptions("postgres://u:p@db.example.com/上游?sslmode=preferred"); err == nil {
		t.Fatal("remote with sslmode=preferred must fail")
	}
	if _, err := ConnectOptions("postgres://u:p@127.0.0.1:5432/上游?ssl-mode=DISABLED"); err != nil {
		t.Fatalf("loopback with ssl-mode=DISABLED: %v", err)
	}
	if _, err := ConnectOptions("postgres://u:p@localhost/上游"); err != nil {
		t.Fatalf("localhost: %v", err)
	}
	if _, err := ConnectOptions("postgres://u:p@[::1]:5432/上游?ssl-mode=DISABLED"); err != nil {
		t.Fatalf("ipv6 loopback: %v", err)
	}
	if _, err := ConnectOptions("mysql://u:p@localhost/上游"); err == nil {
		t.Fatal("mysql:// must fail: ADR-004 selects PostgreSQL")
	}
}

// TestAllowsPlaintextOnPrivateNetworks 覆盖差异 D85：私网 IP 字面量允许显式 sslmode=disable
// （自建内网数据库），主机名与公网地址仍然拒绝明文，prefer 在任何主机上都拒绝。
func TestAllowsPlaintextOnPrivateNetworks(t *testing.T) {
	for _, url := range []string{
		"postgres://u:p@10.0.0.10:5432/上游?sslmode=disable",
		"postgres://u:p@10.1.2.3:5432/上游?ssl-mode=DISABLED",
		"postgres://u:p@172.16.5.9:5432/上游?sslmode=disable",
		"postgres://u:p@[fd00::1]:5432/上游?sslmode=disable",
		"postgres://u:p@169.254.1.1:5432/上游?sslmode=disable",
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
		"postgres://u:p@pg.lan:5432/上游?sslmode=disable",
		"postgres://u:p@8.8.8.8:5432/上游?sslmode=disable",
		"postgres://u:p@10.0.0.10:5432/上游?sslmode=prefer",
	} {
		if _, err := ConnectOptions(url); err == nil {
			t.Fatalf("%s must fail: plaintext needs an explicit private-network opt-in", url)
		}
	}
	unset, err := ConnectOptions("postgres://u:p@10.0.0.10:5432/上游")
	if err != nil {
		t.Fatalf("private network without sslmode: %v", err)
	}
	if unset.TLSMode != "verify-full" {
		t.Fatalf("private network default = %q, want verify-full", unset.TLSMode)
	}
	required, err := ConnectOptions("postgres://u:p@10.0.0.10:5432/上游?sslmode=require")
	if err != nil {
		t.Fatalf("private network with sslmode=require: %v", err)
	}
	if required.TLSMode != "require" {
		t.Fatalf("private network explicit require = %q", required.TLSMode)
	}
}

// TestLiteralOnlyPlainValues 覆盖 literal 的白名单：只有生成器字符集的短值走字面量，其余必须参数绑定。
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

// TestJobKindRoundTripsLowercase 对齐上游 JobKind 的 serde lowercase 形状与未知取值回落 issue。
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

// TestRecordFlagsDeriveDeletedAndIssuing 对齐上游 record_flags：删除标记取自 deletedAt，
// 签发中取自 renewal 或证书状态 issuing / challenge。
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

// sqlStateError 是带 SQLSTATE 的测试错误，用于覆盖 isRetryable 的分类。
type sqlStateError struct {
	state string
}

func (e sqlStateError) Error() string { return "sqlstate " + e.state }

func (e sqlStateError) SQLState() string { return e.state }

// TestIsRetryableClassifiesPostgresStates 断言可重试分类与上游 1062 / 1205 / 1213 的 PostgreSQL 对应物一致。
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

// TestRejectsIdentifiersOver191Bytes 对齐上游 `VARCHAR(191)`：
// 191 字节放行，192 字节返回 typed ErrTooLong。
func TestRejectsIdentifiersOver191Bytes(t *testing.T) {
	if err := validateIdentifier("id", strings.Repeat("a", 191)); err != nil {
		t.Fatalf("191 bytes rejected: %v", err)
	}
	if err := validateIdentifier("id", strings.Repeat("a", 192)); !errors.Is(err, ErrTooLong) {
		t.Fatalf("192 bytes = %v, want ErrTooLong", err)
	}
}

// TestCountsTimeoutIsLongerThanQueryTimeout 锁定 3e00224 的 admin counts 预算：
// 全表 COUNT 的 60s 必须严于普通语句的 10s。
func TestCountsTimeoutIsLongerThanQueryTimeout(t *testing.T) {
	if CountsTimeout <= QueryTimeout {
		t.Fatalf("CountsTimeout = %v, want > QueryTimeout %v", CountsTimeout, QueryTimeout)
	}
}
