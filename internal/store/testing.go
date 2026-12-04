// Package store 的测试脚手架：TestStore 对齐上游 store::test_store（#[doc(hidden)]，
// 同样放在生产 crate 里而不是集成测试里），供本包与 internal/service 的库级用例复用。
//
// Go 侧需要 *testing.T 才能注册清理，因此放在非 _test.go 文件里。
package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"
)

// TestDatabaseURL 建一个空的测试库并返回它的 URL，对齐上游 store::test_database_url
// （server.rs 的 TestServer 用它建库并允许同一个库重启）；TEST_DATABASE_URL 未设置时跳过，
// 跳过语义与上游一致（上游同样在该变量缺失时直接返回 None）。
func TestDatabaseURL(t *testing.T) string {
	t.Helper()
	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		t.Skip("skipping: TEST_DATABASE_URL is not set (a PostgreSQL URL whose user may create databases, " +
			"e.g. postgres://postgres:password@127.0.0.1:5432/selvage-tunnel; see the repository README)")
	}
	name := testDatabaseName(t)
	admin, err := Connect(base, 1)
	if err != nil {
		t.Fatalf("connecting to TEST_DATABASE_URL: %v", err)
	}
	if err := admin.gorm.Exec("CREATE DATABASE " + name).Error; err != nil {
		t.Fatalf("creating a test database: %v", err)
	}
	if err := admin.Close(); err != nil {
		t.Fatalf("closing the admin connection: %v", err)
	}
	t.Cleanup(func() { dropTestDatabase(t, base, name) })
	return databaseURL(t, base, name)
}

// TestStore 打开一个空数据库并迁移，对齐上游 test_store。
func TestStore(t *testing.T) *Postgres {
	t.Helper()
	store, err := Open(context.Background(), TestDatabaseURL(t))
	if err != nil {
		t.Fatalf("migrating the test database: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Logf("closing the store: %v", err)
		}
	})
	return store
}

// testDatabaseName 生成一个只含小写十六进制字符的库名，便于直接内联进 DDL。
func testDatabaseName(t *testing.T) string {
	t.Helper()
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("generating a database name: %v", err)
	}
	return "ot_test_" + hex.EncodeToString(raw[:])
}

// databaseURL 把 TEST_DATABASE_URL 的库名替换为新库。
func databaseURL(t *testing.T, base, name string) string {
	t.Helper()
	parsed, err := url.Parse(base)
	if err != nil {
		t.Fatalf("TEST_DATABASE_URL is not a URL: %v", err)
	}
	parsed.Path = "/" + name
	return parsed.String()
}

// dropTestDatabase 删除测试库，忽略失败（连接可能仍在关闭中）。
func dropTestDatabase(t *testing.T, base, name string) {
	t.Helper()
	admin, err := Connect(base, 1)
	if err != nil {
		t.Logf("dropping the test database: %v", err)
		return
	}
	defer func() { _ = admin.Close() }()
	if err := admin.gorm.Exec("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)").Error; err != nil {
		t.Logf("dropping the test database: %v", err)
	}
}

// TestJobRow 对齐上游 `上游 server tests acme.rs` 的 `job_row`：
// 直查一条 job 的 status 与 attempts（上游用 sqlx::MySqlPool；Go 用 gorm + PostgreSQL，ADR-004）。
func TestJobRow(t *testing.T, store *Postgres, certificateID string) (string, int) {
	t.Helper()
	var status string
	var attempts int
	row := store.gorm.Raw("SELECT status, attempts FROM jobs WHERE certificate_id = $1", certificateID).Row()
	if err := row.Scan(&status, &attempts); err != nil {
		t.Fatalf("reading the job row for %s: %v", certificateID, err)
	}
	return status, attempts
}
