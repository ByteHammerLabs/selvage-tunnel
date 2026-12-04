// Test scaffolding for package store: helpers such as TestStore open a migrated empty
// database and are shared by this package and internal/service library-level tests.
//
// They live in a non-_test.go file because Go needs *testing.T to register cleanup.
package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"
)

// TestDatabaseURL creates an empty test database and returns its URL; the same database can be reopened.
// It skips when TEST_DATABASE_URL is not set.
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

// TestStore opens an empty database and migrates it.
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

// testDatabaseName generates a database name containing only lowercase hex characters, safe to inline in DDL.
func testDatabaseName(t *testing.T) string {
	t.Helper()
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("generating a database name: %v", err)
	}
	return "ot_test_" + hex.EncodeToString(raw[:])
}

// databaseURL replaces the database name in TEST_DATABASE_URL with the new database.
func databaseURL(t *testing.T, base, name string) string {
	t.Helper()
	parsed, err := url.Parse(base)
	if err != nil {
		t.Fatalf("TEST_DATABASE_URL is not a URL: %v", err)
	}
	parsed.Path = "/" + name
	return parsed.String()
}

// dropTestDatabase deletes the test database, ignoring failures (connections may still be closing).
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

// TestJobRow reads a job's status and attempts directly from the database.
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
