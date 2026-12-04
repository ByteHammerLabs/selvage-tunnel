//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCreatesAndTightensOwnerOnlyPaths(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "nested")
	if err := createPrivateDir(dir); err != nil {
		t.Fatalf("createPrivateDir: %v", err)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %v, %v", info, err)
	}
	file := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(file, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(file, []byte("new")); err != nil {
		t.Fatalf("writePrivate: %v", err)
	}
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %v, %v", info, err)
	}
	content, _ := os.ReadFile(file)
	if string(content) != "new" {
		t.Fatalf("content = %q", content)
	}
	log := filepath.Join(dir, "daemon.log")
	if err := os.WriteFile(log, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	handle, err := openPrivateAppend(log)
	if err != nil {
		t.Fatalf("openPrivateAppend: %v", err)
	}
	_ = handle.Close()
	if info, _ := os.Stat(log); info.Mode().Perm() != 0o600 {
		t.Fatalf("log mode = %o, want 600", info.Mode().Perm())
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := createPrivateDir(dir); err != nil {
		t.Fatalf("createPrivateDir again: %v", err)
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode after tighten = %o, want 700", info.Mode().Perm())
	}
}
