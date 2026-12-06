//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRefusesRuntimeDirsOtherUsersControl(t *testing.T) {
	root := t.TempDir()
	uid := os.Getuid()

	privateDir := filepath.Join(root, "private")
	if err := os.Mkdir(privateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(privateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkRuntimeDir(privateDir, uid); err != nil {
		t.Fatalf("private dir: %v", err)
	}
	if err := checkRuntimeDir(privateDir, uid+1); err == nil {
		t.Fatal("accepted a directory owned by another user")
	}

	openDir := filepath.Join(root, "open")
	if err := os.Mkdir(openDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(openDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := checkRuntimeDir(openDir, uid); err == nil {
		t.Fatal("accepted a world-accessible directory")
	}

	link := filepath.Join(root, "link")
	if err := os.Symlink(privateDir, link); err != nil {
		t.Fatal(err)
	}
	if err := checkRuntimeDir(link, uid); err == nil {
		t.Fatal("accepted a symlink")
	}
}

func TestControlSocketShortensLongPaths(t *testing.T) {
	runtime := filepath.Join(t.TempDir(), strings.Repeat("x", 50))
	t.Setenv("XDG_RUNTIME_DIR", runtime)
	profile := strings.Repeat("a", 63)
	paths := controlPaths(profile)
	if len(paths.Socket) > 100 {
		t.Fatalf("socket path length = %d: %s", len(paths.Socket), paths.Socket)
	}
	if !strings.HasPrefix(filepath.Base(paths.Socket), "sock-") {
		t.Fatalf("socket name = %q, want a hashed name", filepath.Base(paths.Socket))
	}
}
