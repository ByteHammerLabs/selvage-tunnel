//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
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
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tmp-") {
			t.Fatalf("temporary file left behind: %s", entry.Name())
		}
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

func TestTightenCoversStorageAndIdentityFiles(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(root, "run"))
	profile := "default"
	dataRoot := filepath.Join(root, "data")
	profileDir := filepath.Join(dataRoot, profile)
	p2pDir := filepath.Join(dataRoot, "p2p")
	stateDir := filepath.Join(root, "state", "selvage-tunnel", profile)
	configDir := filepath.Join(root, "config", "selvage-tunnel")
	for _, dir := range []string{dataRoot, profileDir, p2pDir, stateDir, configDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := []string{
		filepath.Join(configDir, profile+".toml"),
		filepath.Join(stateDir, "daemon.log"),
		filepath.Join(stateDir, "last-error.json"),
		filepath.Join(profileDir, "token"),
		filepath.Join(profileDir, "private-key.pem"),
		filepath.Join(profileDir, "certificate.pem"),
		filepath.Join(profileDir, "chain.pem"),
		filepath.Join(profileDir, "pending.json"),
		filepath.Join(profileDir, "tunnel.json"),
		filepath.Join(p2pDir, "identity.key"),
		filepath.Join(p2pDir, "identity.pem"),
		filepath.Join(p2pDir, "trust.json"),
	}
	for _, file := range files {
		if err := os.WriteFile(file, []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tighten(profile, dataRoot)
	for _, dir := range []string{dataRoot, profileDir, p2pDir, stateDir, configDir} {
		info, err := os.Stat(dir)
		if err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode = %v, %v; want 700", dir, info, err)
		}
	}
	for _, file := range files {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v, %v; want 600", file, info, err)
		}
	}
}

func TestTightenDoesNotFollowSymlinks(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(root, "run"))
	dataRoot := filepath.Join(root, "data")
	profileDir := filepath.Join(dataRoot, "default")
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "outside")
	if err := os.WriteFile(target, []byte("do not touch"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(profileDir, "token")); err != nil {
		t.Fatal(err)
	}
	tighten("default", dataRoot)
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("symlink target mode = %v, %v; want unchanged 644", info, err)
	}
}
