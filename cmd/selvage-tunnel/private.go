//go:build unix

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// createPrivateDir creates a directory with mode 0700 and tightens an existing directory.
func createPrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return restrict(dir, 0o700)
}

// writePrivate overwrites a file with mode 0600.
// writePrivate writes a private file atomically: temp file, fsync, rename.
func writePrivate(path string, content []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := file.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = file.Close()
			_ = os.Remove(name)
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if _, err := file.Write(content); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if directory, err := os.Open(filepath.Dir(path)); err != nil {
		return err
	} else {
		if err := directory.Sync(); err != nil {
			_ = directory.Close()
			return err
		}
		if err := directory.Close(); err != nil {
			return err
		}
	}
	cleanup = false
	return nil
}

// openPrivateAppend opens a file for append with mode 0600.
func openPrivateAppend(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

// restrict tightens an existing path when group or other permissions are set.
func restrict(path string, mode fs.FileMode) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to tighten symlink %q", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return os.Chmod(path, mode)
	}
	return nil
}

// tighten tightens world-readable files left by older versions. dataRoot is the
// active brand's data directory; it contains profile identities and the
// optional P2P identity/trust files.
func tighten(profile, dataRoot string) {
	config := configPath(profile)
	paths := controlPaths(profile)
	directories := []string{
		filepath.Dir(config),
		filepath.Dir(filepath.Dir(paths.Log)),
		filepath.Dir(paths.Log),
	}
	files := []string{config, paths.Log, paths.LastError}
	if dataRoot != "" {
		profileDir := filepath.Join(dataRoot, profile)
		p2pDir := filepath.Join(dataRoot, "p2p")
		directories = append(directories, dataRoot, profileDir, p2pDir)
		for _, name := range []string{
			"token", "private-key.pem", "certificate.pem", "chain.pem",
			"pending.json", "tunnel.json",
		} {
			files = append(files, filepath.Join(profileDir, name))
		}
		for _, name := range []string{"identity.key", "identity.pem", "trust.json"} {
			files = append(files, filepath.Join(p2pDir, name))
		}
	}
	for _, directory := range directories {
		if directory != "" {
			_ = restrict(directory, 0o700)
		}
	}
	for _, file := range files {
		_ = restrict(file, 0o600)
	}
}
