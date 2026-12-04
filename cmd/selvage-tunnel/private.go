//go:build unix

package main

import (
	"errors"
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
func writePrivate(path string, content []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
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
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return os.Chmod(path, mode)
	}
	return nil
}

// tighten tightens world-readable files left by older versions.
func tighten(profile string) {
	config := configPath(profile)
	paths := controlPaths(profile)
	directories := []string{
		filepath.Dir(config),
		filepath.Dir(filepath.Dir(paths.Log)),
		filepath.Dir(paths.Log),
	}
	for _, directory := range directories {
		if directory != "" {
			_ = restrict(directory, 0o700)
		}
	}
	for _, file := range []string{config, paths.Log, paths.LastError} {
		_ = restrict(file, 0o600)
	}
}
