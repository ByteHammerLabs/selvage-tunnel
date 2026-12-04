//go:build unix

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// createPrivateDir 对齐上游 `private::create_dir`：0700，存在则收紧。
func createPrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return restrict(dir, 0o700)
}

// writePrivate 对齐上游 `private::write`：0600 覆盖写。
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

// openPrivateAppend 对齐上游 `private::open_append`：0600 追加。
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

// restrict 对齐上游 `private::restrict`：存在且 group/other 有权限则收紧。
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

// tighten 对齐上游 `private::tighten`：把旧版本留下的 world-readable 文件收紧。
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
