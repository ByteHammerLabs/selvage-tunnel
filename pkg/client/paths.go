package client

import (
	"os"
	"path/filepath"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// home returns the user's home directory, falling back to the system temporary directory when HOME is empty.
func home() string {
	if value := os.Getenv("HOME"); value != "" {
		return value
	}
	return os.TempDir()
}

// xdg returns the value of an XDG environment variable when non-empty, otherwise home/fallback...
func xdg(variable string, fallback ...string) string {
	if value := os.Getenv(variable); value != "" {
		return value
	}
	path := home()
	for _, part := range fallback {
		path = filepath.Join(path, part)
	}
	return path
}

// DataDir returns the active brand's data directory.
func DataDir() string { return dataDirFor(protocol.MustLoadBrand(os.LookupEnv)) }

// ConfigDir returns the active brand's config directory.
func ConfigDir() string { return configDirFor(protocol.MustLoadBrand(os.LookupEnv)) }

// StateDir returns the active brand's state directory.
func StateDir() string { return stateDirFor(protocol.MustLoadBrand(os.LookupEnv)) }

// RuntimeDir returns the active brand's runtime directory.
func RuntimeDir() string { return runtimeDirFor(protocol.MustLoadBrand(os.LookupEnv)) }

func dataDirFor(brand protocol.Brand) string {
	return filepath.Join(xdg("XDG_DATA_HOME", ".local", "share"), brand.StorageDir)
}

func configDirFor(brand protocol.Brand) string {
	return filepath.Join(xdg("XDG_CONFIG_HOME", ".config"), brand.StorageDir)
}

func stateDirFor(brand protocol.Brand) string {
	return filepath.Join(xdg("XDG_STATE_HOME", ".local", "state"), brand.StorageDir)
}

func runtimeDirFor(brand protocol.Brand) string {
	if value := os.Getenv("XDG_RUNTIME_DIR"); value != "" {
		return filepath.Join(value, brand.StorageDir)
	}
	return filepath.Join(os.TempDir(), brand.StorageDir+"-"+currentUID())
}
