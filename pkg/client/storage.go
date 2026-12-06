package client

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// tunnelFile is the on-disk tunnel record (camelCase JSON keys).
type tunnelFile struct {
	ID                string `json:"id"`
	Hostname          string `json:"hostname"`
	CertificateExpiry string `json:"certificateExpiry"`
}

// pendingFile is the on-disk pending identity record.
type pendingFile struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	CSR      string `json:"csr"`
}

// Storage stores identities under `$XDG_DATA_HOME/<brand>`.
type Storage struct{ root string }

// NewStorage returns a Storage rooted at root.
func NewStorage(root string) *Storage { return &Storage{root: root} }

// DefaultStorage returns a Storage rooted at the XDG data directory.
func DefaultStorage() *Storage { return NewStorage(DataDir()) }

// DefaultStorageForBrand returns a storage rooted at the brand's data dir.
func DefaultStorageForBrand(brand protocol.Brand) *Storage {
	return NewStorage(dataDirFor(brand))
}

// Root returns the storage root directory.
func (s *Storage) Root() string { return s.root }

// profileDir validates a profile name and returns its directory.
func (s *Storage) profileDir(profile string) (string, error) {
	if !protocol.IsValidProfile(profile) {
		return "", invalid("invalid profile name '%s': use lowercase letters, numbers, and hyphens", profile)
	}
	return filepath.Join(s.root, profile), nil
}

// Profiles lists directories with valid profile names, sorted by name.
func (s *Storage) Profiles() ([]string, error) {
	entries, err := os.ReadDir(s.root)
	if errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, ioError("listing "+s.root, err)
	}
	profiles := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if protocol.IsValidProfile(name) {
			profiles = append(profiles, name)
		}
	}
	sort.Strings(profiles)
	return profiles, nil
}

// Load loads a profile's identity and returns (nil, nil) when tunnel.json does not exist.
func (s *Storage) Load(profile string) (*Identity, error) {
	dir, err := s.profileDir(profile)
	if err != nil {
		return nil, err
	}
	if err := s.tightenProfile(dir); err != nil {
		return nil, err
	}
	file, err := readJSON[tunnelFile](filepath.Join(dir, "tunnel.json"))
	if err != nil || file == nil {
		return nil, err
	}
	token, err := readOptional(filepath.Join(dir, "token"))
	if err != nil {
		return nil, err
	}
	privateKey, err := readOptional(filepath.Join(dir, "private-key.pem"))
	if err != nil {
		return nil, err
	}
	certificate, err := readOptional(filepath.Join(dir, "certificate.pem"))
	if err != nil {
		return nil, err
	}
	chain, err := readOptional(filepath.Join(dir, "chain.pem"))
	if err != nil {
		return nil, err
	}
	if token == nil || privateKey == nil || certificate == nil || chain == nil {
		return nil, invalid("incomplete tunnel identity for '%s'", profile)
	}
	identity := &Identity{
		ID:                strings.TrimSpace(file.ID),
		Hostname:          strings.TrimSpace(file.Hostname),
		Token:             strings.TrimSpace(*token),
		PrivateKey:        *privateKey,
		Certificate:       *certificate,
		Chain:             *chain,
		CertificateExpiry: file.CertificateExpiry,
	}
	if identity.ID == "" || identity.Hostname == "" || identity.Token == "" ||
		strings.TrimSpace(identity.PrivateKey) == "" || strings.TrimSpace(identity.Certificate) == "" {
		return nil, invalid("incomplete tunnel identity for '%s'", profile)
	}
	return identity, nil
}

// LoadPending loads a profile's pending identity.
func (s *Storage) LoadPending(profile string) (*PendingIdentity, error) {
	dir, err := s.profileDir(profile)
	if err != nil {
		return nil, err
	}
	if err := s.tightenProfile(dir); err != nil {
		return nil, err
	}
	file, err := readJSON[pendingFile](filepath.Join(dir, "pending.json"))
	if err != nil || file == nil {
		return nil, err
	}
	token, err := readOptional(filepath.Join(dir, "token"))
	if err != nil {
		return nil, err
	}
	privateKey, err := readOptional(filepath.Join(dir, "private-key.pem"))
	if err != nil {
		return nil, err
	}
	if token == nil || privateKey == nil {
		return nil, invalid("incomplete pending tunnel identity for '%s'", profile)
	}
	pending := &PendingIdentity{
		ID:         strings.TrimSpace(file.ID),
		Hostname:   strings.TrimSpace(file.Hostname),
		Token:      strings.TrimSpace(*token),
		PrivateKey: *privateKey,
		CSR:        file.CSR,
	}
	if pending.ID == "" || pending.Hostname == "" || pending.Token == "" ||
		strings.TrimSpace(pending.PrivateKey) == "" || strings.TrimSpace(pending.CSR) == "" {
		return nil, invalid("incomplete pending tunnel identity for '%s'", profile)
	}
	return pending, nil
}

// SavePending writes the pending identity: the token ends with a newline, and the private key and pending.json are mode 0600.
func (s *Storage) SavePending(profile string, pending *PendingIdentity) error {
	dir, err := s.ensureDir(profile)
	if err != nil {
		return err
	}
	if err := writeSecret(filepath.Join(dir, "token"), []byte(pending.Token+"\n")); err != nil {
		return err
	}
	if err := writeSecret(filepath.Join(dir, "private-key.pem"), []byte(pending.PrivateKey)); err != nil {
		return err
	}
	content, err := prettyJSON(pendingFile{ID: pending.ID, Hostname: pending.Hostname, CSR: pending.CSR})
	if err != nil {
		return err
	}
	return writeSecret(filepath.Join(dir, "pending.json"), content)
}

// Save writes all identity files and removes pending.json.
func (s *Storage) Save(profile string, identity *Identity) error {
	dir, err := s.ensureDir(profile)
	if err != nil {
		return err
	}
	for _, item := range []struct {
		name    string
		content []byte
	}{
		{"token", []byte(identity.Token + "\n")},
		{"private-key.pem", []byte(identity.PrivateKey)},
		{"certificate.pem", []byte(identity.Certificate)},
		{"chain.pem", []byte(identity.Chain)},
	} {
		if err := writeSecret(filepath.Join(dir, item.name), item.content); err != nil {
			return err
		}
	}
	content, err := prettyJSON(tunnelFile{
		ID:                identity.ID,
		Hostname:          identity.Hostname,
		CertificateExpiry: identity.CertificateExpiry,
	})
	if err != nil {
		return err
	}
	if err := writeSecret(filepath.Join(dir, "tunnel.json"), content); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, "pending.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ioError("removing pending.json", err)
	}
	return nil
}

// Remove deletes the entire profile directory.
func (s *Storage) Remove(profile string) error {
	dir, err := s.profileDir(profile)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return ioError("removing "+dir, err)
	}
	return nil
}

// StoredIdentity is one entry from Storage.List.
type StoredIdentity struct {
	Profile  string
	Identity *Identity
}

// List returns all profiles with complete identities.
func (s *Storage) List() ([]StoredIdentity, error) {
	profiles, err := s.Profiles()
	if err != nil {
		return nil, err
	}
	out := make([]StoredIdentity, 0, len(profiles))
	for _, profile := range profiles {
		identity, err := s.Load(profile)
		if err != nil {
			return nil, err
		}
		if identity != nil {
			out = append(out, StoredIdentity{Profile: profile, Identity: identity})
		}
	}
	return out, nil
}

// ensureDir creates the profile directory and tightens it to 0700.
func (s *Storage) ensureDir(profile string) (string, error) {
	dir, err := s.profileDir(profile)
	if err != nil {
		return "", err
	}
	if s.root != "" {
		if err := os.MkdirAll(s.root, 0o700); err != nil {
			return "", ioError("creating "+s.root, err)
		}
		if err := tightenPath(s.root, 0o700); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", ioError("creating "+dir, err)
	}
	if err := tightenPath(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// tightenProfile repairs directory and identity-file permissions left by older
// installations. Symlinks are rejected instead of followed.
func (s *Storage) tightenProfile(dir string) error {
	if s.root != "" {
		if err := tightenPath(s.root, 0o700); err != nil {
			return err
		}
	}
	if err := tightenPath(dir, 0o700); err != nil {
		return err
	}
	for _, name := range []string{
		"token", "private-key.pem", "certificate.pem", "chain.pem",
		"pending.json", "tunnel.json",
	} {
		if err := tightenPath(filepath.Join(dir, name), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func tightenPath(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return ioError("inspecting "+path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ioError("refusing to follow symlink "+path, errors.New("symlink"))
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return ioError("refusing to tighten non-regular path "+path, errors.New("non-regular"))
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, mode); err != nil {
			return ioError("tightening "+path, err)
		}
	}
	return nil
}

// prettyJSON renders indented JSON with a trailing newline.
func prettyJSON(value any) ([]byte, error) {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// readOptional reads a file and returns (nil, nil) when it does not exist.
func readOptional(path string) (*string, error) {
	info, lstatErr := os.Lstat(path)
	if lstatErr == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, ioError("refusing to follow symlink "+path, errors.New("symlink"))
	}
	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ioError("reading "+path, err)
	}
	text := string(content)
	return &text, nil
}

// readJSON reads a JSON file: a missing file returns (nil, nil); invalid JSON returns CorruptError.
func readJSON[T any](path string) (*T, error) {
	content, err := readOptional(path)
	if err != nil || content == nil {
		return nil, err
	}
	var value T
	if err := json.Unmarshal([]byte(*content), &value); err != nil {
		return nil, &CorruptError{Path: path, Err: err}
	}
	return &value, nil
}

// writeSecret writes a secret through a temporary file in the same directory with mode 0600, fsync, and rename.
func writeSecret(path string, content []byte) error {
	dir := filepath.Dir(path)
	temporary, err := os.CreateTemp(dir, "."+filepath.Base(filepath.Dir(dir))+"-tmp-*")
	if err != nil {
		return ioError("writing "+path, err)
	}
	name := temporary.Name()
	cleanup := func() {
		_ = temporary.Close()
		_ = os.Remove(name)
	}
	if err := temporary.Chmod(0o600); err != nil {
		cleanup()
		return ioError("writing "+path, err)
	}
	if _, err := temporary.Write(content); err != nil {
		cleanup()
		return ioError("writing "+path, err)
	}
	if err := temporary.Sync(); err != nil {
		cleanup()
		return ioError("writing "+path, err)
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(name)
		return ioError("writing "+path, err)
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return ioError("writing "+path, err)
	}
	return nil
}
