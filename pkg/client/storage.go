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

// tunnelFile 对齐上游 `struct TunnelFile`（serde camelCase）。
type tunnelFile struct {
	ID                string `json:"id"`
	Hostname          string `json:"hostname"`
	CertificateExpiry string `json:"certificateExpiry"`
}

// pendingFile 对齐上游 `struct PendingFile`。
type pendingFile struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	CSR      string `json:"csr"`
}

// Storage 对齐上游 `struct Storage`：`$XDG_DATA_HOME/<brand>` 下的 identities。
type Storage struct{ root string }

// NewStorage 对齐上游 `Storage::at(root)`。
func NewStorage(root string) *Storage { return &Storage{root: root} }

// DefaultStorage 对齐上游 `Storage::default()` / `Storage::xdg()`。
func DefaultStorage() *Storage { return NewStorage(DataDir()) }

// DefaultStorageForBrand returns a storage rooted at the brand's data dir.
func DefaultStorageForBrand(brand protocol.Brand) *Storage {
	return NewStorage(dataDirFor(brand))
}

// Root 返回存储根目录。
func (s *Storage) Root() string { return s.root }

// ProfileDir 校验 profile 名并返回目录。
func (s *Storage) profileDir(profile string) (string, error) {
	if !protocol.IsValidProfile(profile) {
		return "", invalid("invalid profile name '%s': use lowercase letters, numbers, and hyphens", profile)
	}
	return filepath.Join(s.root, profile), nil
}

// Profiles 对齐上游 `profiles()`：只返回合法 profile 名的目录，按名称排序。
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

// Load 对齐上游 `load(profile)`：没有 tunnel.json 时返回 (nil, nil)。
func (s *Storage) Load(profile string) (*Identity, error) {
	dir, err := s.profileDir(profile)
	if err != nil {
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
	return &Identity{
		ID:                file.ID,
		Hostname:          file.Hostname,
		Token:             strings.TrimSpace(*token),
		PrivateKey:        *privateKey,
		Certificate:       *certificate,
		Chain:             *chain,
		CertificateExpiry: file.CertificateExpiry,
	}, nil
}

// LoadPending 对齐上游 `load_pending(profile)`。
func (s *Storage) LoadPending(profile string) (*PendingIdentity, error) {
	dir, err := s.profileDir(profile)
	if err != nil {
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
	return &PendingIdentity{
		ID:         file.ID,
		Hostname:   file.Hostname,
		Token:      strings.TrimSpace(*token),
		PrivateKey: *privateKey,
		CSR:        file.CSR,
	}, nil
}

// SavePending 对齐上游 `save_pending`：token 带换行，私钥与 pending.json 0600。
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

// Save 对齐上游 `save`：写全部 identity 文件并删除 pending.json。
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

// Remove 对齐上游 `remove(profile)`：删除整个 profile 目录。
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

// StoredIdentity 是 `Storage.List()` 的一项，对齐上游 `(String, Identity)`。
type StoredIdentity struct {
	Profile  string
	Identity *Identity
}

// List 对齐上游 `list()`：所有有完整 identity 的 profile。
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

// ensureDir 创建 profile 目录并收紧到 0700。
func (s *Storage) ensureDir(profile string) (string, error) {
	dir, err := s.profileDir(profile)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", ioError("creating "+dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", ioError("creating "+dir, err)
	}
	return dir, nil
}

// prettyJSON 对齐上游 `serde_json::to_vec_pretty` + 末尾换行。
func prettyJSON(value any) ([]byte, error) {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// readOptional 对齐上游 `read_optional`：不存在返回 (nil, nil)。
func readOptional(path string) (*string, error) {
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

// readJSON 对齐上游 `read_json`：缺失返回 (nil, nil)，坏 JSON 返回 CorruptError。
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

// writeSecret 对齐上游 `write_secret`：同目录临时文件 + 0600 + fsync + rename。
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
