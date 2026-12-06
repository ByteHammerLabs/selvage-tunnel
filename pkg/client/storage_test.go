package client

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoragePendingThenIdentityRoundTrip(t *testing.T) {
	storage := NewStorage(t.TempDir())
	pending := &PendingIdentity{
		ID: "demo", Hostname: "demo.selvage-tunnel.example", Token: "token",
		PrivateKey: "KEY", CSR: "CSR",
	}
	if err := storage.SavePending("default", pending); err != nil {
		t.Fatalf("SavePending: %v", err)
	}
	loadedPending, err := storage.LoadPending("default")
	if err != nil || loadedPending == nil || *loadedPending != *pending {
		t.Fatalf("LoadPending = %+v, %v; want %+v", loadedPending, err, pending)
	}
	if identity, err := storage.Load("default"); err != nil || identity != nil {
		t.Fatalf("Load = %+v, %v; want nil, nil", identity, err)
	}

	identity := &Identity{
		ID: "demo", Hostname: "demo.selvage-tunnel.example", Token: "token",
		PrivateKey: "KEY", Certificate: "CERT", Chain: "CHAIN",
		CertificateExpiry: "2099-01-01T00:00:00.000Z",
	}
	if err := storage.Save("default", identity); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := storage.Load("default")
	if err != nil || loaded == nil || *loaded != *identity {
		t.Fatalf("Load = %+v, %v; want %+v", loaded, err, identity)
	}
	if pending, err := storage.LoadPending("default"); err != nil || pending != nil {
		t.Fatalf("LoadPending = %+v, %v; want nil", pending, err)
	}
	profiles, err := storage.Profiles()
	if err != nil || len(profiles) != 1 || profiles[0] != "default" {
		t.Fatalf("Profiles = %v, %v; want [default]", profiles, err)
	}
	info, err := os.Stat(filepath.Join(storage.Root(), "default"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("profile dir mode = %o, want 700", info.Mode().Perm())
	}
	for _, name := range []string{"token", "private-key.pem"} {
		info, err := os.Stat(filepath.Join(storage.Root(), "default", name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 600", name, info.Mode().Perm())
		}
	}
	if err := storage.Remove("default"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if profiles, err := storage.Profiles(); err != nil || len(profiles) != 0 {
		t.Fatalf("Profiles after Remove = %v, %v", profiles, err)
	}
}

func TestStorageRejectsInvalidProfiles(t *testing.T) {
	storage := NewStorage(t.TempDir())
	if _, err := storage.Load("../etc"); err == nil {
		t.Fatal("Load accepted an invalid profile")
	}
}

func TestStorageReportsCorruptJSON(t *testing.T) {
	storage := NewStorage(t.TempDir())
	dir := filepath.Join(storage.Root(), "default")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tunnel.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := storage.Load("default")
	var corrupt *CorruptError
	if !errors.As(err, &corrupt) {
		t.Fatalf("Load error = %v, want CorruptError", err)
	}
}

func TestProvisionGeneratesValidCSR(t *testing.T) {
	generated, err := generateKeyAndCSR("demo.selvage-tunnel.example")
	if err != nil {
		t.Fatalf("generateKeyAndCSR: %v", err)
	}
	if !strings.HasPrefix(generated.privateKey, "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("private key = %q", generated.privateKey)
	}
	if !strings.HasPrefix(generated.csr, "-----BEGIN CERTIFICATE REQUEST-----") {
		t.Fatalf("CSR = %q", generated.csr)
	}
	block, _ := pem.Decode([]byte(generated.csr))
	if block == nil {
		t.Fatal("CSR is not PEM")
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificateRequest: %v", err)
	}
	if request.Subject.CommonName != "demo.selvage-tunnel.example" {
		t.Fatalf("CN = %q", request.Subject.CommonName)
	}
	if len(request.DNSNames) != 2 || request.DNSNames[0] != "demo.selvage-tunnel.example" || request.DNSNames[1] != "*.demo.selvage-tunnel.example" {
		t.Fatalf("DNSNames = %v", request.DNSNames)
	}
	if err := request.CheckSignature(); err != nil {
		t.Fatalf("CheckSignature: %v", err)
	}
}

func TestLoadTightensOldPermissions(t *testing.T) {
	storage := NewStorage(t.TempDir())
	identity := &Identity{
		ID: "demo", Hostname: "demo.selvage-tunnel.example", Token: "token",
		PrivateKey: "KEY", Certificate: "CERT", Chain: "CHAIN",
		CertificateExpiry: "2099-01-01T00:00:00.000Z",
	}
	if err := storage.Save("default", identity); err != nil {
		t.Fatalf("Save: %v", err)
	}
	profileDir := filepath.Join(storage.Root(), "default")
	if err := os.Chmod(storage.Root(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"token", "private-key.pem", "certificate.pem", "chain.pem", "tunnel.json"} {
		if err := os.Chmod(filepath.Join(profileDir, name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := storage.Load("default"); err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, path := range []string{storage.Root(), profileDir} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode = %v, %v; want 700", path, info, err)
		}
	}
	for _, name := range []string{"token", "private-key.pem", "certificate.pem", "chain.pem", "tunnel.json"} {
		path := filepath.Join(profileDir, name)
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v, %v; want 600", path, info, err)
		}
	}
}

func TestLoadRejectsSymlinkIdentityFile(t *testing.T) {
	storage := NewStorage(t.TempDir())
	identity := &Identity{
		ID: "demo", Hostname: "demo.selvage-tunnel.example", Token: "token",
		PrivateKey: "KEY", Certificate: "CERT", Chain: "CHAIN",
		CertificateExpiry: "2099-01-01T00:00:00.000Z",
	}
	if err := storage.Save("default", identity); err != nil {
		t.Fatalf("Save: %v", err)
	}
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte("do not touch"), 0o644); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(storage.Root(), "default", "token")
	if err := os.Remove(token); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, token); err != nil {
		t.Fatal(err)
	}
	_, err := storage.Load("default")
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("Load error = %v, want a symlink rejection", err)
	}
	info, statErr := os.Stat(target)
	if statErr != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("symlink target mode = %v, %v; want unchanged 644", info, statErr)
	}
}

func TestStorageRejectsEmptyIdentityFile(t *testing.T) {
	storage := NewStorage(t.TempDir())
	pending := &PendingIdentity{ID: "demo", Hostname: "demo.selvage-tunnel.example", Token: "token", PrivateKey: "KEY", CSR: "CSR"}
	if err := storage.SavePending("default", pending); err != nil {
		t.Fatalf("SavePending: %v", err)
	}
	dir := filepath.Join(storage.Root(), "default")
	if err := os.WriteFile(filepath.Join(dir, "pending.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.LoadPending("default"); err == nil {
		t.Fatal("LoadPending accepted an empty pending identity")
	}
	identity := &Identity{ID: "demo", Hostname: "demo.selvage-tunnel.example", Token: "token", PrivateKey: "KEY", Certificate: "CERT", Chain: "CHAIN"}
	if err := storage.Save("default", identity); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tunnel.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Load("default"); err == nil {
		t.Fatal("Load accepted an empty tunnel identity")
	}
}
