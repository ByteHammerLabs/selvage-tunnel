package p2p

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// IdentityFingerprintLength is the number of base32 characters in a peer
// identity fingerprint.
const IdentityFingerprintLength = 26

// Identity is a persistent Ed25519 peer identity. The certificate is a
// self-signed CA; each session leaf is signed by it. The fingerprint is the
// short, human-comparable identity used by TOFU/SAS.
type Identity struct {
	Private        ed25519.PrivateKey
	Public         ed25519.PublicKey
	Certificate    *x509.Certificate
	CertificateDER []byte
	Fingerprint    string
}

// ValidIdentityFingerprint reports whether value is a canonical 26-character
// peer identity fingerprint.
func ValidIdentityFingerprint(value string) bool {
	if len(value) != IdentityFingerprintLength {
		return false
	}
	for index := 0; index < len(value); index++ {
		if !isCodeCharacter(value[index]) {
			return false
		}
	}
	return true
}

// IdentityFingerprint returns the short fingerprint of an identity CA.
func IdentityFingerprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	encoding := base32.NewEncoding(CodeAlphabet).WithPadding(base32.NoPadding)
	return encoding.EncodeToString(sum[:16])
}

// NewIdentity creates a fresh Ed25519 identity CA.
func NewIdentity() (*Identity, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "opentunnel-p2p-identity"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Identity{
		Private:        private,
		Public:         public,
		Certificate:    cert,
		CertificateDER: der,
		Fingerprint:    IdentityFingerprint(cert),
	}, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

// LoadOrCreateIdentity loads identity.key/identity.pem from dir, creating them
// on first use. The directory is 0700 and both files are 0600.
func LoadOrCreateIdentity(dir string) (*Identity, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dir, "identity.key")
	certPath := filepath.Join(dir, "identity.pem")
	keyPEM, keyErr := os.ReadFile(keyPath)
	certPEM, certErr := os.ReadFile(certPath)
	switch {
	case keyErr == nil && certErr == nil:
		return parseIdentity(keyPEM, certPEM)
	case errors.Is(keyErr, os.ErrNotExist) && errors.Is(certErr, os.ErrNotExist):
		identity, err := NewIdentity()
		if err != nil {
			return nil, err
		}
		if err := writeAtomic(keyPath, encodePrivate(identity.Private), 0o600); err != nil {
			return nil, err
		}
		if err := writeAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.CertificateDER}), 0o600); err != nil {
			return nil, err
		}
		return identity, nil
	default:
		return nil, errors.New("p2p: incomplete peer identity files")
	}
}

func parseIdentity(keyPEM, certPEM []byte) (*Identity, error) {
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("p2p: invalid identity key PEM")
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, err
	}
	private, ok := keyAny.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("p2p: identity key is not Ed25519")
	}
	public, ok := private.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("p2p: identity public key is not Ed25519")
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, errors.New("p2p: invalid identity certificate PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, err
	}
	stored, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !stored.Equal(public) {
		return nil, errors.New("p2p: identity key does not match certificate")
	}
	return &Identity{
		Private:        private,
		Public:         public,
		Certificate:    cert,
		CertificateDER: cert.Raw,
		Fingerprint:    IdentityFingerprint(cert),
	}, nil
}

func encodePrivate(private ed25519.PrivateKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".p2p-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := temp.Chmod(mode); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// SessionCertificate creates an ephemeral leaf signed by the identity CA. The
// returned chain is [leaf, identity CA]; v3 peers verify it manually.
func (i *Identity) SessionCertificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "opentunnel-p2p-session"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, i.Certificate, &key.PublicKey, i.Private)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der, i.CertificateDER},
		PrivateKey:  key,
		Leaf:        leaf,
	}, nil
}

// TrustEntry is one TOFU-pinned peer identity.
type TrustEntry struct {
	Name        string    `json:"name,omitempty"`
	Fingerprint string    `json:"fingerprint"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
}

// TrustStore is a local TOFU store. It is safe for concurrent use.
type TrustStore struct {
	path    string
	mu      sync.Mutex
	entries map[string]TrustEntry
}

type trustFile struct {
	Entries map[string]TrustEntry `json:"entries"`
}

// LoadTrustStore loads (or creates an empty) trust store at path.
func LoadTrustStore(path string) (*TrustStore, error) {
	store := &TrustStore{path: path, entries: make(map[string]TrustEntry)}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return store, nil
	}
	var file trustFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	for fingerprint, entry := range file.Entries {
		entry.Fingerprint = fingerprint
		store.entries[fingerprint] = entry
	}
	return store, nil
}

// Check enforces TOFU: a known fingerprint is updated, a new one is pinned.
// It returns known=false when the peer was newly pinned.
func (t *TrustStore) Check(fingerprint, name string) (bool, error) {
	if fingerprint == "" {
		return false, errors.New("p2p: empty peer fingerprint")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	entry, known := t.entries[fingerprint]
	if known {
		entry.LastSeen = now
		if name != "" {
			entry.Name = name
		}
		t.entries[fingerprint] = entry
		return true, t.saveLocked()
	}
	t.entries[fingerprint] = TrustEntry{Name: name, Fingerprint: fingerprint, FirstSeen: now, LastSeen: now}
	return false, t.saveLocked()
}

// Add pins a fingerprint explicitly.
func (t *TrustStore) Add(fingerprint, name string) error {
	_, err := t.Check(fingerprint, name)
	return err
}

// Remove removes a pinned fingerprint.
func (t *TrustStore) Remove(fingerprint string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, fingerprint)
	return t.saveLocked()
}

// List returns entries sorted by fingerprint.
func (t *TrustStore) List() []TrustEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]TrustEntry, 0, len(t.entries))
	for _, entry := range t.entries {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Fingerprint < out[j].Fingerprint })
	return out
}

// Known reports whether fingerprint is pinned.
func (t *TrustStore) Known(fingerprint string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.entries[fingerprint]
	return ok
}

func (t *TrustStore) saveLocked() error {
	file := trustFile{Entries: t.entries}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(t.path, append(data, '\n'), 0o600)
}

// Verifier checks a v3 peer certificate chain and enforces TOFU/expected
// identity. It is used as tls.Config.VerifyPeerCertificate.
type Verifier struct {
	trust    *TrustStore
	expected string
	peer     string
	newPeer  bool
}

// NewVerifier creates a peer identity verifier.
func NewVerifier(trust *TrustStore, expected string) *Verifier {
	return &Verifier{trust: trust, expected: expected}
}

// VerifyPeerCertificate validates [leaf, identity CA] and pins the identity.
func (v *Verifier) VerifyPeerCertificate(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	if len(rawCerts) < 2 {
		return errors.New("p2p: peer did not present an identity chain")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("p2p: parsing peer leaf: %w", err)
	}
	identity, err := x509.ParseCertificate(rawCerts[1])
	if err != nil {
		return fmt.Errorf("p2p: parsing peer identity: %w", err)
	}
	if !identity.IsCA || identity.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("p2p: peer identity is not a CA")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return errors.New("p2p: peer leaf certificate is outside its validity window")
	}
	if now.Before(identity.NotBefore) || now.After(identity.NotAfter) {
		return errors.New("p2p: peer identity certificate is outside its validity window")
	}
	if err := leaf.CheckSignatureFrom(identity); err != nil {
		return fmt.Errorf("p2p: peer leaf is not signed by identity: %w", err)
	}
	if err := identity.CheckSignatureFrom(identity); err != nil {
		return fmt.Errorf("p2p: peer identity is not self-signed: %w", err)
	}
	fingerprint := IdentityFingerprint(identity)
	if v.expected != "" && fingerprint != v.expected {
		return fmt.Errorf("p2p: peer identity %s does not match expected %s", fingerprint, v.expected)
	}
	if v.trust == nil {
		return errors.New("p2p: peer trust store is missing")
	}
	known, err := v.trust.Check(fingerprint, "")
	if err != nil {
		return fmt.Errorf("p2p: pinning peer identity: %w", err)
	}
	v.peer = fingerprint
	v.newPeer = !known
	return nil
}

// PeerFingerprint returns the verified peer identity fingerprint.
func (v *Verifier) PeerFingerprint() string { return v.peer }

// NewPeer reports whether the peer identity was first seen in this handshake.
func (v *Verifier) NewPeer() bool { return v.newPeer }

// TLSConfig builds a v3 TLS config with an ephemeral leaf and mutual identity
// verification. server=true is used by the accepting side (relay TLS server /
// QUIC listener).
func TLSConfig(identity *Identity, trust *TrustStore, expected, alpn string, server bool) (*tls.Config, *Verifier, error) {
	if identity == nil {
		return nil, nil, errors.New("p2p: local identity is missing")
	}
	if trust == nil {
		return nil, nil, errors.New("p2p: trust store is missing")
	}
	chain, err := identity.SessionCertificate()
	if err != nil {
		return nil, nil, err
	}
	verifier := NewVerifier(trust, expected)
	config := &tls.Config{
		Certificates:          []tls.Certificate{chain},
		NextProtos:            []string{alpn},
		MinVersion:            tls.VersionTLS13,
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: verifier.VerifyPeerCertificate,
	}
	if server {
		config.ClientAuth = tls.RequireAnyClientCert
	}
	return config, verifier, nil
}
