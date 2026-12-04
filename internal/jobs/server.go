package jobs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/tls"
)

// ServerCertificates manages the API domain's own certificate:
// issued through the same jobs, renewed 30 days before expiry, and served from memory.
type ServerCertificates struct {
	// Service is the certificate state machine and persistence entry point.
	Service *service.Service
	// Name is the API domain.
	Name string
	// Resolver holds the current certificate in memory.
	Resolver *tls.ServerCertificate
}

// Load loads a stored certificate when one exists.
func (s *ServerCertificates) Load(ctx context.Context) error {
	stored, err := s.Service.Store.ServerCertificate(ctx, s.Name)
	if err != nil {
		return err
	}
	if stored != nil && stored.Certificate != nil && stored.Chain != nil {
		if err := s.Resolver.Install(*stored.Certificate+"\n"+*stored.Chain, stored.PrivateKey); err != nil {
			return err
		}
		s.Service.LogInfo(ctx, "serving the stored certificate",
			"domain", s.Name, "expiry", optionalText(stored.Expiry))
	}
	return nil
}

// Ensure starts issuance when there is no certificate, or renewal is due and no job is pending.
func (s *ServerCertificates) Ensure(ctx context.Context) error {
	db := s.Service.Store
	now := s.Service.Now()
	stored, err := db.ServerCertificate(ctx, s.Name)
	if err != nil {
		return err
	}
	due := true
	if stored != nil && stored.Expiry != nil {
		if expiry, ok := clock.ParseISO(*stored.Expiry); ok {
			due = saturatingSub(expiry, service.RenewBeforeMS) <= now
		}
	}
	if !due {
		return nil
	}
	jobKey := "server_job:" + s.Name
	previous, err := db.Meta(ctx, jobKey)
	if err != nil {
		return err
	}
	if previous != nil {
		pending, err := db.JobPending(ctx, *previous)
		if err != nil {
			return err
		}
		if pending {
			return nil
		}
	}
	material := stored
	if material == nil {
		privateKey, csr, err := serverCertificateRequest(s.Name)
		if err != nil {
			return err
		}
		created := store.ServerCertificate{
			PrivateKey:  privateKey,
			CSR:         csr,
			Certificate: nil,
			Chain:       nil,
			Expiry:      nil,
		}
		// Another machine sharing the database may have stored one first; everyone uses it.
		createdCertificate, err := db.CreateServerCertificate(ctx, s.Name, created, now)
		if err != nil {
			return err
		}
		material = &createdCertificate
	}
	id := "server_" + crypto.UUID()
	swapped, err := db.SwapMeta(ctx, jobKey, previous, id)
	if err != nil {
		return err
	}
	if !swapped {
		// Another machine already requested it.
		return nil
	}
	if _, err := db.AddJob(ctx, store.Job{
		CertificateID: id,
		TunnelID:      nil,
		Kind:          store.JobServer,
		Identifiers:   []string{s.Name},
		CSR:           material.CSR,
		Attempts:      0,
		CreatedAt:     now,
	}, now); err != nil {
		return err
	}
	s.Service.NotifyJobs()
	s.Service.LogInfo(ctx, "requested a certificate for the API domain", "domain", s.Name)
	return nil
}

// Installed installs a new certificate in memory and stores it.
func (s *ServerCertificates) Installed(ctx context.Context, job *store.Job, issued *Issued) error {
	db := s.Service.Store
	stored, err := db.ServerCertificate(ctx, s.Name)
	if err != nil {
		return err
	}
	if stored == nil {
		return nil
	}
	if stored.CSR != job.CSR {
		return nil
	}
	if err := s.Resolver.Install(issued.Certificate+"\n"+issued.Chain, stored.PrivateKey); err != nil {
		return err
	}
	certificate := issued.Certificate
	chain := issued.Chain
	expiry := issued.Expiry
	if err := db.SaveServerCertificate(ctx, s.Name, store.ServerCertificate{
		PrivateKey:  stored.PrivateKey,
		CSR:         stored.CSR,
		Certificate: &certificate,
		Chain:       &chain,
		Expiry:      &expiry,
	}, s.Service.Now()); err != nil {
		return err
	}
	s.Service.LogInfo(ctx, "installed a new certificate for the API domain",
		"domain", s.Name, "expiry", issued.Expiry)
	return nil
}

// Run loops forever: load, ensure, wait (one hour when installed, otherwise 10 seconds).
func (s *ServerCertificates) Run(ctx context.Context) {
	for {
		// Another machine may already have issued or renewed it.
		if err := s.Load(ctx); err != nil {
			s.Service.LogError(ctx, "loading the API domain certificate failed", "error", err)
		}
		if err := s.Ensure(ctx); err != nil {
			s.Service.LogError(ctx, "ensuring the API domain certificate failed", "error", err)
		}
		// One round per hour also spaces out retries after failure; retry more often without a certificate.
		wait := 10 * time.Second
		if s.Resolver.IsInstalled() {
			wait = time.Duration(min(clock.HourMS, clock.DayMS)) * time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}
}

// serverCertificateRequest generates a P-256 key and a CSR for the API domain.
// It returns the private key PEM and the CSR PEM.
func serverCertificateRequest(name string) (string, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	template := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: name},
		DNSNames:           []string{name},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return "", "", err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	return string(keyPEM), string(csrPEM), nil
}

// optionalText renders a nullable string as a log value (nil stays nil).
func optionalText(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

// min returns the smaller of two unsigned integers.
func min(left, right uint64) uint64 {
	if left < right {
		return left
	}
	return right
}
