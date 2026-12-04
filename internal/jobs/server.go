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

// ServerCertificates 对齐上游 `ServerCertificates`：API 域名自己的证书，
// 走同一套 job 签发、到期前 30 天续期，并从内存里提供。
type ServerCertificates struct {
	// Service 是证书状态机与持久化入口。
	Service *service.Service
	// Name 是 API 域名。
	Name string
	// Resolver 是当前证书的内存持有者。
	Resolver *tls.ServerCertificate
}

// Load 对齐上游 `load`：有存好的证书就装载它。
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

// Ensure 对齐上游 `ensure`：没有证书、或到了续期时间且没有 pending job 时发起签发。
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
		// 共享同一数据库的别的机器可能先存了一份；大家都用它。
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
		// 别的机器已经请求了。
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

// Installed 对齐上游 `installed`：把新证书装进内存并落库。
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

// Run 对齐上游 `run`：每轮装载 → 补签 → 等待（已装载 1 小时，否则 10 秒）。
func (s *ServerCertificates) Run(ctx context.Context) {
	for {
		// 别的机器可能已经签发或续期了。
		if err := s.Load(ctx); err != nil {
			s.Service.LogError(ctx, "loading the API domain certificate failed", "error", err)
		}
		if err := s.Ensure(ctx); err != nil {
			s.Service.LogError(ctx, "ensuring the API domain certificate failed", "error", err)
		}
		// 每小时一轮，也把失败后的重试拉开；没有证书时更频繁。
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

// serverCertificateRequest 对齐上游 `rcgen::KeyPair::generate` +
// `CertificateParams::new(vec![name])` + `serialize_request`：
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

// optionalText 把可空的字符串写成日志值（nil 保持 nil，对齐上游 `Option<String>` 的 Debug）。
func optionalText(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

// min 返回两个无符号数的较小者。
func min(left, right uint64) uint64 {
	if left < right {
		return left
	}
	return right
}
