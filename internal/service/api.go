package service

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/csr"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// LookupKind 是 Lookup 的结果种类，对齐上游 Lookup 的变体（D95）。
type LookupKind uint8

const (
	// LookupOK 表示查到了。
	LookupOK LookupKind = iota
	// LookupNotFound 表示没有这条 tunnel。
	LookupNotFound
	// LookupUnauthorized 表示 token 不对。
	LookupUnauthorized
)

// Lookup 是「查到 / 没有 / 没权限」三态结果，对齐上游 Lookup<T>。
type Lookup[T any] struct {
	Kind  LookupKind
	Value T
}

// CertificateLookupKind 是证书查询的结果种类，对齐上游 CertificateLookup 的变体（D95）。
type CertificateLookupKind uint8

const (
	// CertificateLookupOK 表示查到了证书。
	CertificateLookupOK CertificateLookupKind = iota
	// CertificateLookupNotFound 表示没有这条 tunnel。
	CertificateLookupNotFound
	// CertificateLookupUnauthorized 表示 token 不对。
	CertificateLookupUnauthorized
	// CertificateLookupNoCertificate 表示还没有证书。
	CertificateLookupNoCertificate
)

// CertificateLookup 是证书查询的结果，对齐上游 CertificateLookup。
type CertificateLookup struct {
	Kind        CertificateLookupKind
	Certificate protocol.CertificateInfo
}

// BindKind 是绑定证书的结果种类，对齐上游 Bind 的变体（D95）。
type BindKind uint8

const (
	// BindOK 表示绑定成功（或续上了既有签发）。
	BindOK BindKind = iota
	// BindNotFound 表示没有这条 tunnel。
	BindNotFound
	// BindUnauthorized 表示 token 不对。
	BindUnauthorized
	// BindInProgress 表示已有证书仍在签发中。
	BindInProgress
	// BindInvalidRequest 表示 CSR 无法解析。
	BindInvalidRequest
	// BindInvalidHostname 表示 CSR 里的名字不对。
	BindInvalidHostname
	// BindUnavailable 表示签发无法开始。
	BindUnavailable
	// BindRateLimited 表示这个 tunnel 近期申请的证书太多。
	BindRateLimited
	// BindBacklogged 表示待签发的 job 太多。
	BindBacklogged
)

// Bind 是绑定证书的结果，对齐上游 Bind。Provided/Expected 只在 BindInvalidHostname 时有值，
// RetryAfterMS 只在 BindRateLimited 时有值，Message 只在 BindInvalidRequest / BindUnavailable 时有值。
type Bind struct {
	Kind         BindKind
	Certificate  protocol.CertificateInfo
	Provided     string
	Expected     string
	Message      string
	RetryAfterMS uint64
}

// Create 创建一条 tunnel，除非 ID 已被活着的 tunnel 占用，对齐上游 create。
func (s *Service) Create(ctx context.Context, id string, tokenHash string) (*record.TunnelView, error) {
	entry := s.Entry(id)
	state, err := s.LockFresh(ctx, entry)
	if err != nil {
		return nil, err
	}
	defer entry.Unlock()
	if state.Record() != nil {
		return nil, nil
	}
	stored := record.StoredTunnel{
		Version:   1,
		ID:        id,
		Hostname:  id + "." + s.Domain,
		State:     protocol.TunnelOffline,
		TokenHash: tokenHash,
		CreatedAt: s.Clock.ISO(),
	}
	if err := s.save(ctx, state, stored); err != nil {
		return nil, err
	}
	s.announce("tunnel_created", id)
	// 重新创建的 ID 不能继承已删 tunnel 的 alarm。
	if err := s.Store.SetAlarm(ctx, id, nil); err != nil {
		return nil, err
	}
	view := s.view(state, &stored)
	return &view, nil
}

// Info 返回 tunnel 摘要，token 不对时拒绝，对齐上游 info。
func (s *Service) Info(ctx context.Context, id string, token string) (Lookup[record.TunnelView], error) {
	entry := s.Entry(id)
	state, err := s.LockFresh(ctx, entry)
	if err != nil {
		return Lookup[record.TunnelView]{}, err
	}
	defer entry.Unlock()
	rec := state.Record()
	if rec == nil {
		return Lookup[record.TunnelView]{Kind: LookupNotFound}, nil
	}
	if !crypto.TokenMatches(token, rec.TokenHash) {
		return Lookup[record.TunnelView]{Kind: LookupUnauthorized}, nil
	}
	// 别的机器上的桥接也算在线。
	view := s.view(state, rec)
	if view.State == protocol.TunnelOffline {
		if cluster := s.Cluster(); cluster != nil && cluster.OnlineElsewhere(id) {
			view.State = protocol.TunnelOnline
		}
	}
	return Lookup[record.TunnelView]{Kind: LookupOK, Value: view}, nil
}

// Certificate 返回 tunnel 当前的证书材料，对齐上游 certificate。
func (s *Service) Certificate(ctx context.Context, id string, token string) (CertificateLookup, error) {
	entry := s.Entry(id)
	state, err := s.LockFresh(ctx, entry)
	if err != nil {
		return CertificateLookup{}, err
	}
	defer entry.Unlock()
	rec := state.Record()
	if rec == nil {
		return CertificateLookup{Kind: CertificateLookupNotFound}, nil
	}
	if !crypto.TokenMatches(token, rec.TokenHash) {
		return CertificateLookup{Kind: CertificateLookupUnauthorized}, nil
	}
	if rec.Certificate == nil {
		return CertificateLookup{Kind: CertificateLookupNoCertificate}, nil
	}
	return CertificateLookup{Kind: CertificateLookupOK, Certificate: *rec.Certificate}, nil
}

// BindCertificate 为 tunnel 绑定一份 CSR 并开始签发，对齐上游 bind_certificate。
func (s *Service) BindCertificate(ctx context.Context, id string, token string, request string) (Bind, error) {
	entry := s.Entry(id)
	state, err := s.LockFresh(ctx, entry)
	if err != nil {
		return Bind{}, err
	}
	defer entry.Unlock()
	rec := state.Record()
	if rec == nil {
		return Bind{Kind: BindNotFound}, nil
	}
	current := *rec
	if !crypto.TokenMatches(token, current.TokenHash) {
		return Bind{Kind: BindUnauthorized}, nil
	}
	parsed, ok := csr.Parse(request)
	if !ok {
		return Bind{Kind: BindInvalidRequest, Message: "Failed to parse CSR"}, nil
	}
	if parsed.Hostname != current.Hostname {
		return Bind{Kind: BindInvalidHostname, Provided: parsed.Hostname, Expected: current.Hostname}, nil
	}
	wildcard := "*." + current.Hostname
	for _, identifier := range parsed.Identifiers {
		if identifier != current.Hostname && identifier != wildcard {
			return Bind{
				Kind:     BindInvalidHostname,
				Provided: strings.Join(parsed.Identifiers, ","),
				Expected: current.Hostname + "," + wildcard,
			}, nil
		}
	}
	if current.Certificate != nil && current.CertificateCSR != nil && *current.CertificateCSR == request {
		// 客户端续上了同一次签发：确保它等的 job 还在。
		if err := s.ensureIssuance(ctx, &current, store.JobIssue); err != nil {
			return Bind{Kind: BindUnavailable, Message: err.Error()}, nil
		}
		return Bind{Kind: BindOK, Certificate: *current.Certificate}, nil
	}
	if current.Certificate != nil {
		switch current.Certificate.State.Type {
		case protocol.CertificateReady, protocol.CertificateFailed:
		default:
			return Bind{Kind: BindInProgress}, nil
		}
	}
	// 一张新证书：共享账号上的一次 ACME order 与 DNS 改动，因此受限。
	if rateLimits := s.Limits(); rateLimits != nil {
		if rateLimits.Backlogged(ctx) {
			return Bind{Kind: BindBacklogged}, nil
		}
		verdict, err := rateLimits.Issuance(ctx, id)
		if err != nil {
			return Bind{}, err
		}
		if !verdict.Allowed {
			return Bind{Kind: BindRateLimited, RetryAfterMS: verdict.RetryAfterMS}, nil
		}
	}
	certificateID := "cert_" + crypto.UUID()
	certificate := protocol.CertificateInfo{
		ID:    certificateID,
		State: protocol.CertificateState{Type: protocol.CertificateIssuing},
	}
	issuing := current
	issuing.CertificateID = &certificateID
	issuing.Certificate = &certificate
	csrText := request
	issuing.CertificateCSR = &csrText
	identifiers := append([]string{}, parsed.Identifiers...)
	issuing.CertificateIdentifiers = &identifiers
	startedAt := s.Clock.ISO()
	issuing.CertificateStartedAt = &startedAt
	issuing.Renewal = nil
	if err := s.save(ctx, state, issuing); err != nil {
		return Bind{}, err
	}
	s.announce("certificate_changed", id)
	if err := s.ensureIssuance(ctx, &issuing, store.JobIssue); err != nil {
		reason := err.Error()
		s.publish("certificate.failed", map[string]any{
			"tunnel_id":      current.ID,
			"certificate_id": certificateID,
			"renewal":        false,
			"reason":         "workflow_start",
		})
		failed := issuing
		failed.Certificate = &protocol.CertificateInfo{
			ID:    certificateID,
			State: protocol.CertificateState{Type: protocol.CertificateFailed, Reason: reason},
		}
		if err := s.save(ctx, state, failed); err != nil {
			return Bind{}, err
		}
		return Bind{Kind: BindUnavailable, Message: reason}, nil
	}
	return Bind{Kind: BindOK, Certificate: certificate}, nil
}

// Remove 删除一条 tunnel，并关掉它的桥接，对齐上游 remove。
func (s *Service) Remove(ctx context.Context, id string, token string) (Lookup[struct{}], error) {
	entry := s.Entry(id)
	state, err := s.LockFresh(ctx, entry)
	if err != nil {
		return Lookup[struct{}]{}, err
	}
	defer entry.Unlock()
	rec := state.Record()
	if rec == nil {
		return Lookup[struct{}]{Kind: LookupNotFound}, nil
	}
	current := *rec
	if !crypto.TokenMatches(token, current.TokenHash) {
		return Lookup[struct{}]{Kind: LookupUnauthorized}, nil
	}
	for _, bridge := range state.bridges {
		bridge.FinishChannels(OutcomeDeleted)
		bridge.Close(1000, "deleted")
	}
	now := s.Now()
	deletedAt := clock.ISO(now)
	deleted := current
	deleted.State = protocol.TunnelOffline
	deleted.DeletedAt = &deletedAt
	if err := s.save(ctx, state, deleted); err != nil {
		return Lookup[struct{}]{}, err
	}
	s.announce("tunnel_deleted", id)
	if err := s.Store.SetAlarm(ctx, id, nil); err != nil {
		return Lookup[struct{}]{}, err
	}
	age := uint64(0)
	if created, ok := clock.ParseISO(current.CreatedAt); ok {
		age = saturatingSub(now, created)
	}
	s.publish("tunnel.deleted", map[string]any{"tunnel_id": current.ID, "age_ms": age})
	return Lookup[struct{}]{Kind: LookupOK}, nil
}

// ensureIssuance 为记录当前的证书（或它的续期）补一条签发 job，除非已存在，对齐上游 ensure_issuance。
func (s *Service) ensureIssuance(ctx context.Context, rec *record.StoredTunnel, kind store.JobKind) error {
	var certificateID *string
	if kind == store.JobRenew {
		if rec.Renewal != nil {
			value := rec.Renewal.CertificateID
			certificateID = &value
		}
	} else {
		certificateID = rec.CertificateID
	}
	if certificateID == nil {
		return errors.New("Certificate ID is missing")
	}
	if rec.CertificateCSR == nil {
		return errors.New("Certificate CSR is missing")
	}
	added, err := s.Store.AddJob(ctx, store.Job{
		CertificateID: *certificateID,
		TunnelID:      &rec.ID,
		Kind:          kind,
		Identifiers:   rec.Identifiers(),
		CSR:           *rec.CertificateCSR,
		Attempts:      0,
		CreatedAt:     s.Now(),
	}, s.Now())
	if err != nil {
		return err
	}
	if added {
		s.jobAdded()
	}
	return nil
}

// logWarn 写一条 warn 日志，便于各方法保持与上游同样的消息。
func (s *Service) logWarn(ctx context.Context, msg string, args ...any) {
	s.log(ctx, slog.LevelWarn, msg, args...)
}

// logInfo 写一条 info 日志。
func (s *Service) logInfo(ctx context.Context, msg string, args ...any) {
	s.log(ctx, slog.LevelInfo, msg, args...)
}

// logError 写一条 error 日志。
func (s *Service) logError(ctx context.Context, msg string, args ...any) {
	s.log(ctx, slog.LevelError, msg, args...)
}

// logDebug 写一条 debug 日志。
func (s *Service) logDebug(ctx context.Context, msg string, args ...any) {
	s.log(ctx, slog.LevelDebug, msg, args...)
}

func (s *Service) LogDebug(ctx context.Context, msg string, args ...any) {
	s.logDebug(ctx, msg, args...)
}

func (s *Service) LogWarn(ctx context.Context, msg string, args ...any) {
	s.logWarn(ctx, msg, args...)
}

func (s *Service) LogInfo(ctx context.Context, msg string, args ...any) {
	s.logInfo(ctx, msg, args...)
}

func (s *Service) LogError(ctx context.Context, msg string, args ...any) {
	s.logError(ctx, msg, args...)
}
