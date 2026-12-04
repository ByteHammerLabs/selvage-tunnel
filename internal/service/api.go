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

// LookupKind is the result kind for Lookup.
type LookupKind uint8

const (
	// LookupOK means the lookup found the tunnel.
	LookupOK LookupKind = iota
	// LookupNotFound means the tunnel does not exist.
	LookupNotFound
	// LookupUnauthorized means the token is wrong.
	LookupUnauthorized
)

// Lookup is a three-state result: found / not found / unauthorized.
type Lookup[T any] struct {
	Kind  LookupKind
	Value T
}

// CertificateLookupKind is the result kind for a certificate lookup.
type CertificateLookupKind uint8

const (
	// CertificateLookupOK means a certificate was found.
	CertificateLookupOK CertificateLookupKind = iota
	// CertificateLookupNotFound means the tunnel does not exist.
	CertificateLookupNotFound
	// CertificateLookupUnauthorized means the token is wrong.
	CertificateLookupUnauthorized
	// CertificateLookupNoCertificate means there is no certificate yet.
	CertificateLookupNoCertificate
)

// CertificateLookup is the result of a certificate lookup.
type CertificateLookup struct {
	Kind        CertificateLookupKind
	Certificate protocol.CertificateInfo
}

// BindKind is the result kind for binding a certificate.
type BindKind uint8

const (
	// BindOK means binding succeeded (or an existing issuance was resumed).
	BindOK BindKind = iota
	// BindNotFound means the tunnel does not exist.
	BindNotFound
	// BindUnauthorized means the token is wrong.
	BindUnauthorized
	// BindInProgress means a certificate is still being issued.
	BindInProgress
	// BindInvalidRequest means the CSR cannot be parsed.
	BindInvalidRequest
	// BindInvalidHostname means a name in the CSR is wrong.
	BindInvalidHostname
	// BindUnavailable means issuance could not start.
	BindUnavailable
	// BindRateLimited means this tunnel requested too many certificates recently.
	BindRateLimited
	// BindBacklogged means too many jobs are waiting to be issued.
	BindBacklogged
)

// Bind is the result of binding a certificate. Provided/Expected are set only for BindInvalidHostname,
// RetryAfterMS only for BindRateLimited, and Message only for BindInvalidRequest / BindUnavailable.
type Bind struct {
	Kind         BindKind
	Certificate  protocol.CertificateInfo
	Provided     string
	Expected     string
	Message      string
	RetryAfterMS uint64
}

// Create creates a tunnel unless the ID is held by a live tunnel.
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
	// A recreated ID must not inherit the deleted tunnel's alarm.
	if err := s.Store.SetAlarm(ctx, id, nil); err != nil {
		return nil, err
	}
	view := s.view(state, &stored)
	return &view, nil
}

// Info returns a tunnel summary and rejects a wrong token.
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
	// A bridge on another machine also counts as online.
	view := s.view(state, rec)
	if view.State == protocol.TunnelOffline {
		if cluster := s.Cluster(); cluster != nil && cluster.OnlineElsewhere(id) {
			view.State = protocol.TunnelOnline
		}
	}
	return Lookup[record.TunnelView]{Kind: LookupOK, Value: view}, nil
}

// Certificate returns the tunnel's current certificate material.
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

// BindCertificate binds a CSR to a tunnel and starts issuance.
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
		// The client resumed the same issuance: make sure its job still exists.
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
	// A new certificate means one ACME order and DNS change on a shared account, so it is rate-limited.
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

// Remove deletes a tunnel and closes its bridges.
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

// ensureIssuance adds an issuance job for the record's current certificate (or its renewal) unless one already exists.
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

// logWarn writes a warning log so methods keep consistent messages.
func (s *Service) logWarn(ctx context.Context, msg string, args ...any) {
	s.log(ctx, slog.LevelWarn, msg, args...)
}

// logInfo writes an info log.
func (s *Service) logInfo(ctx context.Context, msg string, args ...any) {
	s.log(ctx, slog.LevelInfo, msg, args...)
}

// logError writes an error log.
func (s *Service) logError(ctx context.Context, msg string, args ...any) {
	s.log(ctx, slog.LevelError, msg, args...)
}

// logDebug writes a debug log.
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
