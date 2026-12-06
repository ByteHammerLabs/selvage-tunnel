package service

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/mesh"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/retry"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// These tests cover the service state machine end to end. All depend on TEST_DATABASE_URL and are
// skipped by store.TestStore when it is missing.
//
//   - trusts_a_missing_tunnel_until_told_otherwise uses a fake Cluster to verify the missing cache / expire / generation;
//   - attaches_within_one_database_round_trip uses a TCP delay proxy to verify attach's single round trip and bookkeeping concurrency;
const (
	// t0 is the test epoch.
	t0 uint64 = 1_800_000_000_000
	// tunnelID is the test tunnel ID.
	tunnelID             = "abcdefghijkl"
	orphanGraceMS uint64 = 15 * clock.MinuteMS
)

// event is one published event: kind plus payload.
type event struct {
	kind    string
	payload map[string]any
}

// sink is a test Publisher that keeps events in memory.
type sink struct {
	mu     sync.Mutex
	events []event
}

func (s *sink) Publish(kind string, payload map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, event{kind: kind, payload: payload})
}

// take removes and returns all events of a kind.
func (s *sink) take(kind string) []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	var found []map[string]any
	kept := s.events[:0]
	for _, entry := range s.events {
		if entry.kind == kind {
			found = append(found, entry.payload)
			continue
		}
		kept = append(kept, entry)
	}
	s.events = kept
	return found
}

// harness is a test harness around a Service.
type harness struct {
	t       *testing.T
	service *Service
	now     *atomic.Uint64
	events  *sink
	ctx     context.Context
}

// newHarness creates a harness; it skips when TEST_DATABASE_URL is missing (handled by store.TestStore).
func newHarness(t *testing.T) *harness {
	t.Helper()
	st := store.TestStore(t)
	clk, now := clock.NewManual(t0)
	events := &sink{}
	return &harness{
		t:       t,
		service: New("selvage-tunnel.test", st, clk, events),
		now:     now,
		events:  events,
		ctx:     context.Background(),
	}
}

// advance advances the manual clock.
func (h *harness) advance(ms uint64) {
	h.now.Add(ms)
}

// eventsOf takes events of one kind.
func (h *harness) eventsOf(kind string) []map[string]any {
	return h.events.take(kind)
}

// tunnel writes a test record.
func (h *harness) tunnel(expiry uint64, lastConnected *uint64) record.StoredTunnel {
	h.t.Helper()
	certificateID := "cert_1"
	csr := "CSR"
	ready := protocol.CertificateState{
		Type:        protocol.CertificateReady,
		Certificate: "CERT",
		Chain:       "CHAIN",
		Expiry:      clock.ISO(expiry),
	}
	stored := record.StoredTunnel{
		Version:        1,
		ID:             tunnelID,
		Hostname:       tunnelID + ".selvage-tunnel.test",
		State:          protocol.TunnelOffline,
		CertificateID:  &certificateID,
		TokenHash:      crypto.HashToken("token"),
		CreatedAt:      clock.ISO(t0 - clock.DayMS),
		Certificate:    &protocol.CertificateInfo{ID: certificateID, State: ready},
		CertificateCSR: &csr,
	}
	if lastConnected != nil {
		connected := clock.ISO(*lastConnected)
		stored.LastConnectedAt = &connected
	}
	if err := h.service.Store.PutTunnel(h.ctx, &stored, t0); err != nil {
		h.t.Fatalf("putting a tunnel: %v", err)
	}
	return stored
}

// record reads the stored record back.
func (h *harness) record() record.StoredTunnel {
	h.t.Helper()
	loaded, err := h.service.Store.Tunnel(h.ctx, tunnelID)
	if err != nil {
		h.t.Fatalf("reading the tunnel: %v", err)
	}
	if loaded == nil {
		h.t.Fatalf("the tunnel is missing")
	}
	return loaded.Record
}

// alarm reads the stored alarm back.
func (h *harness) alarm() *uint64 {
	h.t.Helper()
	at, err := h.service.Store.Alarm(h.ctx, tunnelID)
	if err != nil {
		h.t.Fatalf("reading the alarm: %v", err)
	}
	return at
}

// bridge registers an unattached bridge.
func (h *harness) bridge() (*Bridge, chan Outbound) {
	h.t.Helper()
	tx := make(chan Outbound, 64)
	registered, err := h.service.RegisterBridge(h.ctx, tunnelID, tx, ClientInfo{Client: "none"})
	if err != nil {
		h.t.Fatalf("registering a bridge: %v", err)
	}
	if registered == nil {
		h.t.Fatalf("the tunnel is missing")
	}
	h.t.Cleanup(registered.Cancel)
	return registered, tx
}

// attach attaches a bridge and runs bookkeeping.
func (h *harness) attach(bridge *Bridge, routes []string) (string, string) {
	h.t.Helper()
	maxConns := uint64(256)
	result, err := h.service.Attach(h.ctx, tunnelID, bridge, "token", routes, &maxConns)
	if err != nil {
		h.t.Fatalf("attaching: %v", err)
	}
	if result.Kind == AttachError {
		return "", result.Code
	}
	h.service.AfterAttach(h.ctx, tunnelID, bridge, result.Followup)
	return result.Session, ""
}

// closeFrame is an observed close frame.
type closeFrame struct {
	code   uint16
	reason string
}

// closes takes all close frames from the queue.
func closes(tx chan Outbound) []closeFrame {
	frames := make([]closeFrame, 0)
	for {
		select {
		case message := <-tx:
			if message.Kind == OutboundClose {
				frames = append(frames, closeFrame{code: message.Code, reason: message.Reason})
			}
		default:
			return frames
		}
	}
}

// fireDueAlarms performs the two steps of firing due alarms: take due alarms, then call Alarm for each.
func (h *harness) fireDueAlarms() int {
	h.t.Helper()
	due, err := h.service.Store.TakeDueAlarms(h.ctx, h.now.Load())
	if err != nil {
		h.t.Fatalf("taking due alarms: %v", err)
	}
	for _, id := range due {
		if err := h.service.Alarm(h.ctx, id); err != nil {
			h.t.Fatalf("firing an alarm: %v", err)
		}
	}
	return len(due)
}

// TestSchedulesRenewalThirtyDaysBeforeExpiryAndRenewsActiveTunnels verifies renewal is scheduled
// 30 days before expiry and active tunnels are renewed.
func TestSchedulesRenewalThirtyDaysBeforeExpiryAndRenewsActiveTunnels(t *testing.T) {
	h := newHarness(t)
	expiry := t0 + 60*clock.DayMS
	connected := t0
	h.tunnel(expiry, &connected)

	if err := h.service.Alarm(h.ctx, tunnelID); err != nil {
		t.Fatalf("alarm: %v", err)
	}
	if got := h.alarm(); got == nil || *got != expiry-RenewBeforeMS {
		t.Fatalf("alarm = %v, want %d", got, expiry-RenewBeforeMS)
	}

	h.advance(30 * clock.DayMS)
	if due := h.fireDueAlarms(); due != 1 {
		t.Fatalf("due alarms = %d, want 1", due)
	}
	stored := h.record()
	if stored.Renewal == nil {
		t.Fatalf("no renewal started")
	}
	exists, err := h.service.Store.JobExists(h.ctx, stored.Renewal.CertificateID)
	if err != nil {
		t.Fatalf("job exists: %v", err)
	}
	if !exists {
		t.Fatalf("the renewal job is missing")
	}
	lookup, err := h.service.Certificate(h.ctx, tunnelID, "token")
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	if lookup.Kind != CertificateLookupOK || lookup.Certificate.ID != "cert_1" {
		t.Fatalf("certificate = %+v, want cert_1 still serving", lookup)
	}

	renewedExpiry := t0 + 120*clock.DayMS
	ready := protocol.CertificateState{
		Type:        protocol.CertificateReady,
		Certificate: "NEW",
		Chain:       "CHAIN",
		Expiry:      clock.ISO(renewedExpiry),
	}
	renewalID := stored.Renewal.CertificateID
	updated, err := h.service.UpdateCertificate(h.ctx, tunnelID, renewalID, ready)
	if err != nil {
		t.Fatalf("update certificate: %v", err)
	}
	if !updated {
		t.Fatalf("update_certificate reported no match")
	}
	stored = h.record()
	if stored.CertificateID == nil || *stored.CertificateID != renewalID {
		t.Fatalf("certificate id = %v, want %s", stored.CertificateID, renewalID)
	}
	if stored.Renewal != nil {
		t.Fatalf("the renewal should be cleared")
	}
	if got := h.alarm(); got == nil || *got != renewedExpiry-RenewBeforeMS {
		t.Fatalf("alarm = %v, want %d", got, renewedExpiry-RenewBeforeMS)
	}
	if events := h.eventsOf("certificate.renewed"); len(events) != 1 {
		t.Fatalf("certificate.renewed events = %d, want 1", len(events))
	}
}

// TestLetsIdleTunnelsExpire verifies idle tunnels are allowed to expire.
func TestLetsIdleTunnelsExpire(t *testing.T) {
	h := newHarness(t)
	lastConnected := t0 - 91*clock.DayMS
	h.tunnel(t0+10*clock.DayMS, &lastConnected)
	if err := h.service.Alarm(h.ctx, tunnelID); err != nil {
		t.Fatalf("alarm: %v", err)
	}
	if h.record().Renewal != nil {
		t.Fatalf("an idle tunnel started a renewal")
	}
	if got := h.alarm(); got != nil {
		t.Fatalf("alarm = %v, want none", got)
	}
}

// TestRetriesAFailedRenewalInAnHour verifies a failed renewal is retried after an hour.
func TestRetriesAFailedRenewalInAnHour(t *testing.T) {
	h := newHarness(t)
	connected := t0
	h.tunnel(t0+10*clock.DayMS, &connected)
	if err := h.service.Alarm(h.ctx, tunnelID); err != nil {
		t.Fatalf("alarm: %v", err)
	}
	stored := h.record()
	if stored.Renewal == nil {
		t.Fatalf("no renewal started")
	}
	failed := protocol.CertificateState{
		Type:   protocol.CertificateFailed,
		Reason: "urn:ietf:params:acme:error:rateLimited: slow down | HTTP 429",
	}
	if _, err := h.service.UpdateCertificate(h.ctx, tunnelID, stored.Renewal.CertificateID, failed); err != nil {
		t.Fatalf("update certificate: %v", err)
	}
	stored = h.record()
	if stored.Renewal != nil {
		t.Fatalf("the failed renewal should be cleared")
	}
	if stored.CertificateID == nil || *stored.CertificateID != "cert_1" {
		t.Fatalf("certificate id = %v, want cert_1", stored.CertificateID)
	}
	if got := h.alarm(); got == nil || *got != t0+RenewalRetryMS {
		t.Fatalf("alarm = %v, want %d", got, t0+RenewalRetryMS)
	}
	failures := h.eventsOf("certificate.failed")
	if len(failures) != 1 {
		t.Fatalf("certificate.failed events = %d, want 1", len(failures))
	}
	if failures[0]["renewal"] != true {
		t.Fatalf("renewal = %v, want true", failures[0]["renewal"])
	}
	if failures[0]["reason"] != "acme_rate_limit" {
		t.Fatalf("reason = %v, want acme_rate_limit", failures[0]["reason"])
	}
}

// TestRenewsOnAttachNearExpiryAndRestartsStaleRenewals verifies renewal on attach near expiry and restarts stale renewals.
func TestRenewsOnAttachNearExpiryAndRestartsStaleRenewals(t *testing.T) {
	h := newHarness(t)
	stored := h.tunnel(t0+5*clock.DayMS, nil)
	stored.Renewal = &record.Renewal{
		CertificateID: "cert_lost",
		StartedAt:     clock.ISO(t0 - 2*clock.DayMS),
	}
	if err := h.service.Store.PutTunnel(h.ctx, &stored, t0); err != nil {
		t.Fatalf("putting a tunnel: %v", err)
	}
	bridge, _ := h.bridge()
	if session, code := h.attach(bridge, []string{"api"}); session == "" {
		t.Fatalf("attach failed: %s", code)
	}
	stored = h.record()
	if stored.Renewal == nil {
		t.Fatalf("no renewal started")
	}
	if stored.Renewal.CertificateID == "cert_lost" {
		t.Fatalf("the stale renewal was not replaced")
	}
	exists, err := h.service.Store.JobExists(h.ctx, stored.Renewal.CertificateID)
	if err != nil {
		t.Fatalf("job exists: %v", err)
	}
	if !exists {
		t.Fatalf("the renewal job is missing")
	}
}

// TestSchedulesAnAlarmOnAttachWhenThereIsNone verifies an alarm is scheduled on attach when none exists.
func TestSchedulesAnAlarmOnAttachWhenThereIsNone(t *testing.T) {
	h := newHarness(t)
	h.tunnel(t0+80*clock.DayMS, nil)
	bridge, _ := h.bridge()
	if session, code := h.attach(bridge, []string{"@"}); session == "" {
		t.Fatalf("attach failed: %s", code)
	}
	if got := h.alarm(); got == nil || *got != t0+50*clock.DayMS {
		t.Fatalf("alarm = %v, want %d", got, t0+50*clock.DayMS)
	}
	if h.record().LastConnectedAt == nil {
		t.Fatalf("lastConnectedAt was not recorded")
	}
}

// TestRetiresSilentBridgesAndGivesTheirRoutesAway verifies silent bridges are retired and their routes released.
func TestRetiresSilentBridgesAndGivesTheirRoutesAway(t *testing.T) {
	h := newHarness(t)
	h.tunnel(t0+80*clock.DayMS, nil)
	old, oldTx := h.bridge()
	if session, code := h.attach(old, []string{"api"}); session == "" {
		t.Fatalf("attach failed: %s", code)
	}

	h.advance(StaleBridgeMS)
	next, _ := h.bridge()
	if _, code := h.attach(next, []string{"api"}); code != "route_conflict" {
		t.Fatalf("attach code = %q, want route_conflict", code)
	}
	if frames := closes(oldTx); len(frames) != 0 {
		t.Fatalf("closes = %v, want none", frames)
	}

	h.advance(1)
	next, _ = h.bridge()
	if session, code := h.attach(next, []string{"api"}); session == "" {
		t.Fatalf("attach failed: %s", code)
	}
	frames := closes(oldTx)
	if len(frames) != 1 || frames[0].code != 1001 || frames[0].reason != "idle timeout" {
		t.Fatalf("closes = %v, want [(1001, idle timeout)]", frames)
	}
	disconnected := h.eventsOf("bridge.disconnected")
	if len(disconnected) != 1 {
		t.Fatalf("bridge.disconnected events = %d, want 1", len(disconnected))
	}
	if disconnected[0]["code"] != uint16(1001) {
		t.Fatalf("code = %v, want 1001", disconnected[0]["code"])
	}
	if disconnected[0]["clean"] != false {
		t.Fatalf("clean = %v, want false", disconnected[0]["clean"])
	}

	if err := h.service.BridgeClosed(h.ctx, tunnelID, old, 1006, false); err != nil {
		t.Fatalf("bridge closed: %v", err)
	}
	if events := h.eventsOf("bridge.disconnected"); len(events) != 0 {
		t.Fatalf("bridge.disconnected events = %d, want 0", len(events))
	}
}

// TestRoutesPublicConnectionsOnlyToLiveBridges verifies public connections are routed only to live bridges.
func TestRoutesPublicConnectionsOnlyToLiveBridges(t *testing.T) {
	h := newHarness(t)
	h.tunnel(t0+80*clock.DayMS, nil)
	bridge, _ := h.bridge()
	if session, code := h.attach(bridge, []string{"api", "@"}); session == "" {
		t.Fatalf("attach failed: %s", code)
	}
	host := tunnelID + ".selvage-tunnel.test"
	route, err := h.service.Route(h.ctx, tunnelID, "api."+host)
	if err != nil {
		t.Fatalf("route: %v", err)
	}
	if route.Kind != RouteBridge {
		t.Fatalf("route = %+v, want a bridge", route)
	}
	route, err = h.service.Route(h.ctx, tunnelID, host)
	if err != nil {
		t.Fatalf("route: %v", err)
	}
	if route.Kind != RouteBridge {
		t.Fatalf("route = %+v, want a bridge", route)
	}
	route, err = h.service.Route(h.ctx, tunnelID, "web."+host)
	if err != nil {
		t.Fatalf("route: %v", err)
	}
	if route.Kind != RouteRejected || route.Outcome != "no_bridge" || !route.TunnelExists {
		t.Fatalf("route = %+v, want rejected no_bridge with the tunnel present", route)
	}

	h.advance(StaleBridgeMS + 1)
	route, err = h.service.Route(h.ctx, tunnelID, "api."+host)
	if err != nil {
		t.Fatalf("route: %v", err)
	}
	if route.Kind != RouteRejected || route.Outcome != "no_bridge" {
		t.Fatalf("route = %+v, want rejected no_bridge", route)
	}
	// The stored state is only a reference and does not change when a bridge goes away; the API state comes from live bridges.
	if stored := h.record(); stored.State != protocol.TunnelOnline {
		t.Fatalf("stored state = %q, want online", stored.State)
	}
	info, err := h.service.Info(h.ctx, tunnelID, "token")
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	if info.Kind != LookupOK || info.Value.State != protocol.TunnelOffline {
		t.Fatalf("info = %+v, want offline", info)
	}
}

// TestRejectsBadAttaches verifies bad attaches are rejected.
func TestRejectsBadAttaches(t *testing.T) {
	h := newHarness(t)
	stored := h.tunnel(t0+80*clock.DayMS, nil)
	bridge, _ := h.bridge()
	if _, code := h.attach(bridge, []string{}); code != "invalid_route" {
		t.Fatalf("attach code = %q, want invalid_route", code)
	}
	if _, code := h.attach(bridge, []string{"a.b"}); code != "invalid_route" {
		t.Fatalf("attach code = %q, want invalid_route", code)
	}
	result, err := h.service.Attach(h.ctx, tunnelID, bridge, "wrong", []string{"@"}, nil)
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	if result.Kind != AttachError || result.Code != "bad_token" {
		t.Fatalf("attach = %+v, want bad_token", result)
	}
	stored.Certificate = &protocol.CertificateInfo{
		ID:    "cert_1",
		State: protocol.CertificateState{Type: protocol.CertificateIssuing},
	}
	if err := h.service.Store.PutTunnel(h.ctx, &stored, t0); err != nil {
		t.Fatalf("putting a tunnel: %v", err)
	}
	if err := h.service.Invalidate(h.ctx, tunnelID); err != nil {
		t.Fatalf("invalidate: %v", err)
	}
	if _, code := h.attach(bridge, []string{"@"}); code != "cert_not_ready" {
		t.Fatalf("attach code = %q, want cert_not_ready", code)
	}
	stored.Certificate = &protocol.CertificateInfo{
		ID: "cert_1",
		State: protocol.CertificateState{
			Type:        protocol.CertificateReady,
			Certificate: "CERT",
			Chain:       "CHAIN",
			Expiry:      clock.ISO(t0 - 1),
		},
	}
	if err := h.service.Store.PutTunnel(h.ctx, &stored, t0); err != nil {
		t.Fatalf("putting an expired tunnel: %v", err)
	}
	if err := h.service.Invalidate(h.ctx, tunnelID); err != nil {
		t.Fatalf("invalidating an expired tunnel: %v", err)
	}
	if _, code := h.attach(bridge, []string{"@"}); code != "cert_not_ready" {
		t.Fatalf("expired attach code = %q, want cert_not_ready", code)
	}
}

// TestDeletingClosesBridges verifies deleting a tunnel closes its bridges.
func TestDeletingClosesBridges(t *testing.T) {
	h := newHarness(t)
	h.tunnel(t0+80*clock.DayMS, nil)
	bridge, tx := h.bridge()
	if session, code := h.attach(bridge, []string{"api"}); session == "" {
		t.Fatalf("attach failed: %s", code)
	}
	lookup, err := h.service.Remove(h.ctx, tunnelID, "token")
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	if lookup.Kind != LookupOK {
		t.Fatalf("remove = %+v, want ok", lookup)
	}
	frames := closes(tx)
	if len(frames) != 1 || frames[0].code != 1000 || frames[0].reason != "deleted" {
		t.Fatalf("closes = %v, want [(1000, deleted)]", frames)
	}
	if h.record().DeletedAt == nil {
		t.Fatalf("deletedAt was not recorded")
	}
	deleted := h.eventsOf("tunnel.deleted")
	if len(deleted) != 1 || deleted[0]["age_ms"] != clock.DayMS {
		t.Fatalf("tunnel.deleted = %v, want one event with age_ms = DAY_MS", deleted)
	}
	info, err := h.service.Info(h.ctx, tunnelID, "token")
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	if info.Kind != LookupNotFound {
		t.Fatalf("info = %+v, want not found", info)
	}
	// The same ID can be created again.
	view, err := h.service.Create(h.ctx, tunnelID, crypto.HashToken("t"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if view == nil {
		t.Fatalf("the id could not be created again")
	}
}

// TestResumesImportedIssuanceAfterAGracePeriod verifies imported issuance resumes after a grace period.
func TestResumesImportedIssuanceAfterAGracePeriod(t *testing.T) {
	h := newHarness(t)
	stored := h.tunnel(t0+80*clock.DayMS, nil)
	stored.Certificate = &protocol.CertificateInfo{
		ID:    "cert_1",
		State: protocol.CertificateState{Type: protocol.CertificateIssuing},
	}
	started := clock.ISO(t0 - 5*clock.MinuteMS)
	stored.CertificateStartedAt = &started
	if err := h.service.Store.PutTunnel(h.ctx, &stored, t0); err != nil {
		t.Fatalf("putting a tunnel: %v", err)
	}
	if resumed, err := h.service.ResumeOrphanedIssuance(h.ctx, orphanGraceMS); err != nil || resumed != 0 {
		t.Fatalf("resume = %d, %v; want 0", resumed, err)
	}
	h.advance(10 * clock.MinuteMS)
	if resumed, err := h.service.ResumeOrphanedIssuance(h.ctx, orphanGraceMS); err != nil || resumed != 1 {
		t.Fatalf("resume = %d, %v; want 1", resumed, err)
	}
	exists, err := h.service.Store.JobExists(h.ctx, "cert_1")
	if err != nil {
		t.Fatalf("job exists: %v", err)
	}
	if !exists {
		t.Fatalf("the resumed job is missing")
	}
	if resumed, err := h.service.ResumeOrphanedIssuance(h.ctx, orphanGraceMS); err != nil || resumed != 0 {
		t.Fatalf("resume = %d, %v; want 0", resumed, err)
	}

	// Issuance abandoned long ago is left for the client to bind again.
	abandoned := stored
	abandoned.ID = "abandonedtun"
	abandoned.Hostname = "abandonedtun.selvage-tunnel.test"
	oldCertificate := "cert_old"
	abandoned.CertificateID = &oldCertificate
	oldStarted := clock.ISO(t0 - 3*clock.DayMS)
	abandoned.CertificateStartedAt = &oldStarted
	if err := h.service.Store.PutTunnel(h.ctx, &abandoned, t0); err != nil {
		t.Fatalf("putting a tunnel: %v", err)
	}
	if resumed, err := h.service.ResumeOrphanedIssuance(h.ctx, orphanGraceMS); err != nil || resumed != 0 {
		t.Fatalf("resume = %d, %v; want 0", resumed, err)
	}
}

// TestQueuesTransientlyFailedIssuanceAgainOnce verifies transiently failed issuance is queued again once.
func TestQueuesTransientlyFailedIssuanceAgainOnce(t *testing.T) {
	h := newHarness(t)
	base := h.tunnel(t0+80*clock.DayMS, nil)
	failed := func(id string, certificate string, reason string, deleted bool) {
		t.Helper()
		stored := base
		stored.ID = id
		stored.Hostname = id + ".selvage-tunnel.test"
		stored.CertificateID = &certificate
		stored.Certificate = &protocol.CertificateInfo{
			ID:    certificate,
			State: protocol.CertificateState{Type: protocol.CertificateFailed, Reason: reason},
		}
		if deleted {
			deletedAt := clock.ISO(t0)
			stored.DeletedAt = &deletedAt
		}
		if err := h.service.Store.PutTunnel(h.ctx, &stored, t0); err != nil {
			t.Fatalf("putting a tunnel: %v", err)
		}
		job := store.Job{
			CertificateID: certificate,
			TunnelID:      &id,
			Kind:          store.JobIssue,
			Identifiers:   []string{stored.Hostname},
			CSR:           "CSR",
			CreatedAt:     t0 - 2*clock.MinuteMS,
		}
		if _, err := h.service.Store.AddJob(h.ctx, job, t0-2*clock.MinuteMS); err != nil {
			t.Fatalf("adding a job: %v", err)
		}
		if _, err := h.service.Store.ClaimJob(h.ctx, certificate, "old", t0-clock.MinuteMS); err != nil {
			t.Fatalf("claiming a job: %v", err)
		}
		if _, err := h.service.Store.FinishJob(h.ctx, certificate, "old", "failed", &reason, t0-clock.MinuteMS); err != nil {
			t.Fatalf("finishing a job: %v", err)
		}
	}
	failed("noncenonce01", "cert_nonce", "ACME server returned no nonce", false)
	failed("duplicatedns", "cert_dns", "An identical record already exists.", false)
	failed("rejectedname", "cert_rejected",
		"urn:ietf:params:acme:error:rejectedIdentifier: DNS identifier is invalid | HTTP 400 | {}", false)
	failed("deletedtunnl", "cert_deleted", "ACME server returned no nonce", true)
	// The client already bound another certificate.
	failed("rebound00000", "cert_old", "ACME server returned no nonce", false)
	loaded, err := h.service.Store.Tunnel(h.ctx, "rebound00000")
	if err != nil || loaded == nil {
		t.Fatalf("reading the rebound tunnel: %v", err)
	}
	rebound := loaded.Record
	newCertificate := "cert_new"
	rebound.CertificateID = &newCertificate
	rebound.Certificate = &protocol.CertificateInfo{
		ID:    "cert_new",
		State: protocol.CertificateState{Type: protocol.CertificateIssuing},
	}
	if err := h.service.Store.PutTunnel(h.ctx, &rebound, t0); err != nil {
		t.Fatalf("putting a tunnel: %v", err)
	}

	h.advance(clock.MinuteMS)
	requeued, err := h.service.RetryFailedIssuance(h.ctx)
	if err != nil || requeued != 2 {
		t.Fatalf("retry = %d, %v; want 2", requeued, err)
	}
	for _, target := range [][2]string{{"noncenonce01", "cert_nonce"}, {"duplicatedns", "cert_dns"}} {
		pending, err := h.service.Store.JobPending(h.ctx, target[1])
		if err != nil {
			t.Fatalf("job pending: %v", err)
		}
		if !pending {
			t.Fatalf("%s is not pending", target[1])
		}
		loaded, err := h.service.Store.Tunnel(h.ctx, target[0])
		if err != nil || loaded == nil {
			t.Fatalf("reading %s: %v", target[0], err)
		}
		if loaded.Record.Certificate == nil || loaded.Record.Certificate.State.Type != protocol.CertificateIssuing {
			t.Fatalf("%s = %+v, want issuing", target[0], loaded.Record.Certificate)
		}
	}
	for _, certificate := range []string{"cert_rejected", "cert_deleted", "cert_old"} {
		pending, err := h.service.Store.JobPending(h.ctx, certificate)
		if err != nil {
			t.Fatalf("job pending: %v", err)
		}
		if pending {
			t.Fatalf("%s should not be pending", certificate)
		}
	}
	// Requeued jobs are due immediately and carry a fresh retry window.
	due, err := h.service.Store.ClaimDueJobs(h.ctx, "new", h.service.Now(), 10)
	if err != nil {
		t.Fatalf("claiming due jobs: %v", err)
	}
	ids := make([]string, 0, len(due))
	for _, job := range due {
		ids = append(ids, job.CertificateID)
		if job.Attempts != 0 || job.CreatedAt != h.service.Now() {
			t.Fatalf("job %s: attempts = %d, created_at = %d", job.CertificateID, job.Attempts, job.CreatedAt)
		}
	}
	sort.Strings(ids)
	if len(ids) != 2 || ids[0] != "cert_dns" || ids[1] != "cert_nonce" {
		t.Fatalf("due jobs = %v, want [cert_dns cert_nonce]", ids)
	}
	if requeued, err := h.service.RetryFailedIssuance(h.ctx); err != nil || requeued != 0 {
		t.Fatalf("retry = %d, %v; want 0", requeued, err)
	}

	// If it fails again and uses the whole retry window, it stays failed.
	h.advance(retry.RetryWindowMS)
	now := h.service.Now()
	reason := "ACME server returned no nonce"
	if _, err := h.service.Store.FinishJob(h.ctx, "cert_nonce", "new", "failed", &reason, now); err != nil {
		t.Fatalf("finishing a job: %v", err)
	}
	loaded, err = h.service.Store.Tunnel(h.ctx, "noncenonce01")
	if err != nil || loaded == nil {
		t.Fatalf("reading noncenonce01: %v", err)
	}
	stored := loaded.Record
	stored.Certificate = &protocol.CertificateInfo{
		ID:    "cert_nonce",
		State: protocol.CertificateState{Type: protocol.CertificateFailed, Reason: reason},
	}
	if err := h.service.Store.PutTunnel(h.ctx, &stored, now); err != nil {
		t.Fatalf("putting a tunnel: %v", err)
	}
	if err := h.service.Invalidate(h.ctx, "noncenonce01"); err != nil {
		t.Fatalf("invalidate: %v", err)
	}
	if requeued, err := h.service.RetryFailedIssuance(h.ctx); err != nil || requeued != 0 {
		t.Fatalf("retry = %d, %v; want 0", requeued, err)
	}
	pending, err := h.service.Store.JobPending(h.ctx, "cert_nonce")
	if err != nil {
		t.Fatalf("job pending: %v", err)
	}
	if pending {
		t.Fatalf("cert_nonce should not be pending")
	}
}

// TestQueuesIssuanceStuckOnAPendingAuthorizationAgainOnce verifies issuance stuck on a pending authorization is queued again once.
func TestQueuesIssuanceStuckOnAPendingAuthorizationAgainOnce(t *testing.T) {
	h := newHarness(t)
	base := h.tunnel(t0+80*clock.DayMS, nil)
	const pendingReason = "ACME authorization ended in pending"
	queued := AuthzPendingFixMS - clock.DayMS
	stuck := func(id string, state protocol.CertificateState, status string, queuedAt uint64) string {
		t.Helper()
		certificate := "cert_" + id
		stored := base
		stored.ID = id
		stored.Hostname = id + ".selvage-tunnel.test"
		stored.CertificateID = &certificate
		stored.Certificate = &protocol.CertificateInfo{ID: certificate, State: state}
		if err := h.service.Store.PutTunnel(h.ctx, &stored, t0); err != nil {
			t.Fatalf("putting a tunnel: %v", err)
		}
		job := store.Job{
			CertificateID: certificate,
			TunnelID:      &id,
			Kind:          store.JobIssue,
			Identifiers:   []string{stored.Hostname},
			CSR:           "CSR",
			CreatedAt:     queuedAt,
		}
		if _, err := h.service.Store.AddJob(h.ctx, job, queuedAt); err != nil {
			t.Fatalf("adding a job: %v", err)
		}
		updated := t0 - clock.HourMS
		if _, err := h.service.Store.ClaimJob(h.ctx, certificate, "old", updated); err != nil {
			t.Fatalf("claiming a job: %v", err)
		}
		if status == "failed" {
			if _, err := h.service.Store.FinishJob(h.ctx, certificate, "old", "failed", pointer(pendingReason), updated); err != nil {
				t.Fatalf("finishing a job: %v", err)
			}
		} else {
			if _, err := h.service.Store.RetryJob(h.ctx, certificate, "old", 30, t0, pendingReason, updated); err != nil {
				t.Fatalf("retrying a job: %v", err)
			}
		}
		if status == "running" {
			if _, err := h.service.Store.ClaimJob(h.ctx, certificate, "busy", t0); err != nil {
				t.Fatalf("claiming a job: %v", err)
			}
		}
		return certificate
	}
	failedState := protocol.CertificateState{Type: protocol.CertificateFailed, Reason: pendingReason}
	challengeState := protocol.CertificateState{
		Type:  protocol.CertificateChallenge,
		Token: "t",
		Key:   "k",
	}
	gaveUp := stuck("gaveup000000", failedState, "failed", queued)
	retrying := stuck("retrying0000", challengeState, "pending", queued)
	running := stuck("running00000", challengeState, "running", queued)
	afterFix := stuck("afterfix0000", failedState, "failed", AuthzPendingFixMS+clock.HourMS)
	readyState := base.Certificate.State
	ready := stuck("readynow0000", readyState, "failed", queued)
	deleted := stuck("deleted00000", failedState, "failed", queued)
	loaded, err := h.service.Store.Tunnel(h.ctx, "deleted00000")
	if err != nil || loaded == nil {
		t.Fatalf("reading deleted00000: %v", err)
	}
	deletedRecord := loaded.Record
	deletedAt := clock.ISO(t0)
	deletedRecord.DeletedAt = &deletedAt
	if err := h.service.Store.PutTunnel(h.ctx, &deletedRecord, t0); err != nil {
		t.Fatalf("putting a tunnel: %v", err)
	}

	requeued, err := h.service.RetryFailedIssuance(h.ctx)
	if err != nil || requeued != 2 {
		t.Fatalf("retry = %d, %v; want 2", requeued, err)
	}
	loaded, err = h.service.Store.Tunnel(h.ctx, "gaveup000000")
	if err != nil || loaded == nil {
		t.Fatalf("reading gaveup000000: %v", err)
	}
	if loaded.Record.Certificate == nil || loaded.Record.Certificate.State.Type != protocol.CertificateIssuing {
		t.Fatalf("gaveup000000 = %+v, want issuing", loaded.Record.Certificate)
	}
	loaded, err = h.service.Store.Tunnel(h.ctx, "retrying0000")
	if err != nil || loaded == nil {
		t.Fatalf("reading retrying0000: %v", err)
	}
	if loaded.Record.Certificate == nil || loaded.Record.Certificate.State != challengeState {
		t.Fatalf("retrying0000 = %+v, want challenge", loaded.Record.Certificate)
	}
	due, err := h.service.Store.ClaimDueJobs(h.ctx, "new", h.service.Now(), 10)
	if err != nil {
		t.Fatalf("claiming due jobs: %v", err)
	}
	ids := make([]string, 0, len(due))
	for _, job := range due {
		ids = append(ids, job.CertificateID)
		if job.Attempts != 0 || job.CreatedAt != t0 {
			t.Fatalf("job %s: attempts = %d, created_at = %d", job.CertificateID, job.Attempts, job.CreatedAt)
		}
	}
	sort.Strings(ids)
	if len(ids) != 2 || ids[0] != gaveUp || ids[1] != retrying {
		t.Fatalf("due jobs = %v, want [%s %s]", ids, gaveUp, retrying)
	}
	for _, certificate := range []string{afterFix, ready, deleted} {
		pending, err := h.service.Store.JobPending(h.ctx, certificate)
		if err != nil {
			t.Fatalf("job pending: %v", err)
		}
		if pending {
			t.Fatalf("%s should not be pending", certificate)
		}
	}
	// The running job is left for its server to finish and is not stolen.
	pending, err := h.service.Store.JobPending(h.ctx, running)
	if err != nil {
		t.Fatalf("job pending: %v", err)
	}
	if !pending {
		t.Fatalf("%s should still be pending", running)
	}
	if _, err := h.service.Store.FinishJob(h.ctx, running, "busy", "done", nil, t0); err != nil {
		t.Fatalf("finishing a job: %v", err)
	}

	// Requeue only once: if they are stuck on a pending authorization again after the retry window, they stay failed.
	h.advance(retry.RetryWindowMS)
	now := h.service.Now()
	for _, certificate := range []string{gaveUp, retrying} {
		if _, err := h.service.Store.FinishJob(h.ctx, certificate, "new", "failed", pointer(pendingReason), now); err != nil {
			t.Fatalf("finishing a job: %v", err)
		}
	}
	loaded, err = h.service.Store.Tunnel(h.ctx, "gaveup000000")
	if err != nil || loaded == nil {
		t.Fatalf("reading gaveup000000: %v", err)
	}
	stored := loaded.Record
	stored.Certificate = &protocol.CertificateInfo{ID: gaveUp, State: failedState}
	if err := h.service.Store.PutTunnel(h.ctx, &stored, now); err != nil {
		t.Fatalf("putting a tunnel: %v", err)
	}
	if err := h.service.Invalidate(h.ctx, "gaveup000000"); err != nil {
		t.Fatalf("invalidate: %v", err)
	}
	if requeued, err := h.service.RetryFailedIssuance(h.ctx); err != nil || requeued != 0 {
		t.Fatalf("retry = %d, %v; want 0", requeued, err)
	}
	for _, certificate := range []string{gaveUp, retrying} {
		pending, err := h.service.Store.JobPending(h.ctx, certificate)
		if err != nil {
			t.Fatalf("job pending: %v", err)
		}
		if pending {
			t.Fatalf("%s should not be pending", certificate)
		}
	}
}

// fakeCluster exposes the observable surface of a test cluster: a complete mesh (no peers),
// this machine's attachment table, and broadcast events. Cross-machine queries always answer 'no', matching a single-machine view.
type fakeCluster struct {
	mu       sync.Mutex
	attached map[string]map[uint64]struct{}
	events   []mesh.Event
}

func newFakeCluster() *fakeCluster {
	return &fakeCluster{attached: make(map[string]map[uint64]struct{})}
}

func (c *fakeCluster) Complete() bool { return true }

func (c *fakeCluster) Publish(event mesh.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, event)
}

func (c *fakeCluster) OnlineElsewhere(string) bool { return false }

func (c *fakeCluster) HeldElsewhere(context.Context, string, []string) (bool, error) {
	return false, nil
}

func (c *fakeCluster) Attached(tunnel string, bridge uint64, _ []string, _ uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	bridges := c.attached[tunnel]
	if bridges == nil {
		bridges = make(map[uint64]struct{})
		c.attached[tunnel] = bridges
	}
	bridges[bridge] = struct{}{}
}

func (c *fakeCluster) Detached(tunnel string, bridge uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.attached[tunnel], bridge)
	if len(c.attached[tunnel]) == 0 {
		delete(c.attached, tunnel)
	}
}

// attachedCount returns the number of bridges attached on this machine across all tunnels.
func (c *fakeCluster) attachedCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := 0
	for _, bridges := range c.attached {
		total += len(bridges)
	}
	return total
}

// newClusteredHarness creates a harness on a machine sharing the database with others.
func newClusteredHarness(t *testing.T) (*harness, *fakeCluster) {
	t.Helper()
	h := newHarness(t)
	cluster := newFakeCluster()
	h.service.SetCluster(cluster)
	return h, cluster
}

// TestTrustsAMissingTunnelUntilToldOtherwise verifies that a missing database record keeps the cluster's cached answer
// until an event, a generation change, or the TTL says it may have changed.
func TestTrustsAMissingTunnelUntilToldOtherwise(t *testing.T) {
	h, _ := newClusteredHarness(t)
	host := tunnelID + ".selvage-tunnel.test"
	missing := func() bool {
		t.Helper()
		route, err := h.service.Route(h.ctx, tunnelID, host)
		if err != nil {
			t.Fatalf("routing: %v", err)
		}
		return route.Kind == RouteRejected && !route.TunnelExists
	}
	exists := func(id string) bool {
		t.Helper()
		found, err := h.service.Exists(h.ctx, id)
		if err != nil {
			t.Fatalf("exists(%s): %v", id, err)
		}
		return found
	}

	if !missing() {
		t.Fatal("a tunnel that was never created should be rejected as missing")
	}
	if exists(tunnelID) {
		t.Fatal("the missing tunnel should not exist")
	}

	// Created behind this machine's back: with every peer linked (none here), the cached
	// answer stands until an event says otherwise, and only the safety TTL ends it without one.
	h.tunnel(t0+80*clock.DayMS, nil)
	h.service.CollectIdle()
	if !missing() {
		t.Fatal("the cached missing answer should survive a create behind this machine's back")
	}
	h.advance(MissingTTLMS)
	if !exists(tunnelID) {
		t.Fatal("the missing TTL should expire the cached answer")
	}
	if err := h.service.Expire(h.ctx, tunnelID); err != nil {
		t.Fatalf("expire: %v", err)
	}
	if !exists(tunnelID) {
		t.Fatal("expire should reread the record")
	}
	if missing() {
		t.Fatal("the tunnel exists now; routing should not call it missing")
	}

	// A link coming up (events may have been missed) makes every cached answer stale.
	if exists("otherone0000") {
		t.Fatal("otherone0000 should start missing")
	}
	other := h.record()
	other.ID = "otherone0000"
	other.Hostname = "otherone0000.selvage-tunnel.test"
	if err := h.service.Store.PutTunnel(h.ctx, &other, t0); err != nil {
		t.Fatalf("putting otherone0000: %v", err)
	}
	if exists("otherone0000") {
		t.Fatal("the cached missing answer should stand until generation changes")
	}
	h.service.ForgetCachedAnswers()
	if !exists("otherone0000") {
		t.Fatal("forget_cached_answers should force a reread")
	}

	// And the safety TTL.
	if exists("thirdone0000") {
		t.Fatal("thirdone0000 should start missing")
	}
	other.ID = "thirdone0000"
	other.Hostname = "thirdone0000.selvage-tunnel.test"
	if err := h.service.Store.PutTunnel(h.ctx, &other, t0); err != nil {
		t.Fatalf("putting thirdone0000: %v", err)
	}
	h.advance(SafetyTTLMS)
	if !exists("thirdone0000") {
		t.Fatal("the safety TTL should force a reread")
	}
}

// distantDatabase starts a TCP proxy that delays every packet sent by the client to the database
// by delay before forwarding, simulating one intercontinental round trip; it returns a URL pointing at the proxy.
func distantDatabase(t *testing.T, raw string, delay time.Duration) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("TEST_DATABASE_URL is not a URL: %v", err)
	}
	port := parsed.Port()
	if port == "" {
		port = "5432"
	}
	target := net.JoinHostPort(parsed.Hostname(), port)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening for the delayed database: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer func() { _ = client.Close() }()
				server, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer func() { _ = server.Close() }()
				var copied sync.WaitGroup
				copied.Add(2)
				go func() {
					defer copied.Done()
					_, _ = io.Copy(client, server)
				}()
				go func() {
					defer copied.Done()
					buffer := make([]byte, 64*1024)
					for {
						read, err := client.Read(buffer)
						if read > 0 {
							time.Sleep(delay)
							if _, writeErr := server.Write(buffer[:read]); writeErr != nil {
								return
							}
						}
						if err != nil {
							return
						}
					}
				}()
				copied.Wait()
			}(client)
		}
	}()
	parsed.Host = listener.Addr().String()
	return parsed.String()
}

// TestAttachesWithinOneDatabaseRoundTrip verifies that with a 100ms-away database, attach waits for
// only one round trip, bookkeeping statements run side by side, and closing does not wait for the database.
// TestPacesAttachBookkeeping verifies that one machine performs at most BOOKKEEPING_WRITES
// database-writing bookkeeping runs per BOOKKEEPING_PACE; bookkeeping without a write does not take a slot.
func TestPacesAttachBookkeeping(t *testing.T) {
	h := newHarness(t)
	h.tunnel(t0+80*clock.DayMS, pointer(t0))
	bridge, _ := h.bridge()
	h.attach(bridge, []string{"@"})
	// Let the attach's own slot go.
	time.Sleep(bookkeepingPace)

	started := time.Now()
	for range bookkeepingWrites {
		h.service.AfterAttach(h.ctx, tunnelID, bridge, AttachFollowup{AlarmKnown: false})
	}
	if elapsed := time.Since(started); elapsed >= bookkeepingPace/2 {
		t.Fatalf("%d bookkeeping runs took %v, want < %v", bookkeepingWrites, elapsed, bookkeepingPace/2)
	}
	h.service.AfterAttach(h.ctx, tunnelID, bridge, AttachFollowup{AlarmKnown: false})
	if elapsed := time.Since(started); elapsed < bookkeepingPace {
		t.Fatalf("the extra bookkeeping run returned after %v, want >= %v", elapsed, bookkeepingPace)
	}

	started = time.Now()
	h.service.AfterAttach(h.ctx, tunnelID, bridge, AttachFollowup{AlarmKnown: true})
	if elapsed := time.Since(started); elapsed >= bookkeepingPace/2 {
		t.Fatalf("bookkeeping without a database write took %v, want < %v", elapsed, bookkeepingPace/2)
	}
}

func TestAttachesWithinOneDatabaseRoundTrip(t *testing.T) {
	const rtt = 100 * time.Millisecond
	direct := store.TestDatabaseURL(t)
	directStore, err := store.Open(context.Background(), direct)
	if err != nil {
		t.Fatalf("opening the test database: %v", err)
	}
	t.Cleanup(func() { _ = directStore.Close() })
	delayedStore, err := store.Connect(distantDatabase(t, direct, rtt), 8)
	if err != nil {
		t.Fatalf("connecting through the delayed database: %v", err)
	}
	t.Cleanup(func() { _ = delayedStore.Close() })

	// Open the pool's connections first, so the measurement has no handshakes in it.
	var warmed sync.WaitGroup
	for range 4 {
		warmed.Add(1)
		go func() {
			defer warmed.Done()
			_, _ = delayedStore.Meta(context.Background(), "warm")
		}()
	}
	warmed.Wait()

	clk, now := clock.NewManual(t0)
	events := &sink{}
	service := New("selvage-tunnel.test", delayedStore, clk, events)
	cluster := newFakeCluster()
	service.SetCluster(cluster)
	h := &harness{
		t:       t,
		service: service,
		now:     now,
		events:  events,
		ctx:     context.Background(),
	}
	h.tunnel(t0+80*clock.DayMS, pointer(t0-clock.DayMS))
	alarm := uint64(t0 + 50*clock.DayMS)
	if err := delayedStore.SetAlarm(h.ctx, tunnelID, &alarm); err != nil {
		t.Fatalf("setting the alarm: %v", err)
	}

	maxConns := uint64(256)
	for _, attempt := range []string{"first", "second"} {
		bridge, _ := h.bridge()
		started := time.Now()
		attached, err := service.Attach(h.ctx, tunnelID, bridge, "token", []string{"@"}, &maxConns)
		elapsed := time.Since(started)
		if err != nil {
			t.Fatalf("%s attach: %v", attempt, err)
		}
		if attached.Kind != AttachAttached {
			t.Fatalf("%s attach = %+v, want attached", attempt, attached)
		}
		t.Logf("%s attach answered after %v with a %v database round trip", attempt, elapsed, rtt)
		if elapsed >= 2*rtt {
			t.Fatalf("%s attach took %v, want less than %v", attempt, elapsed, 2*rtt)
		}

		// The bookkeeping afterwards runs its statements side by side.
		started = time.Now()
		service.AfterAttach(h.ctx, tunnelID, bridge, attached.Followup)
		elapsed = time.Since(started)
		t.Logf("%s attach bookkeeping took %v", attempt, elapsed)
		if elapsed >= 4*rtt {
			t.Fatalf("%s bookkeeping took %v, want less than %v", attempt, elapsed, 4*rtt)
		}
		if got := cluster.attachedCount(); got != 1 {
			t.Fatalf("%s attached count = %d, want 1", attempt, got)
		}

		// Closing does not wait for the database at all.
		started = time.Now()
		if err := service.BridgeClosed(h.ctx, tunnelID, bridge, 1000, true); err != nil {
			t.Fatalf("%s closing: %v", attempt, err)
		}
		elapsed = time.Since(started)
		if elapsed >= rtt {
			t.Fatalf("%s closing took %v, want less than %v", attempt, elapsed, rtt)
		}
		if got := cluster.attachedCount(); got != 0 {
			t.Fatalf("%s attached count after close = %d, want 0", attempt, got)
		}
	}
	if h.record().LastConnectedAt == nil {
		t.Fatal("the attach should have recorded lastConnectedAt")
	}
}

// TestVisitorSlotReleaseReturnsTheVisitor verifies that the first Release returns the count and the second keeps it at 0.
func TestVisitorSlotReleaseReturnsTheVisitor(t *testing.T) {
	visitors := new(atomic.Int64)
	visitors.Add(1)
	slot := &VisitorSlot{visitors: visitors}
	slot.Release()
	if got := visitors.Load(); got != 0 {
		t.Fatalf("visitors after first release = %d, want 0", got)
	}
	slot.Release()
	if got := visitors.Load(); got != 0 {
		t.Fatalf("visitors after second release = %d, want 0", got)
	}
}

// TestCloseEndsTheSessionAfterTheGracePeriod verifies that Close does not cancel the session during the 5-second grace period, and cancels it afterwards.
func TestCloseEndsTheSessionAfterTheGracePeriod(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bridge := &Bridge{Cancel: cancel}
	bridge.Close(1000, "deleted")
	select {
	case <-ctx.Done():
		t.Fatal("bridge was canceled before the grace period")
	case <-time.After(4 * time.Second):
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("bridge was not canceled after the grace period")
	}
}

// TestRemoveSaturatesAgeWhenTheClockGoesBack verifies that a clock rollback makes age_ms 0 instead of underflowing.
func TestRemoveSaturatesAgeWhenTheClockGoesBack(t *testing.T) {
	h := newHarness(t)
	h.tunnel(t0+clock.DayMS, nil)
	h.now.Store(t0 - 2*clock.DayMS)
	lookup, err := h.service.Remove(h.ctx, tunnelID, "token")
	if err != nil || lookup.Kind != LookupOK {
		t.Fatalf("Remove = %+v, %v", lookup, err)
	}
	deleted := h.eventsOf("tunnel.deleted")
	if len(deleted) != 1 || deleted[0]["age_ms"] != uint64(0) {
		t.Fatalf("tunnel.deleted = %v, want age_ms = 0", deleted)
	}
}

// TestSaturatingSubClampsClockRollback covers the pure saturating subtraction semantics;
// it does not need the database, so the clock-rollback underflow protection always has a test.
func TestSaturatingSubClampsClockRollback(t *testing.T) {
	for _, testCase := range []struct {
		left, right, want uint64
	}{
		{10, 20, 0},
		{20, 20, 0},
		{21, 20, 1},
	} {
		if got := saturatingSub(testCase.left, testCase.right); got != testCase.want {
			t.Errorf("saturatingSub(%d, %d) = %d, want %d", testCase.left, testCase.right, got, testCase.want)
		}
	}
}

func TestUpdateCertificateOwnedRejectsLostLease(t *testing.T) {
	h := newHarness(t)
	_ = h.tunnel(t0+30*clock.DayMS, nil)
	job := store.Job{
		CertificateID: "cert_1",
		TunnelID:      pointer(tunnelID),
		Kind:          store.JobIssue,
		Identifiers:   []string{tunnelID + ".strandtunnel.test"},
		CSR:           "CSR",
		CreatedAt:     t0,
	}
	if added, err := h.service.Store.AddJob(h.ctx, job, t0); err != nil || !added {
		t.Fatalf("add_job = (%v, %v)", added, err)
	}
	if claimed, err := h.service.Store.ClaimJob(h.ctx, "cert_1", "old", t0); err != nil || claimed == nil {
		t.Fatalf("claim_job old = (%v, %v)", claimed, err)
	}
	ready := protocol.CertificateState{
		Type:        protocol.CertificateReady,
		Certificate: "OLD",
		Chain:       "CHAIN",
		Expiry:      clock.ISO(t0 + 60*clock.DayMS),
	}
	if updated, err := h.service.UpdateCertificateOwned(h.ctx, tunnelID, "cert_1", "old", ready); err != nil || !updated {
		t.Fatalf("old-owner update = (%v, %v), want success", updated, err)
	}
	if claimed, err := h.service.Store.ClaimJob(h.ctx, "cert_1", "new", t0+store.LeaseMS+1); err != nil || claimed == nil {
		t.Fatalf("claim_job new = (%v, %v)", claimed, err)
	}
	stale := ready
	stale.Certificate = "STALE"
	if updated, err := h.service.UpdateCertificateOwned(h.ctx, tunnelID, "cert_1", "old", stale); !errors.Is(err, store.ErrLeaseLost) || updated {
		t.Fatalf("old-owner update after takeover = (%v, %v), want ErrLeaseLost", updated, err)
	}
	fresh := ready
	fresh.Certificate = "FRESH"
	if updated, err := h.service.UpdateCertificateOwned(h.ctx, tunnelID, "cert_1", "new", fresh); err != nil || !updated {
		t.Fatalf("new-owner update = (%v, %v), want success", updated, err)
	}
	record := h.record()
	if record.Certificate == nil || record.Certificate.State.Certificate != "FRESH" {
		t.Fatalf("certificate = %+v, want FRESH", record.Certificate)
	}
}

func TestPendingBridgesAreLimited(t *testing.T) {
	h := newHarness(t)
	h.tunnel(t0+30*clock.DayMS, nil)
	bridges := make([]*Bridge, 0, MaxPendingBridges)
	for index := 0; index < MaxPendingBridges; index++ {
		bridge, err := h.service.RegisterBridge(h.ctx, tunnelID, make(chan Outbound, 1), ClientInfo{Client: "none"})
		if err != nil || bridge == nil {
			t.Fatalf("register bridge %d = (%v, %v)", index, bridge, err)
		}
		bridges = append(bridges, bridge)
		t.Cleanup(bridge.Cancel)
	}
	if _, err := h.service.RegisterBridge(h.ctx, tunnelID, make(chan Outbound, 1), ClientInfo{Client: "none"}); !errors.Is(err, ErrTooManyPendingBridges) {
		t.Fatalf("register over the limit = %v, want ErrTooManyPendingBridges", err)
	}
	if session, code := h.attach(bridges[0], []string{"@"}); session == "" {
		t.Fatalf("attach after limit = %q", code)
	}
	if bridge, err := h.service.RegisterBridge(h.ctx, tunnelID, make(chan Outbound, 1), ClientInfo{Client: "none"}); err != nil || bridge == nil {
		t.Fatalf("register after one attach = (%v, %v), want success", bridge, err)
	} else {
		t.Cleanup(bridge.Cancel)
	}
}

func TestAuthorizeBridge(t *testing.T) {
	h := newHarness(t)
	h.tunnel(t0+30*clock.DayMS, nil)
	if ok, err := h.service.AuthorizeBridge(h.ctx, tunnelID, "token"); err != nil || !ok {
		t.Fatalf("correct token = (%v, %v), want true", ok, err)
	}
	if ok, err := h.service.AuthorizeBridge(h.ctx, tunnelID, "wrong"); err != nil || ok {
		t.Fatalf("wrong token = (%v, %v), want false", ok, err)
	}
	if ok, err := h.service.AuthorizeBridge(h.ctx, "missing123456", "token"); err != nil || ok {
		t.Fatalf("missing tunnel = (%v, %v), want false", ok, err)
	}
}
