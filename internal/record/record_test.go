package record

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

const exported = `{
	"version": 1,
	"id": "abcdefghijkl",
	"hostname": "abcdefghijkl.selvage-tunnel.example",
	"tokenHash": "00ff",
	"state": "online",
	"createdAt": "2026-10-01T00:00:00.000Z",
	"certificateID": "cert_1",
	"certificate": {
		"id": "cert_1",
		"state": { "type": "ready", "certificate": "C", "chain": "CH", "expiry": "2026-12-30T00:00:00.000Z" }
	},
	"certificateCsr": "CSR",
	"certificateIdentifiers": ["abcdefghijkl.selvage-tunnel.example", "*.abcdefghijkl.selvage-tunnel.example"],
	"lastConnectedAt": "2026-10-02T00:00:00.000Z",
	"renewal": { "certificateID": "cert_2", "startedAt": "2026-10-03T00:00:00.000Z" }
}`

const rewritten = `{"version":1,"id":"abcdefghijkl","hostname":"abcdefghijkl.selvage-tunnel.example","state":"online","certificateID":"cert_1","tokenHash":"00ff","createdAt":"2026-10-01T00:00:00.000Z","certificate":{"id":"cert_1","state":{"type":"ready","certificate":"C","chain":"CH","expiry":"2026-12-30T00:00:00.000Z"}},"certificateCsr":"CSR","certificateIdentifiers":["abcdefghijkl.selvage-tunnel.example","*.abcdefghijkl.selvage-tunnel.example"],"lastConnectedAt":"2026-10-02T00:00:00.000Z","renewal":{"certificateID":"cert_2","startedAt":"2026-10-03T00:00:00.000Z"}}`

func decodeJSON(t *testing.T, text string) any {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		t.Fatalf("decode %s: %v", text, err)
	}
	return value
}

func TestReadsAndWritesDurableObjectRecords(t *testing.T) {
	var stored StoredTunnel
	if err := json.Unmarshal([]byte(exported), &stored); err != nil {
		t.Fatalf("unmarshal record: %v", err)
	}
	expiry, ok := stored.ReadyExpiry()
	if !ok || expiry != "2026-12-30T00:00:00.000Z" {
		t.Errorf("ReadyExpiry = %q, %v; want %q, true", expiry, ok, "2026-12-30T00:00:00.000Z")
	}
	if stored.Renewal == nil || stored.Renewal.CertificateID != "cert_2" {
		t.Errorf("Renewal = %+v; want certificateID cert_2", stored.Renewal)
	}

	written, err := json.Marshal(&stored)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	if got, want := decodeJSON(t, string(written)), decodeJSON(t, exported); !reflect.DeepEqual(got, want) {
		t.Errorf("record round trip = %s; want value equal to the exported record", written)
	}
	if string(written) != rewritten {
		t.Errorf("record bytes = %s; want %s", written, rewritten)
	}
}

func TestOptionalFieldsStayAbsent(t *testing.T) {
	stored := StoredTunnel{
		Version:   1,
		ID:        "abcdefghijkl",
		Hostname:  "abcdefghijkl.selvage-tunnel.example",
		State:     protocol.TunnelOnline,
		TokenHash: "00ff",
		CreatedAt: "2026-10-01T00:00:00.000Z",
	}
	written, err := json.Marshal(&stored)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	want := `{"version":1,"id":"abcdefghijkl","hostname":"abcdefghijkl.selvage-tunnel.example","state":"online","tokenHash":"00ff","createdAt":"2026-10-01T00:00:00.000Z"}`
	if string(written) != want {
		t.Errorf("record bytes = %s; want %s", written, want)
	}
	for _, key := range []string{"certificateID", "deletedAt", "certificate", "certificateCsr", "certificateIdentifiers", "certificateStartedAt", "lastConnectedAt", "renewal"} {
		var decoded map[string]any
		if err := json.Unmarshal(written, &decoded); err != nil {
			t.Fatalf("unmarshal written record: %v", err)
		}
		if _, present := decoded[key]; present {
			t.Errorf("absent field %q was serialized", key)
		}
	}
}

func TestIdentifiersFallbackAndEmpty(t *testing.T) {
	stored := StoredTunnel{Hostname: "abcdefghijkl.selvage-tunnel.example"}
	if got, want := stored.Identifiers(), []string{"abcdefghijkl.selvage-tunnel.example"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Identifiers() = %v; want %v", got, want)
	}

	empty := []string{}
	stored.CertificateIdentifiers = &empty
	if got := stored.Identifiers(); len(got) != 0 {
		t.Errorf("Identifiers() = %v; want empty", got)
	}
	if got, want := string(mustMarshal(t, &stored)), `{"version":0,"id":"","hostname":"abcdefghijkl.selvage-tunnel.example","state":"","tokenHash":"","createdAt":"","certificateIdentifiers":[]}`; got != want {
		t.Errorf("empty identifiers bytes = %s; want %s", got, want)
	}

	names := []string{"abcdefghijkl.selvage-tunnel.example", "*.abcdefghijkl.selvage-tunnel.example"}
	stored.CertificateIdentifiers = &names
	copied := stored.Identifiers()
	copied[0] = "changed"
	if names[0] != "abcdefghijkl.selvage-tunnel.example" {
		t.Errorf("Identifiers() aliases the stored slice")
	}
}

func TestReadyExpiryVariants(t *testing.T) {
	for _, test := range []struct {
		name      string
		state     protocol.CertificateState
		ready     bool
		expiry    string
		certReady bool
	}{
		{"challenge", protocol.CertificateState{Type: protocol.CertificateChallenge, Token: "T", Key: "K"}, false, "", false},
		{"issuing", protocol.CertificateState{Type: protocol.CertificateIssuing}, false, "", false},
		{"ready", protocol.CertificateState{Type: protocol.CertificateReady, Certificate: "C", Chain: "CH", Expiry: "E"}, true, "E", false},
		{"failed", protocol.CertificateState{Type: protocol.CertificateFailed, Reason: "R"}, false, "", false},
	} {
		stored := StoredTunnel{Certificate: &protocol.CertificateInfo{ID: "cert_1", State: test.state}}
		expiry, ready := stored.ReadyExpiry()
		if ready != test.ready || expiry != test.expiry {
			t.Errorf("%s: ReadyExpiry = %q, %v; want %q, %v", test.name, expiry, ready, test.expiry, test.ready)
		}
		if stored.CertificateReady() != test.certReady {
			t.Errorf("%s: CertificateReady = %v; want %v", test.name, stored.CertificateReady(), test.certReady)
		}
	}

	stored := StoredTunnel{}
	if stored.CertificateReady() || stored.IsDeleted() {
		t.Errorf("empty record reports ready or deleted")
	}
	deletedAt := "2026-10-04T00:00:00.000Z"
	stored.DeletedAt = &deletedAt
	if !stored.IsDeleted() {
		t.Errorf("DeletedAt set but IsDeleted = false")
	}
}

func TestTunnelViewShape(t *testing.T) {
	view := TunnelView{ID: "abcdefghijkl", Hostname: "abcdefghijkl.selvage-tunnel.example", State: protocol.TunnelOnline}
	written := mustMarshal(t, view)
	if want := `{"id":"abcdefghijkl","hostname":"abcdefghijkl.selvage-tunnel.example","state":"online"}`; string(written) != want {
		t.Errorf("TunnelView bytes = %s; want %s", written, want)
	}
	certificateID := "cert_1"
	view.CertificateID = &certificateID
	if want := `{"id":"abcdefghijkl","hostname":"abcdefghijkl.selvage-tunnel.example","state":"online","certificateID":"cert_1"}`; string(mustMarshal(t, view)) != want {
		t.Errorf("TunnelView bytes = %s; want %s", mustMarshal(t, view), want)
	}
}

func TestCertificateStateKeyOrder(t *testing.T) {
	for _, test := range []struct {
		state protocol.CertificateState
		want  string
	}{
		{protocol.CertificateState{Type: protocol.CertificateChallenge, Token: "T", Key: "K"}, `{"type":"challenge","token":"T","key":"K"}`},
		{protocol.CertificateState{Type: protocol.CertificateIssuing}, `{"type":"issuing"}`},
		{protocol.CertificateState{Type: protocol.CertificateReady, Certificate: "C", Chain: "CH", Expiry: "E"}, `{"type":"ready","certificate":"C","chain":"CH","expiry":"E"}`},
		{protocol.CertificateState{Type: protocol.CertificateFailed, Reason: "R"}, `{"type":"failed","reason":"R"}`},
	} {
		if got := string(mustMarshal(t, test.state)); got != test.want {
			t.Errorf("CertificateState bytes = %s; want %s", got, test.want)
		}
	}
}

func mustMarshal(t *testing.T, value any) []byte {
	t.Helper()
	written, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return written
}

// TestRejectsUnknownTunnelState checks that an unknown lowercase state value
// fails to decode instead of being stored as an arbitrary string.
func TestRejectsUnknownTunnelState(t *testing.T) {
	var stored StoredTunnel
	input := `{"version":1,"id":"abcdefghijkl","hostname":"abcdefghijkl.selvage-tunnel.example","tokenHash":"00ff","state":"bogus","createdAt":"2026-10-01T00:00:00.000Z"}`
	if err := json.Unmarshal([]byte(input), &stored); err == nil {
		t.Fatal("unknown tunnel state was accepted")
	}
}

// TestRejectsIncompleteRenewal checks that `{}` fails because both renewal fields are required.
func TestRejectsIncompleteRenewal(t *testing.T) {
	var stored StoredTunnel
	input := `{"version":1,"id":"abcdefghijkl","hostname":"abcdefghijkl.selvage-tunnel.example","tokenHash":"00ff","state":"online","createdAt":"2026-10-01T00:00:00.000Z","renewal":{}}`
	if err := json.Unmarshal([]byte(input), &stored); err == nil {
		t.Fatal("incomplete renewal was accepted")
	}
}

// TestStoredTunnelRequiresSerdeFields checks that version, id, hostname, state,
// tokenHash, and createdAt are all required.
func TestStoredTunnelRequiresSerdeFields(t *testing.T) {
	valid := `{"version":1,"id":"abcdefghijkl","hostname":"abcdefghijkl.selvage-tunnel.example","tokenHash":"00ff","state":"online","createdAt":"2026-10-01T00:00:00.000Z"}`
	for _, field := range []string{"version", "id", "hostname", "state", "tokenHash", "createdAt"} {
		var value map[string]any
		if err := json.Unmarshal([]byte(valid), &value); err != nil {
			t.Fatalf("decode fixture: %v", err)
		}
		delete(value, field)
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("encode fixture: %v", err)
		}
		var stored StoredTunnel
		if err := json.Unmarshal(encoded, &stored); err == nil {
			t.Errorf("missing %s was accepted", field)
		}
	}
}

func TestCertificateReadyHonorsExpiry(t *testing.T) {
	now := uint64(1_700_000_000_000)
	state := protocol.CertificateState{Type: protocol.CertificateReady, Certificate: "C", Chain: "CH"}
	future := StoredTunnel{Certificate: &protocol.CertificateInfo{ID: "cert", State: withExpiry(state, clock.ISO(now+1))}}
	if !future.CertificateReadyAt(now) {
		t.Fatal("a future certificate was not ready")
	}
	expired := StoredTunnel{Certificate: &protocol.CertificateInfo{ID: "cert", State: withExpiry(state, clock.ISO(now))}}
	if expired.CertificateReadyAt(now) {
		t.Fatal("an expired certificate was ready")
	}
	invalid := StoredTunnel{Certificate: &protocol.CertificateInfo{ID: "cert", State: withExpiry(state, "not-a-date")}}
	if invalid.CertificateReadyAt(now) {
		t.Fatal("an unreadable expiry was ready")
	}
}

func withExpiry(state protocol.CertificateState, expiry string) protocol.CertificateState {
	state.Expiry = expiry
	return state
}
