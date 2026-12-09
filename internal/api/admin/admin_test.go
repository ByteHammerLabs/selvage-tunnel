package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

const adminToken = "admin-secret"

const tokenHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// fixedClock returns a manual clock set to 2026-01-01T00:00:00.000Z.
func fixedClock() clock.Clock {
	clk, _ := clock.NewManual(1767225600000)
	return clk
}

func sampleTunnel(id string) record.StoredTunnel {
	return record.StoredTunnel{
		Version:   1,
		ID:        id,
		Hostname:  id + ".selvage-tunnel.test",
		State:     protocol.TunnelOnline,
		TokenHash: tokenHash,
		CreatedAt: "2026-01-01T00:00:00.000Z",
	}
}

func sampleRecordJSON(id string) string {
	return `{"version":1,"id":"` + id + `","hostname":"` + id +
		`.selvage-tunnel.test","state":"online","tokenHash":"` + tokenHash +
		`","createdAt":"2026-01-01T00:00:00.000Z"}`
}

// fakeStore implements only the three methods used by the admin routes. The
// embedded nil interface supplies the rest and panics if called, proving that admin
// does not reach into other storage operations.
type fakeStore struct {
	store.Store
	counts    store.Counts
	countsErr error
	rows      []store.ExportRow
	exportErr error
	outcomes  []store.ImportOutcome
	imports   []record.StoredTunnel
	alarms    []*uint64
	forces    []bool
}

func (f *fakeStore) Counts(context.Context) (store.Counts, error) {
	if f.countsErr != nil {
		return store.Counts{}, f.countsErr
	}
	return f.counts, nil
}

func (f *fakeStore) ExportPage(_ context.Context, _ *string, _ int) ([]store.ExportRow, error) {
	if f.exportErr != nil {
		return nil, f.exportErr
	}
	rows := f.rows
	f.rows = nil
	return rows, nil
}

func (f *fakeStore) ImportTunnel(
	_ context.Context,
	tunnel record.StoredTunnel,
	alarm *uint64,
	force bool,
	_ uint64,
) (store.ImportOutcome, error) {
	f.imports = append(f.imports, tunnel)
	f.alarms = append(f.alarms, alarm)
	f.forces = append(f.forces, force)
	if index := len(f.imports) - 1; index < len(f.outcomes) {
		return f.outcomes[index], nil
	}
	return store.ImportInserted, nil
}

func testAdmin(t *testing.T, fake *fakeStore, cluster *ClusterInfo) (TokenAdmin, *api.App) {
	t.Helper()
	app := &api.App{Service: service.New("selvage-tunnel.test", fake, fixedClock(), nil)}
	return TokenAdmin{TokenHash: crypto.HashToken(adminToken), Cluster: cluster}, app
}

func drain(t *testing.T, stream api.StreamBody) []byte {
	t.Helper()
	if closer, ok := stream.(interface{ Close() error }); ok {
		defer func() { _ = closer.Close() }()
	}
	var data []byte
	for {
		chunk, err := stream.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return data
			}
			t.Fatalf("stream: %v", err)
		}
		data = append(data, chunk...)
	}
}

// TestAuthorizedMatchesOnlyTheConfiguredToken checks that empty tokens are always
// rejected and other tokens use a constant-time hash comparison.
func TestAuthorizedMatchesOnlyTheConfiguredToken(t *testing.T) {
	admin := TokenAdmin{TokenHash: crypto.HashToken(adminToken)}
	if !admin.Authorized(adminToken) {
		t.Fatal("the configured token must be accepted")
	}
	if admin.Authorized("") {
		t.Fatal("an empty token must be refused")
	}
	if admin.Authorized("admin-secret2") {
		t.Fatal("a different token must be refused")
	}
}

// TestUnknownPathIsNotFound checks that an unknown path returns 404 with no body.
func TestUnknownPathIsNotFound(t *testing.T) {
	admin, app := testAdmin(t, &fakeStore{}, nil)
	response := admin.Handle(context.Background(), app, "nope", nil)
	if response.Status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", response.Status)
	}
	if len(response.Body) != 0 || response.Stream != nil {
		t.Fatalf("404 must have no body: %+v", response)
	}
}

// TestForceFlagIsASegment checks that a query segment must be exactly force=1 and
// is not URL-decoded.
func TestForceFlagIsASegment(t *testing.T) {
	cases := map[string]bool{
		"":                 false,
		"force=1":          true,
		"x=1&force=1":      true,
		"force=1&x=2":      true,
		"force=10":         false,
		"force=01":         false,
		"xforce=1":         false,
		"force%3D1":        false,
		"force=1&force=10": true,
	}
	for query, expected := range cases {
		if actual := forceRequested(query); actual != expected {
			t.Fatalf("forceRequested(%q) = %v, want %v", query, actual, expected)
		}
	}
}

// TestImportRejectsMalformedJSON checks that a parse failure returns 400 with an
// error body.
func TestImportRejectsMalformedJSON(t *testing.T) {
	admin, app := testAdmin(t, &fakeStore{}, nil)
	response := admin.Handle(context.Background(), app, "import", []byte("{"))
	if response.Status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.Status)
	}
	if contentType := response.Header.Get("Content-Type"); contentType != "application/json" {
		t.Fatalf("content type = %q", contentType)
	}
	var body map[string]string
	if err := json.Unmarshal(response.Body, &body); err != nil {
		t.Fatalf("body %q is not JSON: %v", response.Body, err)
	}
	if body["error"] == "" {
		t.Fatalf("body = %q, want an error message", response.Body)
	}
}

// TestImportWritesThroughTheStore checks that a valid file goes through
// migration.Import, returns 200 with a summary, and takes force from the query string.
func TestImportWritesThroughTheStore(t *testing.T) {
	fake := &fakeStore{outcomes: []store.ImportOutcome{store.ImportInserted, store.ImportKeptLocal}}
	admin, app := testAdmin(t, fake, nil)
	body := []byte(`{"version":1,"records":[` +
		`{"record":` + sampleRecordJSON("a") + `,"alarm":1234.0},` +
		`{"record":` + sampleRecordJSON("b") + `,"alarm":null}]}`)
	response := admin.Handle(context.Background(), app, "import?force=1", body)
	if response.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", response.Status, response.Body)
	}
	var summary map[string]any
	if err := json.Unmarshal(response.Body, &summary); err != nil {
		t.Fatalf("body %q is not JSON: %v", response.Body, err)
	}
	if summary["inserted"] != float64(1) || summary["kept_local"] != float64(1) {
		t.Fatalf("summary = %v, want one inserted and one kept_local", summary)
	}
	if ids, _ := summary["ids"].([]any); len(ids) != 2 || ids[0] != "a" || ids[1] != "b" {
		t.Fatalf("ids = %v, want [a b]", summary["ids"])
	}
	if len(fake.imports) != 2 {
		t.Fatalf("store calls = %d, want 2", len(fake.imports))
	}
	if fake.alarms[0] == nil || *fake.alarms[0] != 1234 {
		t.Fatalf("alarm = %v, want 1234", fake.alarms[0])
	}
	if !fake.forces[0] || !fake.forces[1] {
		t.Fatalf("forces = %v, want both true", fake.forces)
	}
}

// TestImportWithoutForce checks that force is false when the query string has no
// segment exactly equal to force=1.
func TestImportWithoutForce(t *testing.T) {
	fake := &fakeStore{}
	admin, app := testAdmin(t, fake, nil)
	body := []byte(`{"version":1,"records":[{"record":` + sampleRecordJSON("a") + `}]}`)
	response := admin.Handle(context.Background(), app, "import?force=10", body)
	if response.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", response.Status, response.Body)
	}
	if len(fake.forces) != 1 || fake.forces[0] {
		t.Fatalf("forces = %v, want [false]", fake.forces)
	}
}

// The export stream produces the same byte shape as migration.
func TestExportStreamsTheUpstreamFileShape(t *testing.T) {
	fake := &fakeStore{rows: []store.ExportRow{{ID: "a", Record: sampleTunnel("a"), Alarm: uint64Pointer(77)}}}
	admin, app := testAdmin(t, fake, nil)
	response := admin.Handle(context.Background(), app, "export", nil)
	if response.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Status)
	}
	if contentType := response.Header.Get("Content-Type"); contentType != "application/json" {
		t.Fatalf("content type = %q", contentType)
	}
	if response.Stream == nil {
		t.Fatal("export must stream the body")
	}
	expected := `{"version":1,"exportedAt":"2026-01-01T00:00:00.000Z","records":[` + "\n" +
		`{"record":` + sampleRecordJSON("a") + `,"alarm":77.0}` + "\n" +
		"]}\n"
	if data := drain(t, response.Stream); string(data) != expected {
		t.Fatalf("export bytes mismatch\n got: %q\nwant: %q", string(data), expected)
	}
}

// TestStatsWithoutCluster checks that a single machine returns only counts and local
// counters, with JSON object keys in ascending order.
func TestStatsWithoutCluster(t *testing.T) {
	fake := &fakeStore{counts: store.Counts{
		Tunnels:           3,
		Deleted:           1,
		ImportedUnchanged: 2,
		Alarms:            4,
		JobsPending:       5,
		JobsFailed:        6,
	}}
	admin, app := testAdmin(t, fake, nil)
	app.Stats.TunnelConnections.Store(7)
	response := admin.Handle(context.Background(), app, "stats", nil)
	if response.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Status)
	}
	expected := `{"alarms":4,"bridges_attached":0,"deleted":1,"imported_unchanged":2,` +
		`"jobs_failed":6,"jobs_pending":5,"tunnel_connections":7,"tunnels":3}`
	if string(response.Body) != expected {
		t.Fatalf("stats bytes mismatch\n got: %q\nwant: %q", string(response.Body), expected)
	}
}

// TestStatsWithClusterAddsMachineAndView checks that a cluster adds the machine and
// cluster objects.
func TestStatsWithClusterAddsMachineAndView(t *testing.T) {
	fake := &fakeStore{}
	address := "10.0.0.1:8080"
	cluster := &ClusterInfo{
		MachineID: "m1",
		Region:    "fra",
		Address:   func() *string { return &address },
		View:      func() map[string]any { return map[string]any{"machines": []any{"m1"}} },
	}
	admin, app := testAdmin(t, fake, cluster)
	app.Stats.ForwardedOut.Store(2)
	app.Stats.ForwardedIn.Store(3)
	app.Stats.ForwardFailures.Store(4)
	response := admin.Handle(context.Background(), app, "stats", nil)
	if response.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Status)
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body, &body); err != nil {
		t.Fatalf("body %q is not JSON: %v", response.Body, err)
	}
	machine, ok := body["machine"].(map[string]any)
	if !ok {
		t.Fatalf("machine = %v, want an object", body["machine"])
	}
	if machine["id"] != "m1" || machine["region"] != "fra" || machine["address"] != address {
		t.Fatalf("machine = %v", machine)
	}
	if machine["forwarded_out"] != float64(2) || machine["forwarded_in"] != float64(3) ||
		machine["forward_failures"] != float64(4) {
		t.Fatalf("machine counters = %v", machine)
	}
	if _, ok := machine["tasks"]; !ok {
		t.Fatalf("machine must report tasks: %v", machine)
	}
	if view, ok := body["cluster"].(map[string]any); !ok || view["machines"] == nil {
		t.Fatalf("cluster = %v, want the mesh view", body["cluster"])
	}
	if _, ok := machine["fds"]; !ok {
		t.Fatalf("machine must always report fds (null when unavailable): %v", machine)
	}
}

// TestStatsStoreFailureIsInternalError checks that a counts failure returns 500 with
// an error body.
func TestStatsStoreFailureIsInternalError(t *testing.T) {
	fake := &fakeStore{countsErr: errors.New("database is gone")}
	admin, app := testAdmin(t, fake, nil)
	response := admin.Handle(context.Background(), app, "stats", nil)
	if response.Status != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", response.Status)
	}
	var body map[string]string
	if err := json.Unmarshal(response.Body, &body); err != nil {
		t.Fatalf("body %q is not JSON: %v", response.Body, err)
	}
	if !strings.Contains(body["error"], "database is gone") {
		t.Fatalf("error = %q, want the store failure", body["error"])
	}
}

func uint64Pointer(value uint64) *uint64 { return &value }

func TestExportRejectsOversizedExport(t *testing.T) {
	fake := &fakeStore{rows: []store.ExportRow{{ID: "a", Record: sampleTunnel("a")}}}
	admin, app := testAdmin(t, fake, nil)
	admin.ExportLimit = 64
	response := admin.Handle(context.Background(), app, "export", nil)
	if response.Status != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", response.Status)
	}
	if response.Stream != nil {
		t.Fatal("oversized export must not stream a partial body")
	}
	if !strings.Contains(string(response.Body), "export exceeds 64 bytes") {
		t.Fatalf("body = %q", response.Body)
	}
}

func TestExportFailureReturns500BeforeBody(t *testing.T) {
	fake := &fakeStore{exportErr: errors.New("export failed")}
	admin, app := testAdmin(t, fake, nil)
	response := admin.Handle(context.Background(), app, "export", nil)
	if response.Status != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", response.Status)
	}
	if response.Stream != nil {
		t.Fatal("failed export must not stream a partial body")
	}
	if !strings.Contains(string(response.Body), "export failed") {
		t.Fatalf("body = %q", response.Body)
	}
}
