package migration

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// tokenHash is a valid 64-character lowercase hex token hash.
const tokenHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// exportClock is a manual clock fixed at `2026-01-01T00:00:00.000Z`.
func exportClock() clock.Clock {
	clk, _ := clock.NewManual(1767225600000)
	return clk
}

func sampleTunnel(id string) record.StoredTunnel {
	return record.StoredTunnel{
		Version:   1,
		ID:        id,
		Hostname:  id + ".example.com",
		State:     protocol.TunnelOnline,
		TokenHash: tokenHash,
		CreatedAt: "2026-01-01T00:00:00.000Z",
	}
}

func sampleRecordJSON(id string) string {
	return `{"version":1,"id":"` + id + `","hostname":"` + id +
		`.example.com","state":"online","tokenHash":"` + tokenHash +
		`","createdAt":"2026-01-01T00:00:00.000Z"}`
}

// fakeStore is a programmable migration.Store: pages come from the test and import outcomes are returned in order.
type fakeStore struct {
	pages       [][]store.ExportRow
	pageCalls   int
	pageErr     error
	pageErrAt   int
	outcomes    []store.ImportOutcome
	imports     []record.StoredTunnel
	alarms      []*uint64
	forces      []bool
	importErr   error
	importErrAt int
	importCall  int
}

func (f *fakeStore) ExportPage(_ context.Context, after *string, limit int) ([]store.ExportRow, error) {
	f.pageCalls++
	if f.pageErr != nil && f.pageCalls == f.pageErrAt {
		return nil, f.pageErr
	}
	index := f.pageCalls - 1
	if index >= len(f.pages) {
		return nil, nil
	}
	rows := f.pages[index]
	if len(rows) > limit {
		rows = rows[:limit]
	}
	return rows, nil
}

func (f *fakeStore) ImportTunnel(
	_ context.Context,
	tunnel record.StoredTunnel,
	alarm *uint64,
	force bool,
	now uint64,
) (store.ImportOutcome, error) {
	f.importCall++
	if f.importErr != nil && (f.importErrAt == 0 || f.importCall == f.importErrAt) {
		return store.ImportInserted, f.importErr
	}
	f.imports = append(f.imports, tunnel)
	f.alarms = append(f.alarms, alarm)
	f.forces = append(f.forces, force)
	if index := f.importCall - 1; index < len(f.outcomes) {
		return f.outcomes[index], nil
	}
	return store.ImportInserted, nil
}

// collect joins the export stream into one byte slice and returns the last chunk error, if any.
func collect(t *testing.T, chunks <-chan Chunk) ([]byte, error) {
	t.Helper()
	var data []byte
	var last error
	for chunk := range chunks {
		if chunk.Err != nil {
			last = chunk.Err
			continue
		}
		data = append(data, chunk.Bytes...)
	}
	return data, last
}

// Checks pagination byte for byte: header, `\n` / `,\n` prefixes, and the `\n]}\n` ending.
func TestExportMatchesUpstreamBytes(t *testing.T) {
	fake := &fakeStore{pages: [][]store.ExportRow{
		{
			{ID: "a", Record: sampleTunnel("a")},
			{ID: "b", Record: sampleTunnel("b"), Alarm: uint64Ptr(1234)},
		},
		{
			{ID: "c", Record: sampleTunnel("c"), Alarm: uint64Ptr(1500)},
		},
	}}
	data, err := collect(t, Export(context.Background(), fake, exportClock(), 2))
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	expected := `{"version":1,"exportedAt":"2026-01-01T00:00:00.000Z","records":[` + "\n" +
		`{"record":` + sampleRecordJSON("a") + `,"alarm":null},` + "\n" +
		`{"record":` + sampleRecordJSON("b") + `,"alarm":1234.0},` + "\n" +
		`{"record":` + sampleRecordJSON("c") + `,"alarm":1500.0}` + "\n" +
		"]}\n"
	if string(data) != expected {
		t.Fatalf("export bytes mismatch\n got: %q\nwant: %q", string(data), expected)
	}
	if fake.pageCalls != 2 {
		t.Fatalf("page calls = %d, want 2 (the short page ends the loop)", fake.pageCalls)
	}
}

// Checks that zero records still write the full skeleton.
func TestExportEmptyFileMatchesUpstreamBytes(t *testing.T) {
	fake := &fakeStore{}
	data, err := collect(t, Export(context.Background(), fake, exportClock(), ExportPage))
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	expected := `{"version":1,"exportedAt":"2026-01-01T00:00:00.000Z","records":[` + "\n]}\n"
	if string(data) != expected {
		t.Fatalf("export bytes mismatch\n got: %q\nwant: %q", string(data), expected)
	}
}

// TestExportSendsFailureLast checks that a failure first sends the bytes already read, then an error chunk, without closing the file.
func TestExportSendsFailureLast(t *testing.T) {
	fake := &fakeStore{
		pages:     [][]store.ExportRow{{{ID: "a", Record: sampleTunnel("a")}}},
		pageErr:   errors.New("database is gone"),
		pageErrAt: 2,
	}
	data, err := collect(t, Export(context.Background(), fake, exportClock(), 1))
	if err == nil || err.Error() != "database is gone" {
		t.Fatalf("export error = %v, want the store failure", err)
	}
	if strings.Contains(string(data), "\n]}\n") {
		t.Fatalf("a failed export must not close the file: %q", string(data))
	}
	if !strings.Contains(string(data), sampleRecordJSON("a")) {
		t.Fatalf("the page read before the failure must still be streamed: %q", string(data))
	}
}

// TestExportClampsPageSize checks that a page size of 0 or less is treated as 1.
func TestExportClampsPageSize(t *testing.T) {
	fake := &fakeStore{pages: [][]store.ExportRow{
		{{ID: "a", Record: sampleTunnel("a")}},
		{{ID: "b", Record: sampleTunnel("b")}},
	}}
	data, err := collect(t, Export(context.Background(), fake, exportClock(), 0))
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if !strings.Contains(string(data), sampleRecordJSON("a")) || !strings.Contains(string(data), sampleRecordJSON("b")) {
		t.Fatalf("both records must be exported one per page: %q", string(data))
	}
}

// TestCheckOrderAndMessages checks the import gate's decision order and messages one by one.
func TestCheckOrderAndMessages(t *testing.T) {
	cases := []struct {
		name    string
		tunnel  record.StoredTunnel
		message string
	}{
		{
			name:    "bad id",
			tunnel:  record.StoredTunnel{ID: "Bad_ID", Hostname: "Bad_ID.example.com", TokenHash: tokenHash},
			message: `"Bad_ID" is not a tunnel ID`,
		},
		{
			name:    "hostname is not the tunnel",
			tunnel:  record.StoredTunnel{ID: "a", Hostname: "b.example.com", TokenHash: tokenHash},
			message: `hostname "b.example.com" is not a.example.com`,
		},
		{
			name:    "token hash is not hex",
			tunnel:  record.StoredTunnel{ID: "a", Hostname: "a.example.com", TokenHash: strings.Repeat("z", 64)},
			message: "the token hash is not SHA-256 hex",
		},
		{
			name:    "token hash is too short",
			tunnel:  record.StoredTunnel{ID: "a", Hostname: "a.example.com", TokenHash: "abcd"},
			message: "the token hash is not SHA-256 hex",
		},
		{
			name: "identifiers reach past the tunnel",
			tunnel: record.StoredTunnel{
				ID:                     "a",
				Hostname:               "a.example.com",
				TokenHash:              tokenHash,
				CertificateIdentifiers: &[]string{"evil.example.com"},
			},
			message: `"evil.example.com" is not a name of tunnel a`,
		},
		{
			name: "wildcard only is not enough",
			tunnel: record.StoredTunnel{
				ID:                     "a",
				Hostname:               "a.example.com",
				TokenHash:              tokenHash,
				CertificateIdentifiers: &[]string{"*.a.example.com"},
			},
			message: "a.example.com is not requested",
		},
		{
			name: "valid record with identifiers",
			tunnel: record.StoredTunnel{
				ID:                     "a",
				Hostname:               "a.example.com",
				TokenHash:              tokenHash,
				CertificateIdentifiers: &[]string{"a.example.com", "*.a.example.com"},
			},
		},
		{
			name:   "valid record without identifiers",
			tunnel: record.StoredTunnel{ID: "a", Hostname: "a.example.com", TokenHash: tokenHash},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			tunnel := testCase.tunnel
			err := Check(&tunnel, "example.com")
			if testCase.message == "" {
				if err != nil {
					t.Fatalf("check: %v", err)
				}
				return
			}
			if err == nil || err.Error() != testCase.message {
				t.Fatalf("check error = %v, want %q", err, testCase.message)
			}
		})
	}
}

// TestImportCountsEveryOutcome covers the four outcomes, skipped, rejected, and ids.
func TestImportCountsEveryOutcome(t *testing.T) {
	fake := &fakeStore{outcomes: []store.ImportOutcome{
		store.ImportInserted,
		store.ImportUpdated,
		store.ImportUnchanged,
		store.ImportKeptLocal,
	}}
	file := ExportFile{Version: 1, Records: []ExportedRecord{
		{Record: tunnelPtr(sampleTunnel("a")), Alarm: floatPtr(1234.5)},
		{Record: tunnelPtr(sampleTunnel("b")), Alarm: floatPtr(0)},
		{Record: tunnelPtr(sampleTunnel("c"))},
		{Record: tunnelPtr(sampleTunnel("d"))},
		{Alarm: floatPtr(9)},
		{Record: tunnelPtr(record.StoredTunnel{ID: "e", Hostname: "other.example.com", TokenHash: tokenHash})},
	}}
	summary, err := Import(context.Background(), fake, exportClock(), "example.com", file, true)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if summary.Inserted != 1 || summary.Updated != 1 || summary.Unchanged != 1 || summary.KeptLocal != 1 {
		t.Fatalf("counts = %+v, want one of each outcome", summary)
	}
	if summary.Skipped != 1 {
		t.Fatalf("skipped = %d, want 1 (the entry without a record)", summary.Skipped)
	}
	if len(summary.Rejected) != 1 || !strings.HasPrefix(summary.Rejected[0], "e: ") {
		t.Fatalf("rejected = %v, want one refusal for e", summary.Rejected)
	}
	if len(summary.IDs) != 4 || summary.IDs[0] != "a" || summary.IDs[3] != "d" {
		t.Fatalf("ids = %v, want [a b c d]", summary.IDs)
	}
	if len(fake.imports) != 4 {
		t.Fatalf("store calls = %d, want 4", len(fake.imports))
	}
	if fake.alarms[0] == nil || *fake.alarms[0] != 1234 {
		t.Fatalf("alarm = %v, want 1234", fake.alarms[0])
	}
	if fake.alarms[1] != nil {
		t.Fatalf("alarm = %v, want nil for a non-positive value", fake.alarms[1])
	}
	for index, force := range fake.forces {
		if !force {
			t.Fatalf("store call %d did not receive force", index)
		}
	}
}

// TestImportRejectsUnsupportedVersion processes nothing when the version is not 1.
func TestImportRejectsUnsupportedVersion(t *testing.T) {
	fake := &fakeStore{}
	file := ExportFile{Version: 2, Records: []ExportedRecord{{Record: tunnelPtr(sampleTunnel("a"))}}}
	if _, err := Import(context.Background(), fake, exportClock(), "example.com", file, false); err == nil ||
		!strings.Contains(err.Error(), "unsupported export version 2") {
		t.Fatalf("import error = %v, want the unsupported version", err)
	}
	if len(fake.imports) != 0 {
		t.Fatalf("store calls = %d, want 0", len(fake.imports))
	}
}

// TestImportPropagatesStoreFailure aborts immediately on a store failure.
func TestImportPropagatesStoreFailure(t *testing.T) {
	fake := &fakeStore{importErr: errors.New("deadlock")}
	file := ExportFile{Version: 1, Records: []ExportedRecord{{Record: tunnelPtr(sampleTunnel("a"))}}}
	if _, err := Import(context.Background(), fake, exportClock(), "example.com", file, false); err == nil ||
		err.Error() != "deadlock" {
		t.Fatalf("import error = %v, want the store failure", err)
	}
}

// TestExportedRecordMarshalShape checks the byte shape of optional fields and alarm.
func TestExportedRecordMarshalShape(t *testing.T) {
	cases := []struct {
		name     string
		entry    ExportedRecord
		expected string
	}{
		{
			name:     "record without alarm",
			entry:    ExportedRecord{Record: tunnelPtr(sampleTunnel("a"))},
			expected: `{"record":` + sampleRecordJSON("a") + `,"alarm":null}`,
		},
		{
			name:     "object-only entry",
			entry:    ExportedRecord{ObjectID: stringPtr("abc"), Alarm: floatPtr(1700000000000)},
			expected: `{"objectId":"abc","alarm":1700000000000.0}`,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			data, err := json.Marshal(testCase.entry)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(data) != testCase.expected {
				t.Fatalf("bytes mismatch\n got: %q\nwant: %q", string(data), testCase.expected)
			}
		})
	}
}

// TestExportedRecordUnmarshalDefaults treats missing fields as nil.
func TestExportedRecordUnmarshalDefaults(t *testing.T) {
	var entry ExportedRecord
	if err := json.Unmarshal([]byte(`{"record":`+sampleRecordJSON("a")+`}`), &entry); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if entry.Record == nil || entry.Record.ID != "a" {
		t.Fatalf("record = %+v, want tunnel a", entry.Record)
	}
	if entry.ObjectID != nil || entry.Alarm != nil {
		t.Fatalf("optional fields = %v / %v, want nil", entry.ObjectID, entry.Alarm)
	}
}

func tunnelPtr(value record.StoredTunnel) *record.StoredTunnel { return &value }

func stringPtr(value string) *string { return &value }

func uint64Ptr(value uint64) *uint64 { return &value }

func floatPtr(value float64) *float64 { return &value }

func TestImportReturnsWrittenIDsOnPartialFailure(t *testing.T) {
	fake := &fakeStore{
		outcomes:    []store.ImportOutcome{store.ImportInserted},
		importErr:   errors.New("deadlock"),
		importErrAt: 2,
	}
	file := ExportFile{Version: 1, Records: []ExportedRecord{
		{Record: tunnelPtr(sampleTunnel("a"))},
		{Record: tunnelPtr(sampleTunnel("b"))},
	}}
	summary, err := Import(context.Background(), fake, exportClock(), "example.com", file, false)
	if err == nil || err.Error() != "deadlock" {
		t.Fatalf("import error = %v, want deadlock", err)
	}
	if len(summary.IDs) != 1 || summary.IDs[0] != "a" {
		t.Fatalf("ids = %v, want [a]", summary.IDs)
	}
}
