package clock

import (
	"testing"
)

// TestRoundTripsJavaScriptTimestamps checks JavaScript timestamp round trips.
func TestRoundTripsJavaScriptTimestamps(t *testing.T) {
	milliseconds, ok := ParseISO("2026-10-09T12:34:56.789Z")
	if !ok {
		t.Fatalf("ParseISO(2026-10-09T12:34:56.789Z) failed")
	}
	if got := ISO(milliseconds); got != "2026-10-09T12:34:56.789Z" {
		t.Fatalf("ISO(%d) = %q, want %q", milliseconds, got, "2026-10-09T12:34:56.789Z")
	}
	if got := ISO(0); got != "1970-01-01T00:00:00.000Z" {
		t.Fatalf("ISO(0) = %q, want %q", got, "1970-01-01T00:00:00.000Z")
	}
	if _, ok := ParseISO("not a date"); ok {
		t.Fatalf("ParseISO(not a date) should fail")
	}
}

// TestManualClockOnlyMovesWhenTold checks the manual clock: time changes only when the handle advances.
func TestManualClockOnlyMovesWhenTold(t *testing.T) {
	clock, handle := NewManual(1_000)
	if got := clock.NowMS(); got != 1_000 {
		t.Fatalf("NowMS() = %d, want 1000", got)
	}
	handle.Add(MinuteMS)
	if got := clock.NowMS(); got != 61_000 {
		t.Fatalf("NowMS() after advancing = %d, want 61000", got)
	}
	if got := clock.ISO(); got != "1970-01-01T00:01:01.000Z" {
		t.Fatalf("ISO() = %q, want %q", got, "1970-01-01T00:01:01.000Z")
	}
	copied := clock
	handle.Add(SecondMS)
	if got := copied.NowMS(); got != 62_000 {
		t.Fatalf("copied clock NowMS() = %d, want 62000 from the shared source", got)
	}
}

// TestParseWeakAcceptsTheDocumentedForms checks each accepted and rejected form of the weak RFC 3339 parser.
func TestParseWeakAcceptsTheDocumentedForms(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  uint64
		ok    bool
	}{
		{"milliseconds Z", "2026-10-09T12:34:56.789Z", 1_791_549_296_789, true},
		{"space separated, no zone", "2026-10-09 12:34:56", 1_791_549_296_000, true},
		{"seconds are mandatory", "2026-10-09T12:34Z", 0, false},
		{"date only", "2026-10-09", 0, false},
		{"lowercase t/z", "2026-10-09t12:34:56z", 0, false},
		{"fractional seconds truncated to milliseconds", "2026-10-09T12:34:56.7891234Z", 1_791_549_296_789, true},
		{"colon +00:00", "2026-10-09T12:34:56.789+00:00", 1_791_549_296_789, true},
		{"fraction with +08:00 ignores offset", "2026-10-09T20:34:56.789+08:00", 1_791_578_096_789, true},
		{"no fraction +00:00", "2026-10-09T12:34:56+00:00", 1_791_549_296_000, true},
		{"no fraction +08:00 rejected", "2026-10-09T12:34:56+08:00", 0, false},
		{"offset without colon rejected", "2026-10-09T12:34:56.789+0000", 0, false},
		{"hour-only offset rejected", "2026-10-09T12:34:56.789+00", 0, false},
		{"negative offset rejected", "2026-10-09T12:34:56.789-08:00", 0, false},
		{"leading and trailing whitespace", "  2026-10-09T12:34:56.789Z  ", 1_791_549_296_789, true},
		{"before 1970", "1969-12-31T23:59:59.999Z", 0, false},
		{"leap second treated as 59", "2026-10-09T12:34:60Z", 1_791_549_299_000, true},
		{"February 29 in a non-leap year", "2026-02-29T00:00:00Z", 0, false},
		{"February 29 in a leap year", "2024-02-29T00:00:00Z", 1_709_164_800_000, true},
		{"month 13", "2026-13-01T00:00:00Z", 0, false},
		{"hour 25", "2026-10-09T25:00:00Z", 0, false},
		{"Z after a fraction must be last", "2026-10-09T12:34:56.789Zx", 0, false},
		{"junk after Z without a fraction", "2026-10-09T12:34:56Zx", 1_791_549_296_000, true},
		{"empty fraction with Z", "2026-10-09T12:34:56.Z", 1_791_549_296_000, true},
		{"empty string", "", 0, false},
	}
	for _, testCase := range cases {
		milliseconds, ok := ParseISO(testCase.value)
		if ok != testCase.ok {
			t.Fatalf("%s: ParseISO(%q) ok = %v, want %v", testCase.name, testCase.value, ok, testCase.ok)
		}
		if ok && milliseconds != testCase.want {
			t.Fatalf("%s: ParseISO(%q) = %d, want %d", testCase.name, testCase.value, milliseconds, testCase.want)
		}
	}
}
