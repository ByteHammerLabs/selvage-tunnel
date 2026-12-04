package clock

import (
	"testing"
)

// TestRoundTripsJavaScriptTimestamps 对齐上游 clock.rs::round_trips_javascript_timestamps。
func TestRoundTripsJavaScriptTimestamps(t *testing.T) {
	milliseconds, ok := ParseISO("2026-10-09T12:34:56.789Z")
	if !ok {
		t.Fatalf("ParseISO(2026-10-09T12:34:56.789Z) 解析失败")
	}
	if got := ISO(milliseconds); got != "2026-10-09T12:34:56.789Z" {
		t.Fatalf("ISO(%d) = %q, 期望 %q", milliseconds, got, "2026-10-09T12:34:56.789Z")
	}
	if got := ISO(0); got != "1970-01-01T00:00:00.000Z" {
		t.Fatalf("ISO(0) = %q, 期望 %q", got, "1970-01-01T00:00:00.000Z")
	}
	if _, ok := ParseISO("not a date"); ok {
		t.Fatalf("ParseISO(not a date) 应当失败")
	}
}

// TestManualClockOnlyMovesWhenTold 断言上游 manual 时钟的语义：只有推进句柄才改变时间。
func TestManualClockOnlyMovesWhenTold(t *testing.T) {
	clock, handle := NewManual(1_000)
	if got := clock.NowMS(); got != 1_000 {
		t.Fatalf("NowMS() = %d, 期望 1000", got)
	}
	handle.Add(MinuteMS)
	if got := clock.NowMS(); got != 61_000 {
		t.Fatalf("推进后 NowMS() = %d, 期望 61000", got)
	}
	if got := clock.ISO(); got != "1970-01-01T00:01:01.000Z" {
		t.Fatalf("ISO() = %q, 期望 %q", got, "1970-01-01T00:01:01.000Z")
	}
	copied := clock
	handle.Add(SecondMS)
	if got := copied.NowMS(); got != 62_000 {
		t.Fatalf("复制后的时钟 NowMS() = %d, 期望共享同一源 62000", got)
	}
}

// TestParseWeakAcceptsTheDocumentedForms 逐条锁定 humantime 2.4.0 `parse_rfc3339_weak`
func TestParseWeakAcceptsTheDocumentedForms(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  uint64
		ok    bool
	}{
		{"毫秒 Z", "2026-10-09T12:34:56.789Z", 1_791_549_296_789, true},
		{"空格分隔且无时区", "2026-10-09 12:34:56", 1_791_549_296_000, true},
		{"秒不可省略", "2026-10-09T12:34Z", 0, false},
		{"仅日期", "2026-10-09", 0, false},
		{"小写 t/z", "2026-10-09t12:34:56z", 0, false},
		{"小数秒截断到毫秒", "2026-10-09T12:34:56.7891234Z", 1_791_549_296_789, true},
		{"冒号 +00:00", "2026-10-09T12:34:56.789+00:00", 1_791_549_296_789, true},
		{"带小数 +08:00 忽略偏移", "2026-10-09T20:34:56.789+08:00", 1_791_578_096_789, true},
		{"无小数 +00:00", "2026-10-09T12:34:56+00:00", 1_791_549_296_000, true},
		{"无小数 +08:00 拒绝", "2026-10-09T12:34:56+08:00", 0, false},
		{"无冒号偏移拒绝", "2026-10-09T12:34:56.789+0000", 0, false},
		{"仅小时偏移拒绝", "2026-10-09T12:34:56.789+00", 0, false},
		{"负偏移拒绝", "2026-10-09T12:34:56.789-08:00", 0, false},
		{"首尾空白", "  2026-10-09T12:34:56.789Z  ", 1_791_549_296_789, true},
		{"1970 之前", "1969-12-31T23:59:59.999Z", 0, false},
		{"闰秒按 59", "2026-10-09T12:34:60Z", 1_791_549_299_000, true},
		{"非闰年 2 月 29 日", "2026-02-29T00:00:00Z", 0, false},
		{"闰年 2 月 29 日", "2024-02-29T00:00:00Z", 1_709_164_800_000, true},
		{"13 月", "2026-13-01T00:00:00Z", 0, false},
		{"25 时", "2026-10-09T25:00:00Z", 0, false},
		{"小数后 Z 必须在末尾", "2026-10-09T12:34:56.789Zx", 0, false},
		{"无小数 Z 后可跟垃圾", "2026-10-09T12:34:56Zx", 1_791_549_296_000, true},
		{"空小数 Z", "2026-10-09T12:34:56.Z", 1_791_549_296_000, true},
		{"空串", "", 0, false},
	}
	for _, testCase := range cases {
		milliseconds, ok := ParseISO(testCase.value)
		if ok != testCase.ok {
			t.Fatalf("%s: ParseISO(%q) ok = %v, 期望 %v", testCase.name, testCase.value, ok, testCase.ok)
		}
		if ok && milliseconds != testCase.want {
			t.Fatalf("%s: ParseISO(%q) = %d, 期望 %d", testCase.name, testCase.value, milliseconds, testCase.want)
		}
	}
}
