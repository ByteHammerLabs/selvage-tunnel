package logging

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
)

// resetSink 清掉全局出口，避免测试之间互相污染。
func resetSink(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { current.Store(nil) })
	current.Store(nil)
}

// TestWritesFlatJSONLines 移植上游 logging.rs::writes_flat_json_lines（唯一 #[test]）。
func TestWritesFlatJSONLines(t *testing.T) {
	formatter := NewJSON("m1", "iad")
	fields := map[string]any{
		"message":     "attempt failed",
		"attempt":     2,
		"error_class": "nonce",
	}
	line := formatter.Line("warn", "selvage-tunnel_server::jobs", fields)
	if strings.Contains(line, "\n") {
		t.Fatalf("line 不得含换行: %q", line)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(line), &parsed); err != nil {
		t.Fatalf("line 不是合法 JSON: %v (%q)", err, line)
	}
	if parsed["level"] != "warn" {
		t.Fatalf("level = %v", parsed["level"])
	}
	if parsed["message"] != "attempt failed" {
		t.Fatalf("message = %v", parsed["message"])
	}
	if parsed["target"] != "selvage-tunnel_server::jobs" {
		t.Fatalf("target = %v", parsed["target"])
	}
	if parsed["attempt"] != float64(2) {
		t.Fatalf("attempt = %v", parsed["attempt"])
	}
	if parsed["error_class"] != "nonce" {
		t.Fatalf("error_class = %v", parsed["error_class"])
	}
	if parsed["machine"] != "m1" {
		t.Fatalf("machine = %v", parsed["machine"])
	}
	if parsed["region"] != "iad" {
		t.Fatalf("region = %v", parsed["region"])
	}
	timestamp, ok := parsed["timestamp"].(string)
	if !ok || !strings.HasSuffix(timestamp, "Z") {
		t.Fatalf("timestamp = %v", parsed["timestamp"])
	}
}

// TestJSONLineKeyOrder 锁住 §2.3 第 1 条的键序：固定四键 → 事件字段（升序）→ machine → region。
func TestJSONLineKeyOrder(t *testing.T) {
	manual, _ := clock.NewManual(1_700_000_000_000)
	formatter := NewJSONWithClock("m1", "iad", manual)
	fields := map[string]any{"message": "hello", "zeta": 1, "alpha": true}
	line := formatter.Line("info", "target", fields)
	want := `{"timestamp":"2023-11-14T22:13:20.000Z","level":"info","message":"hello","target":"target","alpha":true,"zeta":1,"machine":"m1","region":"iad"}`
	if line != want {
		t.Fatalf("line = %s\nwant = %s", line, want)
	}
}

// TestJSONLineOmitsEmptyMachine 对齐上游 `machine.filter(|id| !id.is_empty())`。
func TestJSONLineOmitsEmptyMachine(t *testing.T) {
	formatter := NewJSON("", "iad")
	line := formatter.Line("info", "target", map[string]any{"message": "m"})
	var parsed map[string]any
	if err := json.Unmarshal([]byte(line), &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := parsed["machine"]; ok {
		t.Fatalf("machine 应整键省略: %s", line)
	}
	if parsed["region"] != "iad" {
		t.Fatalf("region = %v", parsed["region"])
	}
}

// TestJSONLineEventWinsMachineAndRegion 对齐上游 `has("machine")` / `has("region")` 的事件优先。
func TestJSONLineEventWinsMachineAndRegion(t *testing.T) {
	formatter := NewJSON("m1", "iad")
	line := formatter.Line("info", "target", map[string]any{
		"message": "m",
		"machine": "m2",
		"region":  "fra",
	})
	var parsed map[string]any
	if err := json.Unmarshal([]byte(line), &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if parsed["machine"] != "m2" || parsed["region"] != "fra" {
		t.Fatalf("machine/region 应取事件自带值: %s", line)
	}
}

// TestJSONLineEncodesScalars 覆盖 `Fields::Visit` 的标量形状（`2.0` 保留 `.0`，错误折成串）。
func TestJSONLineEncodesScalars(t *testing.T) {
	formatter := NewJSON("", "")
	line := formatter.Line("info", "target", map[string]any{
		"message":  "m",
		"ratio":    2.0,
		"count":    uint64(3),
		"ok":       true,
		"error":    errorString("boom"),
		"quoted":   "a<b>c",
		"not_here": nil,
	})
	for _, want := range []string{
		`"level":"info"`,
		`"message":"m"`,
		`"target":"target"`,
		`"count":3`,
		`"error":"boom"`,
		`"not_here":null`,
		`"ok":true`,
		`"quoted":"a<b>c"`,
		`"ratio":2.0`,
		`"region":""`,
	} {
		if !strings.Contains(line, want) {
			t.Fatalf("line 缺少 %s: %s", want, line)
		}
	}
}

type errorString string

func (value errorString) Error() string { return string(value) }

// TestParseFormat 对齐 clap `ValueEnum` 的两个取值。
func TestParseFormat(t *testing.T) {
	cases := map[string]struct {
		want     Format
		expected bool
	}{
		"json": {FormatJSON, true},
		"text": {FormatText, true},
		"":     {FormatText, false},
		"JSON": {FormatText, false},
	}
	for input, want := range cases {
		format, ok := ParseFormat(input)
		if format != want.want || ok != want.expected {
			t.Fatalf("ParseFormat(%q) = (%v, %v)", input, format, ok)
		}
	}
}

// TestParseFilter 覆盖 `LOG_LEVEL` 子集的缺省级别、target 指令与最长前缀优先。
func TestParseFilter(t *testing.T) {
	cases := []struct {
		env     string
		level   string
		target  string
		enabled bool
	}{
		{"", "debug", "any", false},
		{"", "info", "any", true},
		{"debug", "debug", "any", true},
		{"warn", "info", "any", false},
		{"off", "error", "any", false},
		{"internal/mesh=debug,info", "debug", "internal/mesh", true},
		{"internal/mesh=debug,info", "debug", "internal/jobs", false},
		{"internal/mesh=debug,info", "info", "internal/jobs", true},
		{"internal=error,internal/mesh=info", "warn", "internal/mesh", true},
		{"internal=error,internal/mesh=info", "warn", "internal/jobs", false},
		{"bogus=nonsense", "warn", "any", true},
		{"bogus=nonsense", "debug", "any", false},
	}
	for _, want := range cases {
		filter := ParseFilter(want.env)
		level, ok := ParseLevel(want.level)
		if !ok {
			t.Fatalf("ParseLevel(%q) 失败", want.level)
		}
		if got := filter.Enabled(level, want.target); got != want.enabled {
			t.Fatalf("ParseFilter(%q).Enabled(%s, %s) = %v，want %v",
				want.env, want.level, want.target, got, want.enabled)
		}
	}
}

// TestTextLineShape 覆盖文本格式：时间戳以 `Z` 结尾、级别大写对齐、`target: message 键=值`。
func TestTextLineShape(t *testing.T) {
	line := TextLine(false, "warn", "selvage-tunnel_server::jobs", map[string]any{
		"message": "attempt failed",
		"attempt": 2,
	})
	stamp := line[:strings.Index(line, " ")]
	if len(stamp) != len("2026-01-01T00:00:00.000000Z") || stamp[len(stamp)-1] != 'Z' || stamp[19] != '.' {
		t.Fatalf("时间戳形状不对: %q", stamp)
	}
	if !strings.Contains(line, " WARN ") {
		t.Fatalf("级别应对齐大写: %q", line)
	}
	if !strings.Contains(line, "selvage-tunnel_server::jobs: attempt failed") {
		t.Fatalf("target/message 不对: %q", line)
	}
	if !strings.Contains(line, "attempt=2") {
		t.Fatalf("字段不对: %q", line)
	}
}

// TestInitWithWritesJSONLine 覆盖 `Init` 的写出路径与 target 推导（调用方包路径）。
func TestInitWithWritesJSONLine(t *testing.T) {
	resetSink(t)
	var buffer bytes.Buffer
	InitWith(&buffer, FormatJSON, "m1", "iad", ParseFilter(""))
	Log("warn", "attempt failed", map[string]any{"attempt": 2})
	lines := strings.Split(strings.TrimSuffix(buffer.String(), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("应写一行，实际 %d 行: %q", len(lines), buffer.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if parsed["level"] != "warn" || parsed["message"] != "attempt failed" {
		t.Fatalf("level/message 不对: %s", lines[0])
	}
	target, _ := parsed["target"].(string)
	if !strings.HasSuffix(target, "/internal/logging") {
		t.Fatalf("target 应为调用方包路径: %q", target)
	}
	if parsed["attempt"] != float64(2) || parsed["machine"] != "m1" || parsed["region"] != "iad" {
		t.Fatalf("字段不对: %s", lines[0])
	}
}

// TestLogDropsBelowFilter 覆盖过滤：低于门槛的事件不写出（对齐 EnvFilter 语义）。
func TestLogDropsBelowFilter(t *testing.T) {
	resetSink(t)
	var buffer bytes.Buffer
	InitWith(&buffer, FormatJSON, "", "iad", ParseFilter("warn"))
	Log("info", "should be dropped", nil)
	if buffer.Len() != 0 {
		t.Fatalf("低于门槛的事件不应写出: %q", buffer.String())
	}
}

func TestInitReadsLogLevel(t *testing.T) {
	resetSink(t)
	t.Setenv("LOG_LEVEL", "warn")
	Init(FormatText, "", "")
	if Enabled("info", "any") {
		t.Fatal("LOG_LEVEL=warn should disable info")
	}
	if !Enabled("warn", "any") {
		t.Fatal("LOG_LEVEL=warn should enable warn")
	}
}

// TestLogWithoutInitIsNoop 对齐「无 subscriber 时事件被丢弃」。
func TestLogWithoutInitIsNoop(t *testing.T) {
	resetSink(t)
	Log("error", "no sink", nil)
	if Enabled("error", "any") {
		t.Fatalf("未 Init 时 Enabled 应为 false")
	}
}

func TestSlogHandlerBridgesToJSON(t *testing.T) {
	resetSink(t)
	var buffer bytes.Buffer
	InitWith(&buffer, FormatJSON, "m1", "iad", ParseFilter(""))
	slog.New(SlogHandler{}).With("component", "store").WithGroup("db").
		Warn("connection lost", "attempt", 2, "error", errorString("boom"))
	var parsed map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSuffix(buffer.String(), "\n")), &parsed); err != nil {
		t.Fatalf("unmarshal: %v (%q)", err, buffer.String())
	}
	if parsed["level"] != "warn" || parsed["message"] != "connection lost" {
		t.Fatalf("level/message 不对: %s", buffer.String())
	}
	if parsed["db.attempt"] != float64(2) || parsed["db.error"] != "boom" || parsed["db.component"] != "store" {
		t.Fatalf("字段不对: %s", buffer.String())
	}
	target, _ := parsed["target"].(string)
	if !strings.HasSuffix(target, "/internal/logging") {
		t.Fatalf("target 应为调用方包路径: %q", target)
	}
}

// TestConcurrentLogIsSerialized 覆盖并发写出：每行都是完整 JSON，不交错。
func TestConcurrentLogIsSerialized(t *testing.T) {
	resetSink(t)
	var buffer bytes.Buffer
	InitWith(&buffer, FormatJSON, "", "", ParseFilter(""))
	var wait sync.WaitGroup
	for index := 0; index < 8; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			Log("info", "concurrent", map[string]any{"index": index})
		}(index)
	}
	wait.Wait()
	lines := strings.Split(strings.TrimSuffix(buffer.String(), "\n"), "\n")
	if len(lines) != 8 {
		t.Fatalf("应写 8 行，实际 %d 行", len(lines))
	}
	for _, line := range lines {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(line), &parsed); err != nil {
			t.Fatalf("行不是完整 JSON: %v (%q)", err, line)
		}
	}
}
