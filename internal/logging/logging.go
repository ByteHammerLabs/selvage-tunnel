// Provides the process-wide logging sink: with `LOG_FORMAT=json`, one flat JSON object per line
// (`timestamp`/`level`/`message`/`target`, then event fields, then `machine`/`region`);
// with `LOG_FORMAT=text`, human-readable text. Filtering uses `LOG_LEVEL`, defaulting to `info`.
//
// Boundary: formatting and writing only; no business state and no side effects beyond I/O. `timestamp` always uses the system clock.
package logging

import (
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
)

// systemClock is the system clock used for text timestamps.
var systemClock = clock.NewSystem()

// Format is the `LOG_FORMAT` value: `json` or `text`.
type Format int

const (
	FormatText Format = iota
	FormatJSON
)

// ParseFormat accepts only `json` and `text`.
func ParseFormat(value string) (Format, bool) {
	switch value {
	case "json":
		return FormatJSON, true
	case "text":
		return FormatText, true
	}
	return FormatText, false
}

// String returns the `LOG_FORMAT` spelling.
func (format Format) String() string {
	if format == FormatJSON {
		return "json"
	}
	return "text"
}

// Level is the filter level; larger values are more severe.
type Level int

const (
	LevelTrace Level = iota
	LevelDebug
	LevelInfo
	LevelWarn
	LevelError
	LevelOff
)

// ParseLevel parses a log level name; `off` disables that target.
func ParseLevel(value string) (Level, bool) {
	switch strings.ToLower(value) {
	case "trace":
		return LevelTrace, true
	case "debug":
		return LevelDebug, true
	case "info":
		return LevelInfo, true
	case "warn":
		return LevelWarn, true
	case "error":
		return LevelError, true
	case "off":
		return LevelOff, true
	}
	return LevelInfo, false
}

// String returns the lowercase level used in JSON lines and `LOG_LEVEL`.
func (level Level) String() string {
	switch level {
	case LevelTrace:
		return "trace"
	case LevelDebug:
		return "debug"
	case LevelInfo:
		return "info"
	case LevelWarn:
		return "warn"
	case LevelError:
		return "error"
	}
	return "off"
}

// DefaultFilter is the default filter: info.
const DefaultFilter = "info"

type directive struct {
	target string
	level  Level
}

// Filter is a subset of `LOG_LEVEL`: comma-separated `level`, `target=level`, or `target`
// (equivalent to `target=trace`), with longest-prefix matching and a fallback default.
type Filter struct {
	def        Level
	directives []directive
}

// ParseFilter parses the filter; invalid directives are ignored and the default is always `info`.
func ParseFilter(value string) Filter {
	filter := Filter{def: LevelInfo}
	for _, part := range strings.Split(value, ",") {
		entry := strings.TrimSpace(part)
		if entry == "" {
			continue
		}
		if index := strings.LastIndex(entry, "="); index >= 0 {
			level, ok := ParseLevel(strings.TrimSpace(entry[index+1:]))
			if !ok {
				continue
			}
			filter.directives = append(filter.directives, directive{
				target: strings.TrimSpace(entry[:index]),
				level:  level,
			})
			continue
		}
		if level, ok := ParseLevel(entry); ok {
			filter.def = level
			continue
		}
		filter.directives = append(filter.directives, directive{target: entry, level: LevelTrace})
	}
	return filter
}

// Enabled reports whether a log line passes the target threshold.
func (filter Filter) Enabled(level Level, target string) bool {
	threshold := filter.def
	matched := 0
	for _, candidate := range filter.directives {
		if candidate.target == "" || len(candidate.target) < matched {
			continue
		}
		if target != candidate.target && !strings.HasPrefix(target, candidate.target+"/") {
			continue
		}
		threshold = candidate.level
		matched = len(candidate.target)
	}
	if threshold == LevelOff {
		return false
	}
	return level >= threshold
}

type sink struct {
	mu     sync.Mutex
	writer io.Writer
	format Format
	json   *JSON
	filter Filter
	ansi   bool
}

var current atomic.Pointer[sink]

// Init installs the global sink writing to stderr, with filtering from `LOG_LEVEL`.
func Init(format Format, machine string, region string) {
	InitWith(os.Stderr, format, machine, region, ParseFilter(os.Getenv("LOG_LEVEL")))
}

// InitWith is the explicit-dependency version of Init (for tests and wiring).
func InitWith(writer io.Writer, format Format, machine string, region string, filter Filter) {
	state := &sink{
		writer: writer,
		format: format,
		json:   NewJSON(machine, region),
		filter: filter,
		ansi:   isTerminal(writer),
	}
	current.Store(state)
}

// isTerminal reports whether the writer is a terminal; ANSI is only enabled for text output.
func isTerminal(writer io.Writer) bool {
	file, ok := writer.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// Enabled applies the runtime filter: nothing is written before Init.
func Enabled(level string, target string) bool {
	state := current.Load()
	if state == nil {
		return false
	}
	parsed, ok := ParseLevel(level)
	if !ok {
		parsed = LevelInfo
	}
	return state.filter.Enabled(parsed, target)
}

// Log is the package-level logging entry point; its signature matches the Logger hooks
// used by mesh and metrics (`func(level string, message string, fields map[string]any)`).
// target is the caller's package path.
func Log(level string, message string, fields map[string]any) {
	state := current.Load()
	if state == nil {
		return
	}
	parsed, ok := ParseLevel(level)
	if !ok {
		parsed = LevelInfo
	}
	target := CallerTarget(2)
	if !state.filter.Enabled(parsed, target) {
		return
	}
	state.write(level, target, message, fields)
}

func (state *sink) write(level string, target string, message string, fields map[string]any) {
	merged := make(map[string]any, len(fields)+1)
	for key, value := range fields {
		merged[key] = value
	}
	merged["message"] = message
	var line string
	if state.format == FormatJSON {
		line = state.json.Line(level, target, merged)
	} else {
		line = TextLine(state.ansi, level, target, merged)
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	_, _ = io.WriteString(state.writer, line+"\n")
}

// CallerTarget derives the package path from the call stack.
// skip=1 means CallerTarget's direct caller.
func CallerTarget(skip int) string {
	pc, _, _, ok := runtime.Caller(skip)
	if !ok {
		return ""
	}
	return targetOf(pc)
}

func targetOf(pc uintptr) string {
	function := runtime.FuncForPC(pc)
	if function == nil {
		return ""
	}
	name := function.Name()
	slash := strings.LastIndex(name, "/")
	dot := strings.Index(name[slash+1:], ".")
	if dot < 0 {
		return name
	}
	return name[:slash+1+dot]
}
