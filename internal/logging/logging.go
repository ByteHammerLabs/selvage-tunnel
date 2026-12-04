// 提供进程唯一的日志出口：`LOG_FORMAT=json` 时每行一个扁平 JSON 对象（固定键
// `timestamp`/`level`/`message`/`target`，随后是事件字段，最后补 `machine`/`region`），
// `LOG_FORMAT=text` 时是人类可读文本；过滤取 `LOG_LEVEL`，默认 `info`。
//
// 边界：只做格式化与写出，不持业务状态、不做 I/O 之外的副作用；`timestamp` 恒取系统时钟。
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

// systemClock 对齐上游 `Clock::system()`：文本格式的 `timestamp` 恒取系统时钟。
var systemClock = clock.NewSystem()

// Format 对齐上游 `LogFormat`：`LOG_FORMAT` 的两个取值 `json` / `text`。
type Format int

const (
	FormatText Format = iota
	FormatJSON
)

// ParseFormat 对齐 clap 的 `ValueEnum` 取值：只认 `json` 与 `text`。
func ParseFormat(value string) (Format, bool) {
	switch value {
	case "json":
		return FormatJSON, true
	case "text":
		return FormatText, true
	}
	return FormatText, false
}

// String 返回 `LOG_FORMAT` 里的写法。
func (format Format) String() string {
	if format == FormatJSON {
		return "json"
	}
	return "text"
}

// Level 是过滤用的级别，数值越大越严重，对齐 tracing 的 `Level`。
type Level int

const (
	LevelTrace Level = iota
	LevelDebug
	LevelInfo
	LevelWarn
	LevelError
	LevelOff
)

// ParseLevel 把日志里的级别写法解析成 `Level`；`off` 关闭该 target。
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

// String 返回 JSON 行与 `LOG_LEVEL` 里的级别写法（小写）。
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

// DefaultFilter 对齐上游 `EnvFilter` 的缺省串 `"info,hyper=warn,rustls=warn"`：
const DefaultFilter = "info"

type directive struct {
	target string
	level  Level
}

// Filter 是 `LOG_LEVEL` 的子集：逗号分隔的 `level`、`target=level` 或 `target`（等价 `target=trace`），
// 按 target 前缀匹配且最长匹配优先，无匹配用缺省级别。
type Filter struct {
	def        Level
	directives []directive
}

// ParseFilter 解析 `LOG_LEVEL` 的子集；非法指令忽略，缺省恒为 `info`。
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

// Enabled 判断某条日志是否要写出：级别达到该 target 的门槛。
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

// Init 对齐上游 `init(format, machine, region)`：装全局出口，写 stderr，过滤取 `LOG_LEVEL`。
func Init(format Format, machine string, region string) {
	InitWith(os.Stderr, format, machine, region, ParseFilter(os.Getenv("LOG_LEVEL")))
}

// InitWith 是 `Init` 的显式依赖版本（测试与装配点用）。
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

// isTerminal 对齐上游 `IsTerminal::is_terminal(&stderr)`：只在文本格式下决定 ANSI 开关。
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

// Enabled 对齐 tracing 宏的运行期过滤：未 `Init` 前一律不写（上游无 subscriber 时事件被丢弃）。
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

// Log 是包级打点入口，签名与 mesh / metrics 现有的 `Logger` 钩子一致
// （`func(level string, message string, fields map[string]any)`），装配时直接赋值。
// target 取调用方所在包路径，对齐 tracing 的 `metadata.target()`。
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

// CallerTarget 由调用栈推导包路径（Go 侧对应 tracing 的 module path）。
// skip=1 表示 `CallerTarget` 的直接调用者。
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
