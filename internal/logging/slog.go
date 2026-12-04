package logging

import (
	"context"
	"log/slog"
	"strings"
)

// SlogHandler bridges the `logf func(ctx, level slog.Level, msg string, args ...any)`
// injection used by store / service to the global sink via `slog.New(SlogHandler{})`,
// so those packages do not each implement formatting.
type SlogHandler struct {
	attrs  []slog.Attr
	groups []string
}

// NewLogger returns a `*slog.Logger` writing to the global sink, for wiring to inject.
func NewLogger() *slog.Logger {
	return slog.New(SlogHandler{})
}

// Enabled does a coarse check for Init and the default level; target checks happen in `Handle`.
func (handler SlogHandler) Enabled(_ context.Context, level slog.Level) bool {
	state := current.Load()
	if state == nil {
		return false
	}
	parsed, _ := ParseLevel(slogLevel(level))
	return state.filter.Enabled(parsed, "")
}

// Handle writes the event: target is the caller's package path and fields become flat keys.
func (handler SlogHandler) Handle(_ context.Context, record slog.Record) error {
	state := current.Load()
	if state == nil {
		return nil
	}
	level := slogLevel(record.Level)
	parsed, _ := ParseLevel(level)
	target := targetOf(record.PC)
	if target == "" {
		target = strings.Join(handler.groups, "/")
	}
	if !state.filter.Enabled(parsed, target) {
		return nil
	}
	fields := make(map[string]any, len(handler.attrs)+record.NumAttrs()+1)
	for _, attr := range handler.attrs {
		handler.appendAttr(fields, handler.groups, attr)
	}
	record.Attrs(func(attr slog.Attr) bool {
		handler.appendAttr(fields, handler.groups, attr)
		return true
	})
	state.write(level, target, record.Message, fields)
	return nil
}

// WithAttrs carries preset attributes into later records.
func (handler SlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	combined := make([]slog.Attr, 0, len(handler.attrs)+len(attrs))
	combined = append(combined, handler.attrs...)
	combined = append(combined, attrs...)
	return SlogHandler{attrs: combined, groups: handler.groups}
}

// WithGroup prefixes group names to keys.
func (handler SlogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return handler
	}
	groups := make([]string, 0, len(handler.groups)+1)
	groups = append(groups, handler.groups...)
	groups = append(groups, name)
	return SlogHandler{attrs: handler.attrs, groups: groups}
}

func (handler SlogHandler) appendAttr(fields map[string]any, groups []string, attr slog.Attr) {
	attr.Value = attr.Value.Resolve()
	if attr.Equal(slog.Attr{}) {
		return
	}
	key := attr.Key
	if len(groups) > 0 {
		key = strings.Join(groups, ".") + "." + key
	}
	if attr.Value.Kind() == slog.KindGroup {
		nested := groups
		if attr.Key != "" {
			nested = append(nested, attr.Key)
		}
		for _, child := range attr.Value.Group() {
			handler.appendAttr(fields, nested, child)
		}
		return
	}
	fields[key] = slogValue(attr.Value)
}

// slogValue maps slog value kinds: scalars keep their type, errors become strings.
// Durations and times use their standard string forms.
func slogValue(value slog.Value) any {
	switch value.Kind() {
	case slog.KindString:
		return value.String()
	case slog.KindInt64:
		return value.Int64()
	case slog.KindUint64:
		return value.Uint64()
	case slog.KindFloat64:
		return value.Float64()
	case slog.KindBool:
		return value.Bool()
	case slog.KindDuration:
		return value.Duration().String()
	case slog.KindTime:
		return value.Time()
	case slog.KindAny:
		if err, ok := value.Any().(error); ok {
			return err.Error()
		}
		return value.Any()
	case slog.KindGroup:
		return value.Group()
	case slog.KindLogValuer:
		return slogValue(value.Resolve())
	}
	return value.Any()
}

func slogLevel(level slog.Level) string {
	switch {
	case level >= slog.LevelError:
		return "error"
	case level >= slog.LevelWarn:
		return "warn"
	case level >= slog.LevelInfo:
		return "info"
	case level >= slog.LevelDebug:
		return "debug"
	}
	return "trace"
}
