package logging

import (
	"fmt"
	"sort"
	"strings"
)

// TextLine formats the default text shape:
// `timestamp  LEVEL target: message key=value...`; `ansi` colors the level.
func TextLine(ansi bool, level string, target string, fields map[string]any) string {
	message := ""
	if value, ok := fields["message"]; ok {
		message = textValue(value)
	}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		if key != "message" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	builder := strings.Builder{}
	builder.WriteString(textTimestamp())
	builder.WriteByte(' ')
	padded := fmt.Sprintf("%5s", strings.ToUpper(level))
	if ansi {
		builder.WriteString(levelColor(level))
		builder.WriteString(padded)
		builder.WriteString("\x1b[0m")
	} else {
		builder.WriteString(padded)
	}
	builder.WriteByte(' ')
	builder.WriteString(target)
	builder.WriteString(": ")
	builder.WriteString(message)
	for _, key := range keys {
		builder.WriteByte(' ')
		builder.WriteString(key)
		builder.WriteByte('=')
		builder.WriteString(textValue(fields[key]))
	}
	return builder.String()
}

func textTimestamp() string {
	stamp := systemClock.ISO()
	return strings.TrimSuffix(stamp, "Z") + "000Z"
}

func textValue(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case error:
		return typed.Error()
	case float64:
		text := fmt.Sprintf("%v", typed)
		if !strings.ContainsAny(text, ".eE") {
			text += ".0"
		}
		return text
	}
	return fmt.Sprint(value)
}

func levelColor(level string) string {
	switch strings.ToLower(level) {
	case "trace":
		return "\x1b[35m"
	case "debug":
		return "\x1b[34m"
	case "info":
		return "\x1b[32m"
	case "warn":
		return "\x1b[33m"
	case "error":
		return "\x1b[31m"
	}
	return ""
}
