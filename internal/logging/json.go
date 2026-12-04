package logging

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
)

// JSON is the JSON formatter: one flat object per line, with keys in this order:
// `timestamp` -> `level` -> `message` -> `target` -> event fields -> `machine` -> `region`.
type JSON struct {
	machine string
	region  string
	clock   clock.Clock
}

// NewJSON returns a JSON formatter; an empty `machine` omits the key.
func NewJSON(machine string, region string) *JSON {
	return &JSON{machine: machine, region: region}
}

// NewJSONWithClock replaces the system clock, so tests can assert key order and values other than `timestamp`.
func NewJSONWithClock(machine string, region string, clk clock.Clock) *JSON {
	return &JSON{machine: machine, region: region, clock: clk}
}

// Line returns one JSON line without a trailing newline.
// `message` is taken out of `fields` as the third key; `machine` / `region` are appended only when the event does not carry them.
func (formatter *JSON) Line(level string, target string, fields map[string]any) string {
	message, hasMessage := fields["message"]
	if !hasMessage {
		message = ""
	}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		if key != "message" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	builder := strings.Builder{}
	builder.WriteByte('{')
	writePair(&builder, "timestamp", formatter.clock.ISO(), true)
	writePair(&builder, "level", level, false)
	writePair(&builder, "message", message, false)
	writePair(&builder, "target", target, false)
	for _, key := range keys {
		writePair(&builder, key, fields[key], false)
	}
	_, hasMachine := fields["machine"]
	if !hasMachine && formatter.machine != "" {
		writePair(&builder, "machine", formatter.machine, false)
	}
	if _, hasRegion := fields["region"]; !hasRegion {
		writePair(&builder, "region", formatter.region, false)
	}
	builder.WriteByte('}')
	return builder.String()
}

func writePair(builder *strings.Builder, key string, value any, first bool) {
	if !first {
		builder.WriteByte(',')
	}
	builder.WriteString(encodeJSON(key))
	builder.WriteByte(':')
	builder.WriteString(encodeJSON(value))
}

// encodeJSON reproduces the required scalar shapes:
// strings use JSON escaping but leave `<`/`>`/`&` alone, floats keep a `.0` suffix, and other values use encoding/json.
func encodeJSON(value any) string {
	switch typed := value.(type) {
	case string:
		return encodeString(typed)
	case error:
		return encodeString(typed.Error())
	case float64:
		return encodeFloat(typed)
	case float32:
		return encodeFloat(float64(typed))
	case time.Time:
		return encodeString(typed.UTC().Format("2006-01-02T15:04:05.000Z"))
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return encodeString(fmt.Sprint(value))
	}
	return strings.TrimSuffix(buffer.String(), "\n")
}

func encodeString(value string) string {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return `""`
	}
	return strings.TrimSuffix(buffer.String(), "\n")
}

// encodeFloat keeps a `.0` suffix for `2.0`, and renders non-finite values as strings.
func encodeFloat(value float64) string {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return encodeString(strconv.FormatFloat(value, 'g', -1, 64))
	}
	text := strconv.FormatFloat(value, 'g', -1, 64)
	if !strings.ContainsAny(text, ".eE") {
		text += ".0"
	}
	return text
}
