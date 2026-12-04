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

// JSON 对齐上游 `Json` 格式化器：每行一个扁平对象，键序为
// `timestamp` → `level` → `message` → `target` → 事件字段 → `machine` → `region`。
type JSON struct {
	machine string
	region  string
	clock   clock.Clock
}

// NewJSON 对齐上游 `Json::new(machine, region)`：`machine` 为空串等价上游的 `None`（整键省略）。
func NewJSON(machine string, region string) *JSON {
	return &JSON{machine: machine, region: region}
}

// NewJSONWithClock 用注入时钟替换系统时钟，供测试断言 `timestamp` 之外的键序与取值。
func NewJSONWithClock(machine string, region string, clk clock.Clock) *JSON {
	return &JSON{machine: machine, region: region, clock: clk}
}

// Line 对齐上游 `Json::line(&level, target, fields)`：返回不含换行的一行 JSON。
// `fields` 里的 `message` 被取出作为第三个键；`machine` / `region` 仅当事件未自带同名键时追加。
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

// encodeJSON 复刻 `serde_json::Value::to_string()` 的标量形状：
// 字符串按 JSON 转义但不转义 `<`/`>`/`&`，浮点保留 `.0` 尾巴，其余走 `encoding/json`。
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

// encodeFloat 对齐 serde_json：`2.0` 保持 `.0`，非有限值退化为字符串（serde_json 会报错）。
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
