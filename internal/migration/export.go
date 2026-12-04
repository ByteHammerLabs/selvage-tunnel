// 把 tunnel 记录导出成一个流式 JSON 文件，并把同样的文件导入回来。
//
// 导出按 id 升序 keyset 分页，逐页写出、不包在一个事务里 —— 中途被改的记录按其所在页
// 被读时的样子导出。导入前每条记录都要过 `Check`，否则一条导入记录可以让服务器为 zone
package migration

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"strconv"
	"strings"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/logging"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
)

// ExportPage 是导出分页的默认页大小，对齐上游 `EXPORT_PAGE`。
const ExportPage = 500

// ExportFile 对齐上游 `ExportFile`：`camelCase` 字段，`exportedAt` 导出时总会写。
type ExportFile struct {
	Version    uint32           `json:"version"`
	ExportedAt *string          `json:"exportedAt"`
	Records    []ExportedRecord `json:"records"`
}

// ExportedRecord 对齐上游 `ExportedRecord`：Worker 导出的条目只有 `objectId` 与 `alarm`，
// 本服务导出的条目总是带 `record`。
type ExportedRecord struct {
	ObjectID *string              `json:"objectId,omitempty"`
	Record   *record.StoredTunnel `json:"record,omitempty"`
	Alarm    *float64             `json:"alarm"`
}

// MarshalJSON 逐字对齐 serde_json：键序 `objectId` / `record` / `alarm`，`alarm` 恒写
func (e ExportedRecord) MarshalJSON() ([]byte, error) {
	var out bytes.Buffer
	out.WriteByte('{')
	if e.ObjectID != nil {
		out.WriteString(`"objectId":`)
		text, err := marshalNoHTML(*e.ObjectID)
		if err != nil {
			return nil, err
		}
		out.Write(text)
		out.WriteByte(',')
	}
	if e.Record != nil {
		out.WriteString(`"record":`)
		text, err := json.Marshal(e.Record)
		if err != nil {
			return nil, err
		}
		out.Write(text)
		out.WriteByte(',')
	}
	out.WriteString(`"alarm":`)
	out.WriteString(formatFloat(e.Alarm))
	out.WriteByte('}')
	return out.Bytes(), nil
}

// UnmarshalJSON 与 serde 的 `default` 语义一致：缺省的 `objectId` / `record` / `alarm`
// 都当作 `None`，缺省的 `records` 由调用方补空切片。
func (e *ExportedRecord) UnmarshalJSON(data []byte) error {
	var decoded struct {
		ObjectID *string              `json:"objectId"`
		Record   *record.StoredTunnel `json:"record"`
		Alarm    *float64             `json:"alarm"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	e.ObjectID = decoded.ObjectID
	e.Record = decoded.Record
	e.Alarm = decoded.Alarm
	return nil
}

// Chunk 是导出流的一块字节，或让流提前结束的错误，对齐上游 `Result<Bytes>`。
type Chunk struct {
	Bytes []byte
	Err   error
}

// Export 对齐上游 `export`：容量 4 的通道（背压）+ 后台分页读取；失败时先 `warn!`
// 再把错误作为最后一块发出 —— 之前已发出的字节不构成完整文件。
func Export(ctx context.Context, st Store, clk clock.Clock, page int) <-chan Chunk {
	if page < 1 {
		page = 1
	}
	chunks := make(chan Chunk, 4)
	go func() {
		defer close(chunks)
		if err := exportPages(ctx, st, clk, page, chunks); err != nil {
			logging.Log("warn", "export failed", map[string]any{"error": err.Error()})
			select {
			case chunks <- Chunk{Err: err}:
			case <-ctx.Done():
			}
		}
	}()
	return chunks
}

// exportPages 对齐上游 `export_pages`：拼装 `{"version":1,"exportedAt":…,"records":[` 头、
// 逐条 `\n` / `,\n` 前缀与记录、页尾发送，最后写 `\n]}\n`。
func exportPages(ctx context.Context, st Store, clk clock.Clock, page int, chunks chan<- Chunk) error {
	var buffer bytes.Buffer
	buffer.WriteString(`{"version":1,"exportedAt":`)
	exportedAt, err := marshalNoHTML(clk.ISO())
	if err != nil {
		return err
	}
	buffer.Write(exportedAt)
	buffer.WriteString(`,"records":[`)
	var after *string
	first := true
	for {
		rows, err := st.ExportPage(ctx, after, page)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			break
		}
		last := rows[len(rows)-1].ID
		after = &last
		full := len(rows) == page
		for index := range rows {
			if first {
				buffer.WriteByte('\n')
				first = false
			} else {
				buffer.WriteString(",\n")
			}
			entry := ExportedRecord{
				Record: &rows[index].Record,
				Alarm:  alarmValue(rows[index].Alarm),
			}
			text, err := json.Marshal(entry)
			if err != nil {
				return err
			}
			buffer.Write(text)
		}
		if err := send(ctx, chunks, buffer.Bytes()); err != nil {
			return err
		}
		buffer.Reset()
		if !full {
			break
		}
	}
	buffer.WriteString("\n]}\n")
	return send(ctx, chunks, buffer.Bytes())
}

// send 把一块字节发进通道，上下文结束时放弃（对齐上游任务被取消时丢弃未发出的字节）。
func send(ctx context.Context, chunks chan<- Chunk, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	chunk := append([]byte(nil), data...)
	select {
	case chunks <- Chunk{Bytes: chunk}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// alarmValue 把存储里的毫秒 alarm 变成导出文件里的浮点，对齐上游 `alarm.map(|a| a as f64)`。
func alarmValue(alarm *uint64) *float64 {
	if alarm == nil {
		return nil
	}
	value := float64(*alarm)
	return &value
}

// formatFloat 对齐 serde_json 的浮点文本：整数值输出十进制并补 `.0`；非有限值输出 `null`。
func formatFloat(value *float64) string {
	if value == nil {
		return "null"
	}
	number := *value
	if math.IsNaN(number) || math.IsInf(number, 0) {
		return "null"
	}
	if math.Abs(number) >= 1e16 {
		return strconv.FormatFloat(number, 'g', -1, 64)
	}
	text := strconv.FormatFloat(number, 'f', -1, 64)
	if !strings.ContainsAny(text, ".eE") {
		text += ".0"
	}
	return text
}

// marshalNoHTML 序列化一个值且不转义 `<`、`>`、`&`，对齐 serde_json 的字节形状。
func marshalNoHTML(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte{'\n'}), nil
}

type Store interface {
	ImportTunnel(ctx context.Context, tunnel record.StoredTunnel, alarm *uint64, force bool, now uint64) (store.ImportOutcome, error)
	ExportPage(ctx context.Context, after *string, limit int) ([]store.ExportRow, error)
}
