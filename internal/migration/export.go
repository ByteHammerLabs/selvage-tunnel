// Exports tunnel records as a streaming JSON file and imports the same file back.
//
// Export pages by ascending id with keyset pagination, writing page by page outside a
// transaction: a record changed midway is exported as it looked when its page was read. Every imported record must pass `Check`, because a single imported record could otherwise make the server order a certificate for any name in the zone.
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

// ExportPage is the default export page size.
const ExportPage = 500

// ExportFile is the export document: camelCase fields, and `exportedAt` is always written.
type ExportFile struct {
	Version    uint32           `json:"version"`
	ExportedAt *string          `json:"exportedAt"`
	Records    []ExportedRecord `json:"records"`
}

// ExportedRecord is one exported entry: records exported by this service always
// carry `record`; other entries may carry only `objectId` and `alarm`.
type ExportedRecord struct {
	ObjectID *string              `json:"objectId,omitempty"`
	Record   *record.StoredTunnel `json:"record,omitempty"`
	Alarm    *float64             `json:"alarm"`
}

// MarshalJSON matches the required bytes: keys in `objectId` / `record` / `alarm` order, and `alarm` is always written.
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

// UnmarshalJSON matches the default semantics: missing `objectId` / `record` / `alarm`
// become nil, and the caller supplies an empty slice for missing `records`.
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

// Chunk is one chunk of the export stream, or an error that ends the stream early.
type Chunk struct {
	Bytes []byte
	Err   error
}

// Export returns a capacity-4 channel (backpressure) and reads pages in the background; on failure
// it warns first and then sends the error as the last chunk, since bytes already sent are not a complete file.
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

// exportPages assembles the `{"version":1,"exportedAt":...,"records":[` header,
// each record with `\n` / `,\n` prefixes, and finally writes `\n]}\n`.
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

// send writes one chunk to the channel, giving up when the context ends.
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

// alarmValue converts a stored millisecond alarm into a float in the export file.
func alarmValue(alarm *uint64) *float64 {
	if alarm == nil {
		return nil
	}
	value := float64(*alarm)
	return &value
}

// formatFloat matches the required float text: integral values get a `.0` suffix; non-finite values become `null`.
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

// marshalNoHTML serializes a value without escaping `<`, `>`, or `&`, matching the required byte shape.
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
