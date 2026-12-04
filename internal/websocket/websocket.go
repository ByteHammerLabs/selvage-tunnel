// Package websocket is the server side of the bridge WebSocket (RFC 6455, no
// extensions): it keeps no buffer while idle.
//
// Boundary: frame encoding and decoding plus size limits only; it does not
// touch registries, budgets, or control messages.
package websocket

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
	"unicode/utf8"
)

// readChunk is the minimum read size when no frame is in flight; a control message is read in one go.
const readChunk = 4 * 1024

const readPoll = 250 * time.Millisecond

// Opcode values for continuation, text, binary, close, ping, and pong.
const (
	opcodeContinuation byte = 0x0
	opcodeText         byte = 0x1
	opcodeBinary       byte = 0x2
	opcodeClose        byte = 0x8
	opcodePing         byte = 0x9
	opcodePong         byte = 0xa
)

// MessageKind tags a Message variant.
type MessageKind uint8

// Variant tags: Text, Binary, Ping, Pong, Close.
const (
	KindText MessageKind = iota
	KindBinary
	KindPing
	KindPong
	KindClose
)

// Message is a WebSocket message: Close carries the peer's close code, or 1005 when absent.
type Message struct {
	Kind MessageKind
	Text string
	Data []byte
	Code uint16
}

// ProtocolError is a WebSocket protocol error; Error() is the text tests assert.
type ProtocolError struct {
	What string
}

func (e *ProtocolError) Error() string { return "WebSocket protocol error: " + e.What }

// TooLargeError reports a frame or message over the limit (close code 1009); its Error() prefix matches ProtocolError.
type TooLargeError struct {
	What string
}

func (e *TooLargeError) Error() string { return "WebSocket protocol error: " + e.What }

// fragment is a partially assembled message: whether it is text and the data received so far.
type fragment struct {
	text bool
	data []byte
}

// Reader reads client frames; client frames must be masked, and both a single frame and a whole message must fit maxMessage.
type Reader struct {
	source     io.Reader
	buffer     []byte
	wanted     int
	maxMessage int
	partial    *fragment
}

// NewReader returns a Reader for source with a maxMessage limit.
func NewReader(source io.Reader, maxMessage int) *Reader {
	return &Reader{source: source, maxMessage: maxMessage}
}

// SetMaxMessage switches from MAX_MESSAGE to MAX_FRAME after attach succeeds.
func (r *Reader) SetMaxMessage(maxMessage int) {
	r.maxMessage = maxMessage
}

// Buffered returns the buffer capacity: it must be 0 once drained, so idle
// connections hold no memory.
func (r *Reader) Buffered() int {
	return cap(r.buffer)
}

// deadliner is an underlying connection that can set a read deadline (net.Conn or tls.Conn).
type deadliner interface {
	SetReadDeadline(time.Time) error
}

// Discard clears the buffer and fragment state, then reads for at most duration
// until the peer closes; it does not parse or report errors. It returns
// immediately when the underlying connection cannot set a read deadline.
func (r *Reader) Discard(ctx context.Context, duration time.Duration) {
	r.buffer = nil
	r.partial = nil
	r.wanted = 0
	deadline, timed := r.source.(deadliner)
	if !timed {
		return
	}
	_ = deadline.SetReadDeadline(time.Now().Add(duration))
	scratch := make([]byte, readChunk)
	for {
		if ctx != nil && ctx.Err() != nil {
			return
		}
		n, err := r.source.Read(scratch)
		if n == 0 || err != nil {
			return
		}
	}
}

// Next returns the next message; ok is false when the connection ends without a close frame.
func (r *Reader) Next(ctx context.Context) (Message, bool, error) {
	if ctx == nil {
		if deadline, ok := r.source.(deadliner); ok {
			_ = deadline.SetReadDeadline(time.Time{})
		}
	}
	for {
		message, ok, err := r.parse()
		if err != nil || ok {
			return message, ok, err
		}
		missing := r.wanted - len(r.buffer)
		if missing < 0 {
			missing = 0
		}
		need := missing
		if need < readChunk {
			need = readChunk
		}
		if cap(r.buffer)-len(r.buffer) < need {
			grown := make([]byte, len(r.buffer), len(r.buffer)+need)
			copy(grown, r.buffer)
			r.buffer = grown
		}
		length := len(r.buffer)
		r.buffer = r.buffer[:length+need]
		read, err := r.read(ctx, r.buffer[length:])
		r.buffer = r.buffer[:length+read]
		if err != nil {
			// EOF means a read of 0, so a truncated frame is silently dropped.
			if errors.Is(err, io.EOF) {
				return Message{}, false, nil
			}
			return Message{}, false, err
		}
		if read == 0 {
			return Message{}, false, nil
		}
	}
}

// read performs one read; when the underlying connection can set a read deadline, it polls ctx at readPoll and returns ctx.Err() after cancellation.
func (r *Reader) read(ctx context.Context, dst []byte) (int, error) {
	deadline, timed := r.source.(deadliner)
	for {
		if timed && ctx != nil {
			if err := deadline.SetReadDeadline(time.Now().Add(readPoll)); err != nil {
				return 0, err
			}
		}
		read, err := r.source.Read(dst)
		if err == nil {
			return read, nil
		}
		if read > 0 {
			return read, nil
		}
		if ctx != nil && ctx.Err() != nil {
			return 0, ctx.Err()
		}
		var timeout net.Error
		if timed && ctx != nil && errors.As(err, &timeout) && timeout.Timeout() {
			continue
		}
		return 0, err
	}
}

// parse returns the next complete message from the buffer and consumes the frames it used.
func (r *Reader) parse() (Message, bool, error) {
	for {
		frame, ok, err := r.frame()
		if err != nil || !ok {
			return Message{}, false, err
		}
		if frame.opcode >= opcodeClose {
			if !frame.fin || len(frame.payload) > 125 {
				return Message{}, false, &ProtocolError{"invalid control frame"}
			}
			switch frame.opcode {
			case opcodeClose:
				switch len(frame.payload) {
				case 0:
					return Message{Kind: KindClose, Code: 1005}, true, nil
				case 1:
					return Message{}, false, &ProtocolError{"invalid close frame"}
				default:
					if !utf8.Valid(frame.payload[2:]) {
						return Message{}, false, &ProtocolError{"invalid close reason"}
					}
					return Message{Kind: KindClose, Code: binary.BigEndian.Uint16(frame.payload)}, true, nil
				}
			case opcodePing:
				return Message{Kind: KindPing, Data: frame.payload}, true, nil
			case opcodePong:
				return Message{Kind: KindPong, Data: frame.payload}, true, nil
			default:
				return Message{}, false, &ProtocolError{"unknown opcode"}
			}
		}
		partial := r.partial
		r.partial = nil
		var text bool
		var data []byte
		switch {
		case (frame.opcode == opcodeText || frame.opcode == opcodeBinary) && partial == nil:
			text = frame.opcode == opcodeText
			data = frame.payload
		case frame.opcode == opcodeContinuation && partial != nil:
			text = partial.text
			data = partial.data
			if len(data)+len(frame.payload) > r.maxMessage {
				return Message{}, false, &TooLargeError{"message too large"}
			}
			data = append(data, frame.payload...)
		case frame.opcode == opcodeText || frame.opcode == opcodeBinary:
			return Message{}, false, &ProtocolError{"expected a continuation"}
		case frame.opcode == opcodeContinuation:
			return Message{}, false, &ProtocolError{"unexpected continuation"}
		default:
			return Message{}, false, &ProtocolError{"unknown opcode"}
		}
		if !frame.fin {
			r.partial = &fragment{text: text, data: data}
			continue
		}
		if text {
			if !utf8.Valid(data) {
				return Message{}, false, &ProtocolError{"text is not UTF-8"}
			}
			return Message{Kind: KindText, Text: string(data)}, true, nil
		}
		return Message{Kind: KindBinary, Data: data}, true, nil
	}
}

// frame cuts the first complete frame out of the buffer and unmasks it; an
// incomplete frame stays buffered and only wanted is updated.
func (r *Reader) frame() (frame, bool, error) {
	r.wanted = 2
	if len(r.buffer) < 2 {
		return frame{}, false, nil
	}
	if r.buffer[0]&0x70 != 0 {
		return frame{}, false, &ProtocolError{"reserved bits set"}
	}
	if r.buffer[1]&0x80 == 0 {
		return frame{}, false, &ProtocolError{"unmasked client frame"}
	}
	var length uint64
	var offset int
	switch r.buffer[1] & 0x7f {
	case 126:
		if len(r.buffer) < 4 {
			r.wanted = 4
			return frame{}, false, nil
		}
		length = uint64(binary.BigEndian.Uint16(r.buffer[2:4]))
		offset = 4
	case 127:
		if len(r.buffer) < 10 {
			r.wanted = 10
			return frame{}, false, nil
		}
		length = binary.BigEndian.Uint64(r.buffer[2:10])
		offset = 10
	default:
		length = uint64(r.buffer[1] & 0x7f)
		offset = 2
	}
	if length > uint64(r.maxMessage) {
		return frame{}, false, &TooLargeError{"frame too large"}
	}
	r.wanted = offset + 4 + int(length)
	if len(r.buffer) < r.wanted {
		return frame{}, false, nil
	}
	fin := r.buffer[0]&0x80 != 0
	opcode := r.buffer[0] & 0x0f
	var mask [4]byte
	copy(mask[:], r.buffer[offset:offset+4])
	payload := r.buffer[offset+4 : r.wanted : r.wanted]
	unmask(payload, mask)
	if r.wanted < len(r.buffer) {
		r.buffer = r.buffer[r.wanted:]
	} else {
		r.buffer = nil
	}
	r.wanted = 0
	return frame{fin: fin, opcode: opcode, payload: payload}, true, nil
}

// frame is the intermediate parsed frame.
type frame struct {
	fin     bool
	opcode  byte
	payload []byte
}

// unmask XORs eight bytes at a time and patches the tail using index%4.
func unmask(data []byte, mask [4]byte) {
	wide := uint64(mask[0]) | uint64(mask[1])<<8 | uint64(mask[2])<<16 | uint64(mask[3])<<24
	wide |= wide << 32
	index := 0
	for ; index+8 <= len(data); index += 8 {
		binary.LittleEndian.PutUint64(data[index:index+8], binary.LittleEndian.Uint64(data[index:index+8])^wide)
	}
	for ; index < len(data); index++ {
		data[index] ^= mask[index%4]
	}
}

// CloseFrame is a close frame's code and reason; nil means a close frame without a code.
type CloseFrame struct {
	Code   uint16
	Reason string
}

// Writer writes frames directly with no state; every message is one final frame.
type Writer struct {
	sink io.Writer
}

// NewWriter returns a Writer that writes to sink.
func NewWriter(sink io.Writer) *Writer {
	return &Writer{sink: sink}
}

// Text writes a text message.
func (w *Writer) Text(text string) error {
	return w.write(opcodeText, nil, []byte(text))
}

// Binary writes a binary message.
func (w *Writer) Binary(data []byte) error {
	return w.write(opcodeBinary, nil, data)
}

// Pong answers a client ping.
func (w *Writer) Pong(data []byte) error {
	return w.write(opcodePong, nil, data)
}

// Close writes a close frame with reason truncated to 123 bytes on a UTF-8 boundary; a nil frame writes an empty close frame.
func (w *Writer) Close(close *CloseFrame) error {
	if close == nil {
		return w.write(opcodeClose, nil, nil)
	}
	reason := close.Reason
	end := len(reason)
	if end > 123 {
		end = 123
	}
	for end > 0 && end < len(reason) && !utf8.RuneStart(reason[end]) {
		end--
	}
	code := [2]byte{byte(close.Code >> 8), byte(close.Code)}
	return w.write(opcodeClose, code[:], []byte(reason[:end]))
}

// Shutdown sends TLS close_notify and FIN.
func (w *Writer) Shutdown() error {
	if closer, ok := w.sink.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	if closer, ok := w.sink.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// write emits a frame header 0x80|opcode with a 7-bit, 126+u16, or 127+u64 length.
func (w *Writer) write(opcode byte, prefix, payload []byte) error {
	length := len(prefix) + len(payload)
	var header [10]byte
	header[0] = 0x80 | opcode
	size := 0
	switch {
	case length < 126:
		header[1] = byte(length)
		size = 2
	case length < 1<<16:
		header[1] = 126
		binary.BigEndian.PutUint16(header[2:4], uint16(length))
		size = 4
	default:
		header[1] = 127
		binary.BigEndian.PutUint64(header[2:10], uint64(length))
		size = 10
	}
	buffers := net.Buffers{header[:size], prefix, payload}
	if _, err := buffers.WriteTo(w.sink); err != nil {
		return err
	}
	if flusher, ok := w.sink.(interface{ Flush() error }); ok {
		return flusher.Flush()
	}
	return nil
}
