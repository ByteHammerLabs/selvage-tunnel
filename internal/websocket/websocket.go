// 是桥接 WebSocket 的服务端实现（RFC 6455，无扩展）：空闲时不留任何缓冲。
//
// 边界：只做帧编解码与长度上限，不碰注册表、预算、控制消息。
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

// readChunk 对齐上游 READ_CHUNK：没有帧在途时每次至少读这么多，控制消息一次读完。
const readChunk = 4 * 1024

const readPoll = 250 * time.Millisecond

// opcode 取值，对齐上游 CONTINUATION / TEXT / BINARY / CLOSE / PING / PONG。
const (
	opcodeContinuation byte = 0x0
	opcodeText         byte = 0x1
	opcodeBinary       byte = 0x2
	opcodeClose        byte = 0x8
	opcodePing         byte = 0x9
	opcodePong         byte = 0xa
)

// MessageKind 是 Message 的变体标签，对齐上游 Message 枚举（D95）。
type MessageKind uint8

// 变体标签，对齐上游 Message::{Text, Binary, Ping, Pong, Close}。
const (
	KindText MessageKind = iota
	KindBinary
	KindPing
	KindPong
	KindClose
)

// Message 对齐上游 Message：Close 携带对端的关闭码，无码时为 1005。
type Message struct {
	Kind MessageKind
	Text string
	Data []byte
	Code uint16
}

// ProtocolError 对齐上游 Error::Protocol，Error() 逐字复刻 Display（测试断言对象）。
type ProtocolError struct {
	What string
}

func (e *ProtocolError) Error() string { return "WebSocket protocol error: " + e.What }

// TooLargeError 对齐上游 Error::TooLarge（对应 close 1009），Error() 前缀与 ProtocolError 相同。
type TooLargeError struct {
	What string
}

func (e *TooLargeError) Error() string { return "WebSocket protocol error: " + e.What }

// fragment 是正在拼装的分片消息：是否文本、以及已收到的数据。
type fragment struct {
	text bool
	data []byte
}

// Reader 对齐上游 Reader：客户端帧必须带掩码，单帧与整条消息都不得超过 maxMessage。
type Reader struct {
	source     io.Reader
	buffer     []byte
	wanted     int
	maxMessage int
	partial    *fragment
}

// NewReader 对齐上游 Reader::new。
func NewReader(source io.Reader, maxMessage int) *Reader {
	return &Reader{source: source, maxMessage: maxMessage}
}

// SetMaxMessage 对齐上游 Reader::set_max_message：attach 成功后从 MAX_MESSAGE 切到 MAX_FRAME。
func (r *Reader) SetMaxMessage(maxMessage int) {
	r.maxMessage = maxMessage
}

// Buffered 对齐上游 Reader::buffered，返回的是**容量**语义：
// 缓冲排空后必须为 0，否则「空闲时不占内存」不成立（§9.2）。
func (r *Reader) Buffered() int {
	return cap(r.buffer)
}

// deadliner 是能设读超时的底层连接（net.Conn / tls.Conn）。
type deadliner interface {
	SetReadDeadline(time.Time) error
}

// Discard 对齐上游 Reader::discard：清空缓冲与分片状态，然后最多读 duration 直到对端关闭；
// 不解析、不报错。底层不支持读超时时立即返回（真实连接都支持）。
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

// Next 对齐上游 Reader::next：下一条消息；连接结束且没有 close 帧时 ok 为 false。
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
			// 上游 read_buf 把 EOF 视作读回 0，截断的帧静默丢弃。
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

// read 做一次读；底层能设读超时时按 readPoll 轮询 ctx，取消后返回 ctx.Err()。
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

// parse 对齐上游 Reader::parse：返回缓冲里下一条完整消息，并消费它用到的帧。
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

// frame 对齐上游 Reader::frame：把缓冲最前面的完整帧切出来并解掩码；
// 不完整时原样保留缓冲，只更新 wanted。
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

// frame 是解析中的中间结构，对齐上游 Frame{fin, opcode, payload}。
type frame struct {
	fin     bool
	opcode  byte
	payload []byte
}

// unmask 对齐上游 unmask：8 字节一组异或，尾部按 index%4 补齐。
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

// CloseFrame 是 close 帧的码与原因；nil 表示无码 close 帧。
type CloseFrame struct {
	Code   uint16
	Reason string
}

// Writer 对齐上游 Writer：无状态，逐帧直写（每条消息都是一个 final 帧）。
type Writer struct {
	sink io.Writer
}

// NewWriter 对齐上游 Writer::new。
func NewWriter(sink io.Writer) *Writer {
	return &Writer{sink: sink}
}

// Text 对齐上游 Writer::text。
func (w *Writer) Text(text string) error {
	return w.write(opcodeText, nil, []byte(text))
}

// Binary 对齐上游 Writer::binary。
func (w *Writer) Binary(data []byte) error {
	return w.write(opcodeBinary, nil, data)
}

// Pong 对齐上游 Writer::pong：应答客户端 ping。
func (w *Writer) Pong(data []byte) error {
	return w.write(opcodePong, nil, data)
}

// Close 对齐上游 Writer::close：reason 截到 123 字节并回退到 UTF-8 边界；nil 为空 close 帧。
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

// Shutdown 对齐上游 Writer::shutdown：TLS close_notify 与 FIN。
func (w *Writer) Shutdown() error {
	if closer, ok := w.sink.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	if closer, ok := w.sink.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// write 对齐上游 Writer::frame：头部 0x80|opcode，长度按 7bit / 126+u16 / 127+u64 分档，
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
