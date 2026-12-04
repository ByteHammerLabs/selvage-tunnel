// Tests for the WebSocket framing implementation. The Go side has no
// third-party WebSocket library, so the tests build and decode frames directly.
package websocket

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// clientFrame builds a masked client frame with a 7-bit, 126+u16, or 127+u64 length.
func clientFrame(fin bool, opcode byte, payload []byte) []byte {
	mask := [4]byte{0x37, 0xfa, 0x21, 0x3d}
	first := opcode
	if fin {
		first |= 0x80
	}
	frame := []byte{first}
	switch {
	case len(payload) < 126:
		frame = append(frame, 0x80|byte(len(payload)))
	case len(payload) < 1<<16:
		frame = append(frame, 0x80|126)
		frame = binary.BigEndian.AppendUint16(frame, uint16(len(payload)))
	default:
		frame = append(frame, 0x80|127)
		frame = binary.BigEndian.AppendUint64(frame, uint64(len(payload)))
	}
	frame = append(frame, mask[:]...)
	for index, value := range payload {
		frame = append(frame, value^mask[index%4])
	}
	return frame
}

type outcome struct {
	message Message
	err     error
}

// readAll reads until a protocol error or the end of the stream.
func readAll(t *testing.T, data []byte, maxMessage int) []outcome {
	t.Helper()
	reader := NewReader(bytes.NewReader(data), maxMessage)
	var outcomes []outcome
	for {
		message, ok, err := reader.Next(context.Background())
		if err != nil {
			return append(outcomes, outcome{err: err})
		}
		if !ok {
			return outcomes
		}
		outcomes = append(outcomes, outcome{message: message})
	}
}

func assertOutcomes(t *testing.T, got, want []outcome) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d outcomes, want %d: %+v", len(got), len(want), got)
	}
	for index := range want {
		if want[index].err != nil {
			if got[index].err == nil || got[index].err.Error() != want[index].err.Error() {
				t.Fatalf("outcome %d: got error %v, want %v", index, got[index].err, want[index].err)
			}
			continue
		}
		if !reflect.DeepEqual(got[index].message, want[index].message) {
			t.Fatalf("outcome %d: got %+v, want %+v", index, got[index].message, want[index].message)
		}
	}
}

func TestReadsMessagesOfEverySizeAndKind(t *testing.T) {
	large := make([]byte, 40_000)
	for index := range large {
		large[index] = byte(index)
	}
	huge := make([]byte, 70_000)
	for index := range huge {
		huge[index] = byte(index * 7)
	}
	var data []byte
	data = append(data, clientFrame(true, opcodeText, []byte(`{"type":"ping"}`))...)
	data = append(data, clientFrame(true, opcodeBinary, large)...)
	data = append(data, clientFrame(true, opcodeBinary, huge)...)
	data = append(data, clientFrame(true, opcodePing, []byte("hi"))...)
	data = append(data, clientFrame(true, opcodeBinary, []byte{})...)
	data = append(data, clientFrame(true, opcodeClose, []byte{0x03, 0xe8, 'o', 'k'})...)
	assertOutcomes(t, readAll(t, data, 1<<20), []outcome{
		{message: Message{Kind: KindText, Text: `{"type":"ping"}`}},
		{message: Message{Kind: KindBinary, Data: large}},
		{message: Message{Kind: KindBinary, Data: huge}},
		{message: Message{Kind: KindPing, Data: []byte("hi")}},
		{message: Message{Kind: KindBinary, Data: []byte{}}},
		{message: Message{Kind: KindClose, Code: 1000}},
	})
}

func TestAssemblesFragmentsAroundControlFrames(t *testing.T) {
	var data []byte
	data = append(data, clientFrame(false, opcodeText, []byte(`{"type":`))...)
	data = append(data, clientFrame(true, opcodePing, []byte{})...)
	data = append(data, clientFrame(false, opcodeContinuation, []byte(`"pi`))...)
	data = append(data, clientFrame(true, opcodeContinuation, []byte(`ng"}`))...)
	data = append(data, clientFrame(true, opcodeClose, []byte{})...)
	assertOutcomes(t, readAll(t, data, 1024), []outcome{
		{message: Message{Kind: KindPing, Data: []byte{}}},
		{message: Message{Kind: KindText, Text: `{"type":"ping"}`}},
		{message: Message{Kind: KindClose, Code: 1005}},
	})
}

func TestRejectsProtocolViolations(t *testing.T) {
	messageTooLarge := append(
		clientFrame(false, opcodeBinary, make([]byte, 1000)),
		clientFrame(true, opcodeContinuation, make([]byte, 100))...,
	)
	cases := []struct {
		data   []byte
		expect string
	}{
		{[]byte{0x82, 0x01, 0xff}, "unmasked client frame"},
		{clientFrame(true, 0x3, []byte{}), "unknown opcode"},
		{clientFrame(true, 0x40|opcodeBinary, []byte{}), "reserved bits set"},
		{clientFrame(true, opcodeContinuation, []byte("x")), "unexpected continuation"},
		{clientFrame(false, opcodePing, []byte{}), "invalid control frame"},
		{clientFrame(true, opcodePing, make([]byte, 126)), "invalid control frame"},
		{clientFrame(true, opcodeClose, []byte{3}), "invalid close frame"},
		{clientFrame(true, opcodeText, []byte{0xff, 0xfe}), "text is not UTF-8"},
		{clientFrame(true, opcodeBinary, make([]byte, 1025)), "frame too large"},
		{messageTooLarge, "message too large"},
		{append(clientFrame(false, opcodeText, []byte("a")), clientFrame(true, opcodeText, []byte("b"))...), "expected a continuation"},
	}
	for _, testCase := range cases {
		outcomes := readAll(t, testCase.data, 1024)
		last := outcomes[len(outcomes)-1]
		want := "WebSocket protocol error: " + testCase.expect
		if last.err == nil || last.err.Error() != want {
			t.Fatalf("%s: got %v, want %s", testCase.expect, last.err, want)
		}
	}
}

func TestHoldsNoBufferBetweenMessages(t *testing.T) {
	client, server := newDuplex(1 << 20)
	reader := NewReader(server, 1<<20)
	if _, err := client.Write(clientFrame(true, opcodeBinary, bytes.Repeat([]byte{7}, 32*1024))); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	message, ok, err := reader.Next(context.Background())
	if err != nil || !ok {
		t.Fatalf("next: ok=%v err=%v", ok, err)
	}
	if message.Kind != KindBinary || len(message.Data) != 32*1024 {
		t.Fatalf("got %+v, want a 32 KiB binary message", message.Kind)
	}
	if buffered := reader.Buffered(); buffered != 0 {
		t.Fatalf("buffered after a message = %d, want 0", buffered)
	}
	// Bytes arrive one at a time: an incomplete header or payload must wait for the following bytes.
	go func() {
		for _, value := range clientFrame(true, opcodeText, []byte("{}")) {
			_, _ = client.Write([]byte{value})
			time.Sleep(time.Millisecond)
		}
	}()
	message, ok, err = reader.Next(context.Background())
	if err != nil || !ok {
		t.Fatalf("next: ok=%v err=%v", ok, err)
	}
	if message.Kind != KindText || message.Text != "{}" {
		t.Fatalf("got %+v, want text \"{}\"", message.Kind)
	}
	if buffered := reader.Buffered(); buffered != 0 {
		t.Fatalf("buffered after a message = %d, want 0", buffered)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("close client: %v", err)
	}
	if _, ok, err := reader.Next(context.Background()); err != nil || ok {
		t.Fatalf("after close: ok=%v err=%v", ok, err)
	}
}

func TestWritesFramesTungsteniteReads(t *testing.T) {
	var sink bytes.Buffer
	writer := NewWriter(&sink)
	large := bytes.Repeat([]byte{9}, 70_000)
	if err := writer.Text(`{"type":"pong"}`); err != nil {
		t.Fatalf("text: %v", err)
	}
	if err := writer.Binary(bytes.Repeat([]byte{1}, 200)); err != nil {
		t.Fatalf("binary: %v", err)
	}
	if err := writer.Binary(large); err != nil {
		t.Fatalf("binary: %v", err)
	}
	if err := writer.Pong([]byte("p")); err != nil {
		t.Fatalf("pong: %v", err)
	}
	if err := writer.Close(&CloseFrame{Code: 1012, Reason: strings.Repeat("é", 100)}); err != nil {
		t.Fatalf("close: %v", err)
	}
	frames := decodeServerFrames(t, sink.Bytes())
	if len(frames) != 5 {
		t.Fatalf("got %d frames, want 5", len(frames))
	}
	if frames[0].opcode != opcodeText || string(frames[0].payload) != `{"type":"pong"}` {
		t.Fatalf("frame 0 = %+v", frames[0])
	}
	if frames[1].opcode != opcodeBinary || !bytes.Equal(frames[1].payload, bytes.Repeat([]byte{1}, 200)) {
		t.Fatalf("frame 1 = %+v", frames[1])
	}
	if frames[2].opcode != opcodeBinary || !bytes.Equal(frames[2].payload, large) {
		t.Fatalf("frame 2 length = %d", len(frames[2].payload))
	}
	if frames[3].opcode != opcodePong || string(frames[3].payload) != "p" {
		t.Fatalf("frame 3 = %+v", frames[3])
	}
	if frames[4].opcode != opcodeClose {
		t.Fatalf("frame 4 opcode = %d", frames[4].opcode)
	}
	if code := binary.BigEndian.Uint16(frames[4].payload[:2]); code != 1012 {
		t.Fatalf("close code = %d, want 1012", code)
	}
	if reason := frames[4].payload[2:]; len(reason) != 122 || !strings.HasSuffix(string(reason), "é") {
		t.Fatalf("close reason = %d bytes", len(reason))
	}
}

type serverFrame struct {
	opcode  byte
	payload []byte
}

func decodeServerFrames(t *testing.T, data []byte) []serverFrame {
	t.Helper()
	var frames []serverFrame
	for len(data) > 0 {
		if len(data) < 2 {
			t.Fatalf("truncated frame header: %d bytes left", len(data))
		}
		if data[0]&0x80 == 0 {
			t.Fatalf("server frame must be final")
		}
		if data[1]&0x80 != 0 {
			t.Fatalf("server frame must not be masked")
		}
		opcode := data[0] & 0x0f
		length := uint64(data[1] & 0x7f)
		offset := 2
		switch length {
		case 126:
			if len(data) < 4 {
				t.Fatalf("truncated 16-bit length: %d bytes left", len(data))
			}
			length = uint64(binary.BigEndian.Uint16(data[2:4]))
			offset = 4
		case 127:
			if len(data) < 10 {
				t.Fatalf("truncated 64-bit length: %d bytes left", len(data))
			}
			length = binary.BigEndian.Uint64(data[2:10])
			offset = 10
		}
		if uint64(len(data)-offset) < length {
			t.Fatalf("truncated payload: %d bytes left, want %d", len(data)-offset, length)
		}
		frames = append(frames, serverFrame{opcode: opcode, payload: data[offset : offset+int(length)]})
		data = data[offset+int(length):]
	}
	return frames
}

// duplexState is a bounded, bidirectional in-memory pipe: either end closing ends both directions.
type duplexState struct {
	mu     sync.Mutex
	cond   *sync.Cond
	limit  int
	closed bool
	left   []byte
	right  []byte
}

type duplexEnd struct {
	state *duplexState
	in    *[]byte
	out   *[]byte
}

func newDuplex(limit int) (*duplexEnd, *duplexEnd) {
	state := &duplexState{limit: limit}
	state.cond = sync.NewCond(&state.mu)
	client := &duplexEnd{state: state, in: &state.right, out: &state.left}
	server := &duplexEnd{state: state, in: &state.left, out: &state.right}
	return client, server
}

func (e *duplexEnd) Read(dst []byte) (int, error) {
	state := e.state
	state.mu.Lock()
	defer state.mu.Unlock()
	for len(*e.in) == 0 && !state.closed {
		state.cond.Wait()
	}
	if len(*e.in) == 0 {
		return 0, io.EOF
	}
	read := copy(dst, *e.in)
	*e.in = (*e.in)[read:]
	state.cond.Broadcast()
	return read, nil
}

func (e *duplexEnd) Write(data []byte) (int, error) {
	state := e.state
	state.mu.Lock()
	defer state.mu.Unlock()
	for len(*e.out) >= state.limit {
		state.cond.Wait()
	}
	if state.closed {
		return 0, fmt.Errorf("duplex: %w", io.ErrClosedPipe)
	}
	room := state.limit - len(*e.out)
	written := len(data)
	if written > room {
		written = room
	}
	*e.out = append(*e.out, data[:written]...)
	state.cond.Broadcast()
	return written, nil
}

func (e *duplexEnd) Close() error {
	state := e.state
	state.mu.Lock()
	state.closed = true
	state.cond.Broadcast()
	state.mu.Unlock()
	return nil
}

// TestNextWakesOnContextCancel checks that Next returns when ctx is canceled while blocked.
func TestNextWakesOnContextCancel(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()
	reader := NewReader(server, 1024)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	done := make(chan error, 1)
	go func() {
		_, _, err := reader.Next(ctx)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Next error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Next did not wake on context cancellation")
	}
}
