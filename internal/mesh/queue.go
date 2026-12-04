package mesh

import (
	"errors"
	"sync"
)

// ErrQueueClosed is returned when receiving from a closed queue.
var ErrQueueClosed = errors.New("mesh: the queue closed")

// frameQueue is the bounded frame queue for each link:
// TrySend fails when it is full or closed, and the writer cancels the link as soon as a send fails.
type frameQueue struct {
	mu       sync.Mutex
	frames   [][]byte
	capacity int
	closed   bool
	notify   chan struct{}
	closedCh chan struct{}
}

// newFrameQueue creates a frame queue with the given capacity.
func newFrameQueue(capacity int) *frameQueue {
	return &frameQueue{
		frames:   make([][]byte, 0, 16),
		capacity: capacity,
		notify:   make(chan struct{}, 1),
		closedCh: make(chan struct{}),
	}
}

// Notify delivers a signal when the queue has new frames.
func (q *frameQueue) Notify() <-chan struct{} {
	return q.notify
}

// Closed closes when the queue is closed.
func (q *frameQueue) Closed() <-chan struct{} {
	return q.closedCh
}

// TrySend appends a frame and reports false when the queue is full or closed.
func (q *frameQueue) TrySend(frame []byte) bool {
	q.mu.Lock()
	if q.closed || len(q.frames) >= q.capacity {
		q.mu.Unlock()
		return false
	}
	q.frames = append(q.frames, frame)
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return true
}

// Recv blocks until it takes one frame; it returns `ErrQueueClosed` once the queue is closed and empty.
func (q *frameQueue) Recv() ([]byte, error) {
	for {
		q.mu.Lock()
		if len(q.frames) > 0 {
			frame := q.frames[0]
			q.frames = q.frames[1:]
			q.mu.Unlock()
			return frame, nil
		}
		if q.closed {
			q.mu.Unlock()
			return nil, ErrQueueClosed
		}
		q.mu.Unlock()
		<-q.notify
	}
}

// TryRecv takes one frame without blocking.
func (q *frameQueue) TryRecv() ([]byte, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.frames) == 0 {
		return nil, false
	}
	frame := q.frames[0]
	q.frames = q.frames[1:]
	return frame, true
}

// Close closes the queue and wakes every waiter.
func (q *frameQueue) Close() {
	q.mu.Lock()
	alreadyClosed := q.closed
	q.closed = true
	q.mu.Unlock()
	if !alreadyClosed {
		close(q.closedCh)
	}
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// noticeQueue is an unbounded notice stream:
// senders never block or fail, and receivers take notices in order.
type noticeQueue struct {
	mu     sync.Mutex
	items  []Notice
	closed bool
	notify chan struct{}
}

// NewNoticeQueue creates an empty unbounded notice stream.
func NewNoticeQueue() *noticeQueue {
	return &noticeQueue{notify: make(chan struct{}, 1)}
}

// Send appends a notice and never blocks.
func (q *noticeQueue) Send(notice Notice) {
	q.mu.Lock()
	if !q.closed {
		q.items = append(q.items, notice)
	}
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// Recv blocks until it takes one notice; it returns false once the queue is closed and empty.
func (q *noticeQueue) Recv() (Notice, bool) {
	for {
		q.mu.Lock()
		if len(q.items) > 0 {
			notice := q.items[0]
			q.items = q.items[1:]
			q.mu.Unlock()
			return notice, true
		}
		if q.closed {
			q.mu.Unlock()
			return Notice{}, false
		}
		q.mu.Unlock()
		<-q.notify
	}
}

// TryRecv takes one notice without blocking.
func (q *noticeQueue) TryRecv() (Notice, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return Notice{}, false
	}
	notice := q.items[0]
	q.items = q.items[1:]
	return notice, true
}

// Close closes the notice stream.
func (q *noticeQueue) Close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}
