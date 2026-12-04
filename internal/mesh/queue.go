package mesh

import (
	"errors"
	"sync"
)

// ErrQueueClosed 是队列被关闭后继续接收时返回的错误，对齐上游 `mpsc::Receiver::recv` 的 `None`。
var ErrQueueClosed = errors.New("mesh: the queue closed")

// frameQueue 是每条链路的有界帧队列，对齐上游 `mpsc::channel(LINK_QUEUE)`：
// 满时 `TrySend` 失败（上游 `try_send` 的 `Err(Full)`），写入方一旦发现失败就取消该链路。
type frameQueue struct {
	mu       sync.Mutex
	frames   [][]byte
	capacity int
	closed   bool
	notify   chan struct{}
	closedCh chan struct{}
}

// newFrameQueue 建出容量为 `capacity` 的帧队列。
func newFrameQueue(capacity int) *frameQueue {
	return &frameQueue{
		frames:   make([][]byte, 0, 16),
		capacity: capacity,
		notify:   make(chan struct{}, 1),
		closedCh: make(chan struct{}),
	}
}

// Notify 在队列有新帧时收到一个信号，对齐上游 `recv` 的可等待性。
func (q *frameQueue) Notify() <-chan struct{} {
	return q.notify
}

// Closed 在队列被关闭时关闭，对齐上游发送端全部丢弃后的接收端状态。
func (q *frameQueue) Closed() <-chan struct{} {
	return q.closedCh
}

// TrySend 把帧放进队列；队列已满或已关闭时返回 false，对齐上游 `try_send(...).is_ok()`。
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

// Recv 阻塞取出一帧；队列被关闭且已取空时返回 `ErrQueueClosed`，对齐上游 `recv() -> None`。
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

// TryRecv 非阻塞取出一帧，对齐上游 `try_recv()`。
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

// Close 关闭队列并唤醒所有等待者，对齐上游发送端全部丢弃后接收端读到 `None`。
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

// noticeQueue 是无界的通知流，对齐上游 `mpsc::unbounded_channel::<Notice>()`：
// 发送方永不阻塞、永不失败，接收方按顺序取。
type noticeQueue struct {
	mu     sync.Mutex
	items  []Notice
	closed bool
	notify chan struct{}
}

// NewNoticeQueue 建出一条空的无限通知流。
func NewNoticeQueue() *noticeQueue {
	return &noticeQueue{notify: make(chan struct{}, 1)}
}

// Send 追加一条通知，对齐上游 `UnboundedSender::send`（忽略 `Result`）。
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

// Recv 阻塞取出一条通知，队列关闭且取空时返回 false，对齐上游 `recv() -> Option<Notice>`。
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

// TryRecv 非阻塞取出一条通知。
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

// Close 关闭通知流。
func (q *noticeQueue) Close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}
