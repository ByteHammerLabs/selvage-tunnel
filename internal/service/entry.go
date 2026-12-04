package service

import (
	"sync"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
)

// Entry 是一条 tunnel 的缓存条目，对齐上游 Entry：一把锁把它的记录改动串行化，
// 同时持有它在本机的活跃桥接。
type Entry struct {
	// ID 是 tunnel ID。
	ID string

	mu    sync.Mutex
	state EntryState
	// removed 表示条目已被 CollectIdle 回收；Lock 见到它时换回当前条目（D88）。
	removed bool
}

// EntryState 是条目锁内的状态，对齐上游 EntryState。
type EntryState struct {
	loaded bool
	record *record.StoredTunnel
	// revision 是读/写记录时存储行的 revision；没有行时为 0。
	revision uint64
	// checkedAt 是最近一次从数据库读 record 的时刻，Unix 毫秒。
	checkedAt uint64
	stale     bool
	// generation 是读 record 时服务的 generation。
	generation uint64
	bridges    []*Bridge
	// sequence 是下一条公共连接在本条目上的编号起点。
	sequence uint32
	// alarmRead 表示随 record 一起读过续期 alarm。
	alarmRead bool
	// alarmReadAt 是读 alarm 的时刻，Unix 毫秒。
	alarmReadAt uint64
	// alarmAt 是读到的续期 alarm（nil 表示没有）。
	alarmAt *uint64
}

// Unlock 释放 Lock 取得的条目锁。
func (entry *Entry) Unlock() {
	entry.mu.Unlock()
}

// Record 返回未删除的记录，对齐上游 EntryState::record。
func (state *EntryState) Record() *record.StoredTunnel {
	if state.record == nil || state.record.IsDeleted() {
		return nil
	}
	return state.record
}

// attached 列出已附着且未被退役的桥接，对齐上游 EntryState::attached。
func (state *EntryState) attached() []*Bridge {
	var attached []*Bridge
	for _, bridge := range state.bridges {
		if bridge.IsAttached() {
			attached = append(attached, bridge)
		}
	}
	return attached
}

// Attached 报告本条目此刻是否有活着的桥接，对齐上游 attached().next().is_some()。
func (state *EntryState) Attached() bool {
	return len(state.attached()) > 0
}
