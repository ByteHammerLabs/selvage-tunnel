package service

import (
	"sync"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
)

// Entry is one tunnel's cached entry: one lock serializes changes to its record and holds
// the bridges active on this machine.
type Entry struct {
	// ID is the tunnel ID.
	ID string

	mu    sync.Mutex
	state EntryState
	// removed reports that CollectIdle reclaimed the entry; Lock swaps in the current entry when it sees this.
	removed bool
}

// EntryState is the state under an entry lock.
type EntryState struct {
	loaded bool
	record *record.StoredTunnel
	// revision is the revision of the stored row when the record was read or written; 0 when there is no row.
	revision uint64
	// checkedAt is when the record was last read from the database, in Unix milliseconds.
	checkedAt uint64
	stale     bool
	// generation is the service generation when the record was read.
	generation uint64
	bridges    []*Bridge
	// sequence is the starting number for the next public connection on this entry.
	sequence uint32
	// alarmRead reports that the renewal alarm was read together with the record.
	alarmRead bool
	// alarmReadAt is when the alarm was read, in Unix milliseconds.
	alarmReadAt uint64
	// alarmAt is the renewal alarm that was read (nil means none).
	alarmAt *uint64
}

// Unlock releases the entry lock acquired by Lock.
func (entry *Entry) Unlock() {
	entry.mu.Unlock()
}

// Record returns the record when it is not deleted.
func (state *EntryState) Record() *record.StoredTunnel {
	if state.record == nil || state.record.IsDeleted() {
		return nil
	}
	return state.record
}

// attached lists bridges that are attached and not retired.
func (state *EntryState) attached() []*Bridge {
	var attached []*Bridge
	for _, bridge := range state.bridges {
		if bridge.IsAttached() {
			attached = append(attached, bridge)
		}
	}
	return attached
}

// Attached reports whether this entry has any live bridge right now.
func (state *EntryState) Attached() bool {
	return len(state.attached()) > 0
}
