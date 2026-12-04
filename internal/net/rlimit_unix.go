//go:build unix

package net

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// raiseFDLimit raises the hard limit to 65,536 when allowed, then raises the soft
// limit to the hard limit.
func raiseFDLimit() (FDLimit, error) {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		return FDLimit{}, err
	}
	soft, hard := uint64(limit.Cur), uint64(limit.Max)
	target := fdHardTarget(hard, readNROpen())
	raised := false
	if target > hard {
		wanted := syscall.Rlimit{Cur: target, Max: target}
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &wanted); err == nil {
			raised = true
		}
	}
	if !raised && soft < hard {
		limit.Cur = limit.Max
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
			return FDLimit{Previous: soft, Soft: soft, Hard: hard}, err
		}
	}
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		return FDLimit{Previous: soft, Soft: soft, Hard: hard}, err
	}
	return FDLimit{Previous: soft, Soft: uint64(limit.Cur), Hard: uint64(limit.Max)}, nil
}

func readNROpen() *uint64 {
	raw, err := os.ReadFile("/proc/sys/fs/nr_open")
	if err != nil {
		return nil
	}
	value, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return nil
	}
	return &value
}
