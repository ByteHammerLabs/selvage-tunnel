// Provides an injectable millisecond clock and timestamps in the same format as JavaScript `Date.prototype.toISOString`.
//
// Boundary: pure functions and constants only; no timers, no global mutable state, and no I/O.
package clock

import (
	"strings"
	"sync/atomic"
	"time"
)

// Millisecond constants.
const (
	SecondMS uint64 = 1_000
	MinuteMS uint64 = 60 * SecondMS
	HourMS   uint64 = 60 * MinuteMS
	DayMS    uint64 = 24 * HourMS
)

// isoLayout is the timestamp output shape: always 3 millisecond digits, always Z, always UTC.
const isoLayout = "2006-01-02T15:04:05.000Z"

// Clock is an injectable millisecond clock; the zero value is the system clock, and copies share the same manual source.
type Clock struct {
	manual *atomic.Uint64
}

// NewSystem returns the system clock.
func NewSystem() Clock {
	return Clock{}
}

// NewManual returns a clock that moves only when advanced.
// The second result is the shared counter tests use to advance time.
func NewManual(ms uint64) (Clock, *atomic.Uint64) {
	now := new(atomic.Uint64)
	now.Store(ms)
	return Clock{manual: now}, now
}

// NowMS returns Unix milliseconds.
func (clock Clock) NowMS() uint64 {
	if clock.manual != nil {
		return clock.manual.Load()
	}
	milliseconds := time.Now().UnixMilli()
	if milliseconds < 0 {
		return 0
	}
	return uint64(milliseconds)
}

// ISO returns the current time as a JavaScript timestamp string.
func (clock Clock) ISO() string {
	return ISO(clock.NowMS())
}

// ISO formats Unix milliseconds as `2026-10-09T12:00:00.000Z`.
func ISO(ms uint64) string {
	return time.UnixMilli(int64(ms)).UTC().Format(isoLayout)
}

// ParseISO parses an RFC 3339 string into Unix milliseconds.
// It trims, parses the weak RFC 3339 form, and requires a time not before 1970.
func ParseISO(value string) (uint64, bool) {
	milliseconds, ok := parseWeak(strings.TrimSpace(value))
	if !ok || milliseconds < 0 {
		return 0, false
	}
	return uint64(milliseconds), true
}

// parseWeak parses the weak RFC 3339 form:
// it accepts `YYYY-MM-DD[T ]HH:MM:SS` with seconds required and optional fractions. Without a fraction the suffix may be
// empty, `Z` (up to 6 bytes after it are ignored), or `+00:00`; with a fraction it may be empty, end in `Z`,
// or end in `+` plus any 5 bytes (the offset is ignored). `:60` is treated as `:59`; `.Z` is accepted.
func parseWeak(value string) (int64, bool) {
	if len(value) < 19 {
		return 0, false
	}
	if value[4] != '-' || value[7] != '-' || (value[10] != 'T' && value[10] != ' ') ||
		value[13] != ':' || value[16] != ':' {
		return 0, false
	}
	year, ok := digits(value[0:4])
	if !ok {
		return 0, false
	}
	month, ok := digits(value[5:7])
	if !ok {
		return 0, false
	}
	day, ok := digits(value[8:10])
	if !ok {
		return 0, false
	}
	hour, ok := digits(value[11:13])
	if !ok {
		return 0, false
	}
	minute, ok := digits(value[14:16])
	if !ok {
		return 0, false
	}
	second, ok := digits(value[17:19])
	if !ok {
		return 0, false
	}
	if year < 1970 || hour > 23 || minute > 59 || second > 60 {
		return 0, false
	}
	if second == 60 {
		second = 59
	}
	if month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month) {
		return 0, false
	}
	nanos := 0
	mult := 100_000_000
	if len(value) > 19 && value[19] == '.' {
	fraction:
		for index := 20; index < len(value); index++ {
			switch value[index] {
			case 'Z':
				if index != len(value)-1 {
					return 0, false
				}
				break fraction
			case '+':
				if index != len(value)-6 {
					return 0, false
				}
				break fraction
			default:
				if value[index] < '0' || value[index] > '9' {
					return 0, false
				}
				nanos += mult * int(value[index]-'0')
				mult /= 10
			}
		}
	} else if len(value) != 19 && (len(value) > 25 || (value[19] != 'Z' && value[19:] != "+00:00")) {
		return 0, false
	}
	seconds := daysFromCivil(year, month, day)*86_400 +
		int64(hour)*3_600 + int64(minute)*60 + int64(second)
	if seconds > 253_402_300_799 {
		return 0, false
	}
	return seconds*1_000 + int64(nanos/1_000_000), true
}

// digits parses a fixed-length decimal string; any non-digit fails.
func digits(text string) (int, bool) {
	value := 0
	for index := 0; index < len(text); index++ {
		if text[index] < '0' || text[index] > '9' {
			return 0, false
		}
		value = value*10 + int(text[index]-'0')
	}
	return value, true
}

// daysInMonth returns the number of days in a Gregorian month (29 in leap-year February).
func daysInMonth(year, month int) int {
	switch month {
	case 2:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			return 29
		}
		return 28
	case 4, 6, 9, 11:
		return 30
	default:
		return 31
	}
}

// daysFromCivil converts a Gregorian date to days since 1970-01-01 (Howard Hinnant's algorithm).
func daysFromCivil(year, month, day int) int64 {
	if month <= 2 {
		year--
	}
	era := year / 400
	if year < 0 {
		era = (year - 399) / 400
	}
	yearOfEra := year - era*400
	dayOfYear := (153*(month+ternary(month > 2, -3, 9))+2)/5 + day - 1
	dayOfEra := yearOfEra*365 + yearOfEra/4 - yearOfEra/100 + dayOfYear
	return int64(era*146097+dayOfEra) - 719468
}

// ternary returns positive when condition is true, otherwise negative.
func ternary(condition bool, positive, negative int) int {
	if condition {
		return positive
	}
	return negative
}
