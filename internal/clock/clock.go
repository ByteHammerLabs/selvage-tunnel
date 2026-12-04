// 提供可注入的毫秒时钟与 JavaScript `Date.prototype.toISOString` 同格式的时间戳。
//
// 边界：只做纯函数与常量，不引定时器、不持全局可变状态、不做 I/O。
package clock

import (
	"strings"
	"sync/atomic"
	"time"
)

// 毫秒常量，对齐上游 SECOND_MS / MINUTE_MS / HOUR_MS / DAY_MS。
const (
	SecondMS uint64 = 1_000
	MinuteMS uint64 = 60 * SecondMS
	HourMS   uint64 = 60 * MinuteMS
	DayMS    uint64 = 24 * HourMS
)

// isoLayout 是上游 format_rfc3339_millis 的输出形状：恒 3 位毫秒、恒 Z、UTC。
const isoLayout = "2006-01-02T15:04:05.000Z"

// Clock 对齐上游 `Clock(Source)`：零值即系统时钟，复制后仍共享同一个手工时钟源。
type Clock struct {
	manual *atomic.Uint64
}

// NewSystem 返回系统时钟，对齐上游 Clock::system()。
func NewSystem() Clock {
	return Clock{}
}

// NewManual 返回只在被推进时才走的时钟，对齐上游 Clock::manual(ms)。
// 第二个返回值是测试用来推进时间的共享计数器（对应上游的 Arc<AtomicU64>）。
func NewManual(ms uint64) (Clock, *atomic.Uint64) {
	now := new(atomic.Uint64)
	now.Store(ms)
	return Clock{manual: now}, now
}

// NowMS 返回 Unix 毫秒，对齐上游 Clock::now_ms()。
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

// ISO 返回当前时间的 JS 时间戳串，对齐上游 Clock::iso()。
func (clock Clock) ISO() string {
	return ISO(clock.NowMS())
}

// ISO 把 Unix 毫秒格式化为 `2026-10-09T12:00:00.000Z`，对齐上游 iso(ms)。
func ISO(ms uint64) string {
	return time.UnixMilli(int64(ms)).UTC().Format(isoLayout)
}

// ParseISO 把 RFC 3339 时间串解析为 Unix 毫秒，对齐上游 parse_iso(value)。
// 上游先 trim，再用 humantime::parse_rfc3339_weak，再要求不早于 1970。
func ParseISO(value string) (uint64, bool) {
	milliseconds, ok := parseWeak(strings.TrimSpace(value))
	if !ok || milliseconds < 0 {
		return 0, false
	}
	return uint64(milliseconds), true
}

// parseWeak 精确对齐 humantime 2.4.0 `parse_rfc3339_weak`（Cargo.lock 锁定）：
// 只接受 `YYYY-MM-DD[T ]HH:MM:SS`，秒必须存在；可选小数。无小数时后缀只能是
// 无、`Z`（其后最多 6 字节原样忽略）或 `+00:00`；有小数时后缀只能是无、末尾 `Z`
// 或末尾 `+` 加任意 5 字节（上游不校验，且偏移被忽略）。`:60` 按 `:59`；`.Z` 接受。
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

// digits 解析定长十进制串，任一位非数字即失败。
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

// daysInMonth 返回公历某月的天数（闰年 2 月 29 天）。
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

// daysFromCivil 把公历日期换成自 1970-01-01 起的天数（Howard Hinnant 算法）。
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

// ternary 返回条件成立时的 positive，否则 negative。
func ternary(condition bool, positive, negative int) int {
	if condition {
		return positive
	}
	return negative
}
