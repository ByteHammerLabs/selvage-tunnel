// Package rustdebug 复刻 Rust `Debug` 对 str / Vec<String> 的输出，
// 供用户可见错误文案逐字节对齐上游。
package rustdebug

import (
	"fmt"
	"strings"
	"unicode"
)

// Quote 对齐 `format!("{value:?}")`：特殊转义 `\0` / `\t` / `\r` / `\n` /
// `\\` / `\"`；不可打印或 grapheme-extend 字符写 `\u{...}`；其它 Unicode 原样。
func Quote(value string) string {
	var quoted strings.Builder
	quoted.WriteByte('"')
	for _, character := range value {
		switch character {
		case 0:
			quoted.WriteString(`\0`)
		case '\t':
			quoted.WriteString(`\t`)
		case '\r':
			quoted.WriteString(`\r`)
		case '\n':
			quoted.WriteString(`\n`)
		case '\\':
			quoted.WriteString(`\\`)
		case '"':
			quoted.WriteString(`\"`)
		default:
			if printable(character) {
				quoted.WriteRune(character)
			} else {
				fmt.Fprintf(&quoted, `\u{%x}`, character)
			}
		}
	}
	quoted.WriteByte('"')
	return quoted.String()
}

// List 对齐 `format!("{items:?}")` 对 `Vec<String>` 的输出。
func List(items []string) string {
	var listed strings.Builder
	listed.WriteByte('[')
	for index, item := range items {
		if index > 0 {
			listed.WriteString(", ")
		}
		listed.WriteString(Quote(item))
	}
	listed.WriteByte(']')
	return listed.String()
}

// printable 对齐 Rust `escape_debug` 的可见性：Go 的 IsPrint 覆盖
// L/M/N/P/S 与 ASCII 空格；Rust 还额外转义 grapheme-extend（Mn/Me）。
func printable(character rune) bool {
	if character == ' ' {
		return true
	}
	if !unicode.IsPrint(character) {
		return false
	}
	return !unicode.Is(unicode.Mn, character) && !unicode.Is(unicode.Me, character)
}
