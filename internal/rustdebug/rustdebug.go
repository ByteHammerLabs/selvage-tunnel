// Package rustdebug reproduces Rust `Debug` formatting for str and Vec<String>.
// It keeps user-visible error text byte-for-byte compatible.
package rustdebug

import (
	"fmt"
	"strings"
	"unicode"
)

// Quote formats value like Rust's `format!("{value:?}")`: it escapes
// `\0`, `\t`, `\r`, `\n`, `\\`, and `\"`; unprintable or grapheme-extend
// characters use `\u{...}`; other Unicode is written literally.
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

// List formats items like Rust's `format!("{items:?}")` for a Vec<String>.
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

// printable reports whether Debug leaves the character visible: Go's IsPrint
// covers L/M/N/P/S and ASCII space, while grapheme-extend characters (Mn/Me)
// are escaped as well.
func printable(character rune) bool {
	if character == ' ' {
		return true
	}
	if !unicode.IsPrint(character) {
		return false
	}
	return !unicode.Is(unicode.Mn, character) && !unicode.Is(unicode.Me, character)
}
