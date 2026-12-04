//go:build unix

package main

import (
	"strings"
	"testing"
)

func TestSystemdQuote(t *testing.T) {
	if got := systemdQuote("/usr/local/bin/selvage-tunnel"); got != "/usr/local/bin/selvage-tunnel" {
		t.Fatalf("quote = %q", got)
	}
	if got := systemdQuote("a b"); got != `"a b"` {
		t.Fatalf("quote = %q", got)
	}
	if got := systemdQuote(`a"b\c`); got != `"a\"b\\c"` {
		t.Fatalf("quote = %q", got)
	}
}

func TestXMLEscape(t *testing.T) {
	if got, want := xmlEscape(`a&<b>`), `a&amp;&lt;b&gt;`; got != want {
		t.Fatalf("escape = %q, want %q", got, want)
	}
}

func TestServiceArguments(t *testing.T) {
	arguments := serviceArguments("http://127.0.0.1:1", "/tmp/ca.pem")
	if strings.Join(arguments, " ") != "--api http://127.0.0.1:1 --ca-cert /tmp/ca.pem" {
		t.Fatalf("arguments = %v", arguments)
	}
	if len(serviceArguments("", "")) != 0 {
		t.Fatal("empty arguments produced flags")
	}
}
