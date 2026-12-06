//go:build unix

package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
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
	if got := systemdQuote("100%$HOME"); got != `"100%%$$HOME"` {
		t.Fatalf("quote = %q, want percent/dollar escaping", got)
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

func TestBrandEnvironment(t *testing.T) {
	directory := t.TempDir()
	file := filepath.Join(directory, "brand.json")
	t.Setenv("BRAND_PROFILE", "selvage")
	t.Setenv("BRAND_FILE", file)
	environment := brandEnvironment()
	if len(environment) != 2 || environment[0] != "BRAND_PROFILE=selvage" {
		t.Fatalf("environment = %v", environment)
	}
	if !strings.HasPrefix(environment[1], "BRAND_FILE=") || !filepath.IsAbs(strings.TrimPrefix(environment[1], "BRAND_FILE=")) {
		t.Fatalf("BRAND_FILE is not absolute: %v", environment)
	}
}

func TestSystemdUnitCarriesBrandEnvironment(t *testing.T) {
	t.Setenv("BRAND_PROFILE", "selvage")
	t.Setenv("BRAND_FILE", "")
	unit := systemdUnit("default", []string{"/bin/tool", "http://x/$y"}, protocol.DefaultBrand(), "/tmp/log")
	if !strings.Contains(unit, `Environment="BRAND_PROFILE=selvage"`) {
		t.Fatalf("unit lacks brand profile: %s", unit)
	}
	if !strings.Contains(unit, `http://x/$$y`) {
		t.Fatalf("unit did not escape $: %s", unit)
	}
	if !strings.Contains(unit, `Environment="SELVAGE_DAEMON=1"`) {
		t.Fatalf("unit lacks daemon flag: %s", unit)
	}
}

func TestLaunchdPlistCarriesBrandEnvironment(t *testing.T) {
	t.Setenv("BRAND_PROFILE", "selvage")
	t.Setenv("BRAND_FILE", "")
	plist := launchdPlist("default", []string{"/bin/tool"}, protocol.DefaultBrand(), "/tmp/log")
	if !strings.Contains(plist, "<key>BRAND_PROFILE</key>\n    <string>selvage</string>") {
		t.Fatalf("plist lacks brand profile: %s", plist)
	}
	if !strings.Contains(plist, "<key>SELVAGE_DAEMON</key>\n    <string>1</string>") {
		t.Fatalf("plist lacks daemon flag: %s", plist)
	}
}
