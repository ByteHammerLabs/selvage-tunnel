//go:build unix

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseGlobalFlagsAnywhere(t *testing.T) {
	options, rest, err := parseGlobal(
		[]string{"--profile", "work", "route", "add", "3000", "--api=http://127.0.0.1:1", "--ca-cert", "ca.pem"},
		func(string) string { return "" },
	)
	if err != nil {
		t.Fatal(err)
	}
	if options.profile != "work" || options.api != "http://127.0.0.1:1" || options.caCert != "ca.pem" {
		t.Fatalf("options = %+v", options)
	}
	if strings.Join(rest, " ") != "route add 3000" {
		t.Fatalf("rest = %v", rest)
	}
}

func TestParseGlobalDefaultsFromEnvironment(t *testing.T) {
	env := map[string]string{
		"SELVAGE_PROFILE": "env-profile",
		"SELVAGE_API":     "http://example.test",
		"SELVAGE_CA_CERT": "env-ca.pem",
	}
	options, rest, err := parseGlobal([]string{"status"}, func(key string) string { return env[key] })
	if err != nil {
		t.Fatal(err)
	}
	if options.profile != "env-profile" || options.api != "http://example.test" || options.caCert != "env-ca.pem" {
		t.Fatalf("options = %+v", options)
	}
	if len(rest) != 1 || rest[0] != "status" {
		t.Fatalf("rest = %v", rest)
	}
}

func TestParseGlobalRejectsAMissingValue(t *testing.T) {
	if _, _, err := parseGlobal([]string{"--profile"}, func(string) string { return "" }); err == nil {
		t.Fatal("accepted --profile without a value")
	}
}

func TestParseURL(t *testing.T) {
	if parsed, err := parseURL("https://selvage-tunnel.example"); err != nil || parsed.Host != "selvage-tunnel.example" {
		t.Fatalf("parseURL = %v, %v", parsed, err)
	}
	for _, value := range []string{"not a url", "ftp://example.test", "https://"} {
		if _, err := parseURL(value); err == nil {
			t.Fatalf("parseURL(%q) succeeded", value)
		}
	}
}

func TestVersionAndHelp(t *testing.T) {
	t.Setenv("BRAND_PROFILE", "")
	t.Setenv("BRAND_FILE", "")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--version"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "selvage-tunnel 0.6.2") {
		t.Fatalf("version output = %q", stdout.String())
	}
	stdout.Reset()
	if err := run([]string{"--help"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "Commands:") {
		t.Fatalf("help output = %q", stdout.String())
	}
}

func TestRouteAddAcceptsOptionsAfterTheTarget(t *testing.T) {
	cases := []struct {
		arguments []string
		wantFlags string
		wantRest  string
	}{
		{[]string{"3000", "--name", "api"}, "--name api", "3000"},
		{[]string{"--name", "api", "3000"}, "--name api", "3000"},
		{[]string{"3000", "--name=api", "--proxy-protocol", "v2"}, "--name=api --proxy-protocol v2", "3000"},
		{[]string{"api", "3000"}, "", "api 3000"},
	}
	for _, test := range cases {
		flags, positional := splitRouteAddArguments(test.arguments)
		if strings.Join(flags, " ") != test.wantFlags || strings.Join(positional, " ") != test.wantRest {
			t.Fatalf("splitRouteAddArguments(%v) = %q / %q, want %q / %q",
				test.arguments, strings.Join(flags, " "), strings.Join(positional, " "), test.wantFlags, test.wantRest)
		}
	}
}
