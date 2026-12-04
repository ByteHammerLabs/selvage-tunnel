package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestPeerCommandUsage(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{name: "no subcommand", args: []string{"peer"}, want: "usage: selvage-tunnel peer"},
		{name: "join without code", args: []string{"peer", "join"}, want: "usage: selvage-tunnel peer join"},
		{name: "unknown subcommand", args: []string{"peer", "bogus"}, want: "unknown peer command"},
		{name: "invalid code", args: []string{"peer", "join", "not-a-code"}, want: "invalid room code"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := run(test.args, &stdout, &stderr)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q", stdout.String())
			}
		})
	}
}
