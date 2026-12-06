package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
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

func TestPeerIdentityTrustCommands(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	var out, errOut bytes.Buffer
	if err := run([]string{"peer", "identity"}, &out, &errOut); err != nil {
		t.Fatalf("identity: %v (%s)", err, errOut.String())
	}
	fields := strings.Fields(out.String())
	if len(fields) < 2 || fields[0] != "identity:" {
		t.Fatalf("identity output = %q", out.String())
	}
	fingerprint := fields[1]
	if len(fingerprint) != 26 {
		t.Fatalf("fingerprint = %q", fingerprint)
	}
	if !strings.Contains(out.String(), "qr: ") {
		t.Fatalf("identity output lacks qr: %q", out.String())
	}
	out.Reset()
	errOut.Reset()
	if err := run([]string{"peer", "trust", "add", fingerprint, "alice"}, &out, &errOut); err != nil {
		t.Fatalf("trust add: %v (%s)", err, errOut.String())
	}
	out.Reset()
	if err := run([]string{"peer", "trust"}, &out, &errOut); err != nil {
		t.Fatalf("trust list: %v (%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), fingerprint) || !strings.Contains(out.String(), "alice") {
		t.Fatalf("trust list = %q", out.String())
	}
	out.Reset()
	if err := run([]string{"peer", "verify", fingerprint}, &out, &errOut); err != nil {
		t.Fatalf("verify: %v (%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "trusted") {
		t.Fatalf("verify = %q", out.String())
	}
	out.Reset()
	if err := run([]string{"peer", "trust", "remove", fingerprint}, &out, &errOut); err != nil {
		t.Fatalf("trust remove: %v (%s)", err, errOut.String())
	}
	out.Reset()
	if err := run([]string{"peer", "verify", fingerprint}, &out, &errOut); err != nil {
		t.Fatalf("verify after remove: %v (%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "unknown") {
		t.Fatalf("verify after remove = %q", out.String())
	}
}

func TestPeerCodeFile(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	dir := t.TempDir()
	path := filepath.Join(dir, "room-code")
	code, err := peerproto.NewCodeV3()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	if err := writeRoomCode(path, code); err != nil {
		t.Fatalf("write code: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat code: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("code file mode = %v", info.Mode().Perm())
	}
	read, err := readRoomCode(path)
	if err != nil || read != code {
		t.Fatalf("read code = %q, %v", read, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := readRoomCode(path); err == nil {
		t.Fatal("readable code file was accepted")
	}
	if err := writeRoomCode(path, "not-a-code"); err != nil {
		t.Fatalf("write invalid code: %v", err)
	}
	var stdout, stderr bytes.Buffer
	if err := run([]string{"peer", "join", "--code-file", path}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "invalid room code") {
		t.Fatalf("join with invalid code file = %v", err)
	}
}
