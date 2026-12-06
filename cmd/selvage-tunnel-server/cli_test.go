package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/config"
)

func TestParseCLICommands(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want Command
	}{
		{name: "default is serve", want: Command{Kind: CommandServe}},
		{name: "explicit serve", args: []string{"serve"}, want: Command{Kind: CommandServe}},
		{name: "import from stdin with force", args: []string{"import", "-", "--force"},
			want: Command{Kind: CommandImport, File: "-", Force: true}},
		{name: "import from file", args: []string{"import", "dump.json"},
			want: Command{Kind: CommandImport, File: "dump.json"}},
		{name: "export to stdout", args: []string{"export", "-"},
			want: Command{Kind: CommandExport, File: "-"}},
		{name: "account key", args: []string{"account-key"}, want: Command{Kind: CommandAccountKey}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			cli, err := parseCLI(test.args, noEnv)
			if err != nil {
				t.Fatalf("parseCLI(%v): %v", test.args, err)
			}
			if cli.Command != test.want {
				t.Fatalf("Command = %+v, want %+v", cli.Command, test.want)
			}
		})
	}
	if _, err := parseCLI([]string{"bogus"}, noEnv); err == nil ||
		!strings.Contains(err.Error(), "unrecognized subcommand 'bogus'") {
		t.Fatalf("unknown subcommand err = %v", err)
	}
	if _, err := parseCLI([]string{"import"}, noEnv); err == nil {
		t.Fatal("import without a file should be rejected")
	}
}

func TestParseCLIHelp(t *testing.T) {
	var help bytes.Buffer
	if err := run([]string{"--help"}, noEnv, &help); err != nil {
		t.Fatalf("run(--help): %v", err)
	}
	text := help.String()
	for _, flag := range config.Flags() {
		if !strings.Contains(text, "--"+flag.Long) {
			t.Fatalf("help is missing --%s", flag.Long)
		}
	}
	if got := len(config.Flags()); got != 61 {
		t.Fatalf("config.Flags() has %d entries, want 61", got)
	}
	var version bytes.Buffer
	if err := run([]string{"--version"}, noEnv, &version); err != nil {
		t.Fatalf("run(--version): %v", err)
	}
	if !strings.Contains(version.String(), "selvage-tunnel-server") {
		t.Fatalf("version output = %q", version.String())
	}
	for _, args := range [][]string{{"-h"}, {"help"}} {
		cli, err := parseCLI(args, noEnv)
		if err != nil || !cli.Help {
			t.Fatalf("parseCLI(%v) = %+v, %v", args, cli, err)
		}
	}
	if cli, err := parseCLI([]string{"-V"}, noEnv); err != nil || !cli.Version {
		t.Fatalf("parseCLI(-V) = %+v, %v", cli, err)
	}
}

func TestParseCLIFlagsBeforeAndAfterSubcommand(t *testing.T) {
	cli, err := parseCLI([]string{"--domain", "example.test", "import", "dump.json", "--force"}, noEnv)
	if err != nil {
		t.Fatalf("parseCLI: %v", err)
	}
	if cli.Config.Domain != "example.test" {
		t.Fatalf("Domain = %q, want example.test", cli.Config.Domain)
	}
	if cli.Command.Kind != CommandImport || cli.Command.File != "dump.json" || !cli.Command.Force {
		t.Fatalf("Command = %+v, want import dump.json --force", cli.Command)
	}
	if _, err := parseCLI([]string{"import", "--domain", "example.test"}, noEnv); err == nil {
		t.Fatal("flag after the subcommand should not reach config.Load")
	}
}

func TestImportExportAccountKey(t *testing.T) {
	var stdout bytes.Buffer
	err := subcommand(
		context.Background(), config.Default(), clock.NewSystem(),
		Command{Kind: CommandAccountKey}, strings.NewReader(""), &stdout, io.Discard,
	)
	if err != nil {
		t.Fatalf("account-key err = %v", err)
	}
	var jwk map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &jwk); err != nil {
		t.Fatalf("account-key output %q is not JSON: %v", stdout.String(), err)
	}
	if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
		t.Fatalf("jwk = %v, want a P-256 EC key", jwk)
	}
	for _, field := range []string{"d", "x", "y"} {
		if jwk[field] == nil {
			t.Fatalf("jwk = %v, want a private key with %q", jwk, field)
		}
	}
}

func TestImportReadsTheFileBeforeTheDatabase(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent.json")
	err := subcommand(
		context.Background(), config.Default(), clock.NewSystem(),
		Command{Kind: CommandImport, File: missing}, strings.NewReader(""), io.Discard, io.Discard,
	)
	if err == nil || !strings.Contains(err.Error(), "reading ") {
		t.Fatalf("import err = %v, want the file read failure", err)
	}
}

func TestImportReportsMalformedExportFile(t *testing.T) {
	err := subcommand(
		context.Background(), config.Default(), clock.NewSystem(),
		Command{Kind: CommandImport, File: "-"}, strings.NewReader("{"), io.Discard, io.Discard,
	)
	if err == nil || !strings.Contains(err.Error(), "reading the export file") {
		t.Fatalf("import err = %v, want the export parse failure", err)
	}
}

func TestImportAndExportRequireDatabaseURL(t *testing.T) {
	valid := `{"version":1,"records":[]}`
	err := subcommand(
		context.Background(), config.Default(), clock.NewSystem(),
		Command{Kind: CommandImport, File: "-"}, strings.NewReader(valid), io.Discard, io.Discard,
	)
	if err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Fatalf("import err = %v, want DATABASE_URL", err)
	}
	output := filepath.Join(t.TempDir(), "dump.json")
	err = subcommand(
		context.Background(), config.Default(), clock.NewSystem(),
		Command{Kind: CommandExport, File: output}, strings.NewReader(""), io.Discard, io.Discard,
	)
	if err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Fatalf("export err = %v, want DATABASE_URL", err)
	}
	if _, statErr := os.Stat(output); statErr == nil {
		t.Fatal("export must not create the output file before the database is open")
	}
}

func TestShutdownSignalChannels(t *testing.T) {
	signals := make(chan os.Signal, 2)
	first, second := splitSignals(signals)
	signals <- syscall.SIGTERM
	select {
	case <-first:
	case <-time.After(5 * time.Second):
		t.Fatal("first signal did not close the first channel")
	}
	select {
	case <-second:
		t.Fatal("second channel closed before the second signal")
	default:
	}
	signals <- syscall.SIGTERM
	select {
	case <-second:
	case <-time.After(5 * time.Second):
		t.Fatal("second signal did not close the second channel")
	}
}

func noEnv(string) (string, bool) { return "", false }
