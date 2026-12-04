package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/acme"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/config"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/logging"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/migration"
	selvagenet "github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/server"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
)

// version is injected at build time with -ldflags "-X github.com/ByteHammerLabs/selvage-tunnel/internal/server.Version=...";
// it defaults to dev, and the assembler and --version share this value.
var version = server.Version

// main writes errors to stderr and exits with a non-zero code.
func main() {
	if err := run(os.Args[1:], os.LookupEnv, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

// run is the testable part of main: it parses, assembles, runs the server, or executes a subcommand.
func run(args []string, getenv func(string) (string, bool), stdout io.Writer) error {
	cli, err := parseCLI(args, getenv)
	if err != nil {
		return err
	}
	if cli.Help {
		brand, err := brandFromEnv(getenv)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(stdout, usage(brand))
		return nil
	}
	if cli.Version {
		brand, err := brandFromEnv(getenv)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(stdout, brand.ServerUserAgentFor(version))
		return nil
	}
	machine := ""
	if cli.Config.MachineID != nil {
		machine = *cli.Config.MachineID
	}
	logging.Init(cli.Config.LogFormat, machine, cli.Config.Region)
	// Route slog.Default through the same sink/filter as logging.Log. Without
	// this, relay/bridge debug logs never reach LOG_LEVEL=debug.
	slog.SetDefault(logging.NewLogger())
	installCryptoProvider()
	clk := clock.NewSystem()
	switch cli.Command.Kind {
	case CommandServe:
		return serve(cli.Config, clk)
	case CommandImport, CommandExport, CommandAccountKey:
		return subcommand(context.Background(), cli.Config, clk, cli.Command, os.Stdin, stdout, os.Stderr)
	}
	return nil
}

// serve raises the FD limit, assembles the server, writes the local CA, and waits for signals.
func serve(cfg config.Config, clk clock.Clock) error {
	if _, err := cfg.RequiredDomain(); err != nil {
		return err
	}
	_, _ = selvagenet.RaiseFDLimit()
	built, err := server.Build(cfg, clk)
	if err != nil {
		return err
	}
	if err := server.WriteLocalCA(built.LocalCA, cfg.LocalCAFile); err != nil {
		return err
	}
	first, second := shutdownSignals()
	return built.Run(context.Background(), first, second)
}

// import and export use internal/migration; account-key uses acme.GenerateAccountJWK.
func subcommand(
	ctx context.Context,
	cfg config.Config,
	clk clock.Clock,
	command Command,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
) error {
	switch command.Kind {
	case CommandImport:
		return runImport(ctx, cfg, clk, command, stdin, stdout, stderr)
	case CommandExport:
		return runExport(ctx, cfg, clk, command, stdout)
	case CommandAccountKey:
		jwk, err := acme.GenerateAccountJWK()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, jwk)
		return err
	}
	return nil
}

// runImport reads a file (- for stdin), parses it, connects to the database, imports,
// clears ids, prints a pretty summary, and warns on stderr that a running server will pick up the changes within a minute.
func runImport(
	ctx context.Context,
	cfg config.Config,
	clk clock.Clock,
	command Command,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
) error {
	data, err := readImportFile(command.File, stdin)
	if err != nil {
		return err
	}
	var file migration.ExportFile
	if err := json.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("reading the export file: %w", err)
	}
	url, err := cfg.RequiredDatabaseURL()
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, url)
	if err != nil {
		return fmt.Errorf("connecting to the database: %w", err)
	}
	defer func() { _ = st.Close() }()
	summary, err := migration.Import(ctx, st, clk, strings.ToLower(cfg.Domain), file, command.Force)
	if err != nil {
		return err
	}
	summary.IDs = summary.IDs[:0]
	text, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(stdout, string(text)); err != nil {
		return err
	}
	_, err = fmt.Fprintln(
		stderr,
		"a running server picks up imported records within a minute; POST /api/admin/import applies them at once",
	)
	return err
}

// runExport connects to the database and writes the export stream to a file (- for stdout) in chunks, flushing at the end.
func runExport(ctx context.Context, cfg config.Config, clk clock.Clock, command Command, stdout io.Writer) error {
	url, err := cfg.RequiredDatabaseURL()
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, url)
	if err != nil {
		return fmt.Errorf("connecting to the database: %w", err)
	}
	defer func() { _ = st.Close() }()
	var (
		out    = stdout
		buffer *bufio.Writer
	)
	if command.File != "-" {
		file, err := os.Create(command.File)
		if err != nil {
			return fmt.Errorf("creating %s: %w", command.File, err)
		}
		defer func() { _ = file.Close() }()
		buffer = bufio.NewWriter(file)
		out = buffer
	}
	for chunk := range migration.Export(ctx, st, clk, migration.ExportPage) {
		if chunk.Err != nil {
			return chunk.Err
		}
		if _, err := out.Write(chunk.Bytes); err != nil {
			return err
		}
	}
	if buffer != nil {
		return buffer.Flush()
	}
	return nil
}

// readImportFile reads stdin for "-" and a file otherwise, adding "reading <path>" context to errors.
func readImportFile(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(stdin)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	return data, nil
}

// installCryptoProvider is a no-op: Go's crypto/tls provides its own implementation.
func installCryptoProvider() {}

// shutdownSignals returns two channels, one closed for each of SIGINT and SIGTERM.
func shutdownSignals() (<-chan struct{}, <-chan struct{}) {
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	return splitSignals(signals)
}

// splitSignals splits the signal stream into two close channels so tests can avoid installing real signal handlers.
func splitSignals(signals <-chan os.Signal) (<-chan struct{}, <-chan struct{}) {
	first := make(chan struct{})
	second := make(chan struct{})
	go func() {
		if _, ok := <-signals; !ok {
			return
		}
		close(first)
		if _, ok := <-signals; !ok {
			return
		}
		close(second)
	}()
	return first, second
}
