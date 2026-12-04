package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/config"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// CommandKind identifies the four subcommands.
type CommandKind int

const (
	// CommandServe runs the server (the default).
	CommandServe CommandKind = iota
	// CommandImport imports tunnel records from an export file.
	CommandImport
	// CommandExport writes all tunnel records to an export file.
	CommandExport
	// CommandAccountKey prints a new ACME account key.
	CommandAccountKey
)

// Command is a subcommand and its arguments.
type Command struct {
	// Kind is the subcommand kind.
	Kind CommandKind
	// File is the positional argument for import and export (- means stdin/stdout).
	File string
	// Force is import --force.
	Force bool
}

// Cli is the parsed configuration and selected subcommand.
type Cli struct {
	// Config is the configuration parsed from all flags.
	Config config.Config
	// Command is the selected subcommand (serve by default).
	Command Command
	// Help reports --help, -h, or help.
	Help bool
	// Version reports --version or -V.
	Version bool
}

// parseCLI parses global flags before the subcommand; tokens after the subcommand
// are accepted only by the subcommand (import --force), and anything else is an error.
func parseCLI(args []string, getenv func(string) (string, bool)) (Cli, error) {
	var (
		cli   Cli
		flags []string
		split = len(args)
	)
	for i := 0; i < len(args); i++ {
		token := args[i]
		switch token {
		case "--help", "-h":
			cli.Help = true
			continue
		case "--version", "-V":
			cli.Version = true
			continue
		}
		if strings.HasPrefix(token, "-") {
			flags = append(flags, token)
			// The value of --name value may look like a subcommand, so consume it as a value first.
			if !strings.Contains(token, "=") && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		split = i
		break
	}
	if cli.Help || cli.Version {
		return cli, nil
	}
	cfg, err := config.Load(flags, getenv)
	if err != nil {
		return Cli{}, err
	}
	cli.Config = cfg
	rest := args[split:]
	if len(rest) == 0 {
		return cli, nil
	}
	if rest[0] == "help" {
		cli.Help = true
		return cli, nil
	}
	command, err := parseCommand(rest)
	if err != nil {
		return Cli{}, err
	}
	cli.Command = command
	return cli, nil
}

// parseCommand parses a subcommand and its positional arguments.
func parseCommand(args []string) (Command, error) {
	switch args[0] {
	case "serve":
		if len(args) > 1 {
			return Command{}, fmt.Errorf("unexpected argument '%s'", args[1])
		}
		return Command{Kind: CommandServe}, nil
	case "import":
		command := Command{Kind: CommandImport}
		for _, token := range args[1:] {
			switch {
			case token == "--force":
				command.Force = true
			case strings.HasPrefix(token, "-") && token != "-":
				return Command{}, fmt.Errorf("unexpected argument '%s'", token)
			case command.File == "":
				command.File = token
			default:
				return Command{}, fmt.Errorf("unexpected argument '%s'", token)
			}
		}
		if command.File == "" {
			return Command{}, errors.New("import requires a file (`-` for stdin)")
		}
		return command, nil
	case "export":
		if len(args) != 2 {
			if len(args) > 2 {
				return Command{}, fmt.Errorf("unexpected argument '%s'", args[2])
			}
			return Command{}, errors.New("export requires a file (`-` for stdout)")
		}
		return Command{Kind: CommandExport, File: args[1]}, nil
	case "account-key":
		if len(args) > 1 {
			return Command{}, fmt.Errorf("unexpected argument '%s'", args[1])
		}
		return Command{Kind: CommandAccountKey}, nil
	}
	return Command{}, fmt.Errorf("unrecognized subcommand '%s'", args[0])
}

// brandFromEnv resolves the product brand from the provided environment.
func brandFromEnv(getenv func(string) (string, bool)) (protocol.Brand, error) {
	return protocol.LoadBrand(getenv)
}

// usage returns command help listing every flag's long name and environment variable.
func usage(brand protocol.Brand) string {
	var out strings.Builder
	fmt.Fprintf(&out, "%s\n\n", brand.Render(brand.ServiceDescription, ""))
	fmt.Fprintf(&out, "Usage: %s-server [OPTIONS] [COMMAND]\n\n", brand.Name)
	out.WriteString("Commands:\n")
	out.WriteString("  serve           Run the service (the default)\n")
	out.WriteString("  import <file>   Import tunnel records from an export file (`-` for stdin)\n")
	out.WriteString("  export <file>   Write every tunnel record to an export file (`-` for stdout)\n")
	out.WriteString("  account-key     Print a new ACME account key for ACME_ACCOUNT_KEY_JWK\n")
	out.WriteString("  help            Print this message\n\n")
	out.WriteString("Options:\n")
	out.WriteString("  -h, --help      Print help\n")
	out.WriteString("  -V, --version   Print version\n")
	for _, flag := range config.FlagsForBrand(brand) {
		fmt.Fprintf(&out, "      --%s\n", flag.Long)
		if flag.Env != "" {
			fmt.Fprintf(&out, "          [env: %s]\n", flag.Env)
		}
		if flag.Default != "" {
			fmt.Fprintf(&out, "          [default: %s]\n", flag.Default)
		}
		if flag.Required != "" {
			fmt.Fprintf(&out, "          [requires: %s]\n", flag.Required)
		}
		if flag.Secret {
			out.WriteString("          [secret]\n")
		}
	}
	return out.String()
}
