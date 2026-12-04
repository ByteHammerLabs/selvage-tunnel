package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/config"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// CommandKind 对齐上游 `Command` 枚举的四个子命令。
type CommandKind int

const (
	// CommandServe 跑服务（默认）。
	CommandServe CommandKind = iota
	// CommandImport 从导出文件导入 tunnel 记录。
	CommandImport
	// CommandExport 把全部 tunnel 记录写进导出文件。
	CommandExport
	// CommandAccountKey 打印一份新的 ACME 账号密钥。
	CommandAccountKey
)

// Command 是子命令及其参数，对齐上游 `enum Command`。
type Command struct {
	// Kind 是子命令种类。
	Kind CommandKind
	// File 是 `import` / `export` 的位置参数（`-` 表示标准输入/输出）。
	File string
	// Force 是 `import --force`。
	Force bool
}

// Cli 对齐上游 `Cli`：解析后的配置加上子命令。
type Cli struct {
	// Config 是全部 flag 解析出的配置。
	Config config.Config
	// Command 是选中的子命令（缺省 `serve`）。
	Command Command
	// Help 表示 `--help` / `-h` / `help`。
	Help bool
	// Version 表示 `--version` / `-V`。
	Version bool
}

// parseCLI 对齐上游 clap 的解析：子命令之前的 token 才属于 `Cli` 的 flag。
// 子命令之后只认各子命令自己的参数（`import --force`），其它一律报错。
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
			// `--name value` 的值可能长得像子命令，必须先当值吃掉。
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

// parseCommand 解析子命令及其位置参数。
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

// usage 打印 clap 风格的帮助；全部 flag 的长名与 env 名逐条列出。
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
