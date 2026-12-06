//go:build unix

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// main is the CLI entry point; process-level behavior (stdout/stderr/exit codes) lives here.
func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run parses and executes one command; tests call it directly.
func run(arguments []string, stdout, stderr io.Writer) error {
	options, rest, err := parseGlobal(arguments, os.Getenv)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		printUsage(stdout, options.brand)
		return nil
	}
	switch rest[0] {
	case "--help", "-h", "help":
		printUsage(stdout, options.brand)
		return nil
	case "--version", "-V", "version":
		_, _ = fmt.Fprintf(stdout, "%s %s\n", options.brand.Name, client.Version)
		return nil
	}
	if !protocol.IsValidProfile(options.profile) {
		return errors.New("profile names must contain only lowercase letters, numbers, and hyphens")
	}
	tighten(options.profile, client.DefaultStorageForBrand(options.brand).Root())
	caCert := options.caCert
	if caCert != "" {
		if _, err := client.ReadCACertificates(caCert); err != nil {
			return err
		}
		absolute, err := filepath.Abs(caCert)
		if err != nil {
			return fmt.Errorf("resolving --ca-cert: %w", err)
		}
		caCert = absolute
	}
	apiClient, err := clientFor(options.brand, options.api, caCert)
	if err != nil {
		return err
	}
	serviceArgs := serviceArguments(options.api, caCert)
	daemon := rest[0] == "serve"
	level := slog.LevelWarn
	if daemon {
		level = slog.LevelInfo
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level})))

	switch rest[0] {
	case "up":
		_, err := upCommand(apiClient, options.profile, serviceArgs, stdout, options.brand)
		return err
	case "down":
		stopped, err := downService(options.profile, options.brand)
		if err != nil {
			return err
		}
		if stopped {
			_, _ = fmt.Fprintf(stdout, "Disconnected profile %s.\n", options.profile)
		} else {
			_, _ = fmt.Fprintf(stdout, "Profile %s is not connected.\n", options.profile)
		}
		return nil
	case "status":
		return statusCommand(apiClient, options.profile, stdout, options.brand)
	case "serve":
		return serveService(apiClient, options.profile)
	case "delete":
		return deleteCommand(apiClient, options.profile, rest[1:], stdout, options.brand)
	case "route":
		return routeCommand(apiClient, options.profile, rest[1:], serviceArgs, stdout, stderr, options.brand)
	case "peer":
		return peerCommand(apiClient, rest[1:], stdout, stderr)
	default:
		printUsage(stderr, options.brand)
		return fmt.Errorf("unknown command %q", rest[0])
	}
}

// upCommand starts the service when an identity exists; otherwise it creates one.
func upCommand(apiClient *client.Client, profile string, serviceArgs []string, stdout io.Writer, brand protocol.Brand) (string, error) {
	identity, err := apiClient.Get(profile)
	if err != nil {
		return "", err
	}
	if identity == nil {
		identity, err = createCommand(apiClient, profile, stdout)
		if err != nil {
			return "", err
		}
	}
	if err := upService(profile, serviceArgs, brand); err != nil {
		return "", err
	}
	if err := waitUntilConnected(profile, 30*time.Second); err != nil {
		return "", err
	}
	_, _ = fmt.Fprintf(stdout, "Connected https://%s\n", identity.Hostname)
	config, err := loadConfig(profile)
	if err != nil {
		return "", err
	}
	if len(config.Routes) == 0 {
		_, _ = fmt.Fprintf(stdout, "Add a route with: %s route add <port>\n", brand.Name)
	}
	return identity.Hostname, nil
}

// progressPrinter prints progress for create.
type progressPrinter struct {
	out     io.Writer
	waiting bool
}

func (p *progressPrinter) progress(stage client.ProvisionStage) {
	switch stage {
	case client.StageWaiting:
		if p.waiting {
			_, _ = fmt.Fprint(p.out, ".")
		} else {
			_, _ = fmt.Fprint(p.out, "Waiting for certificate verification (this can take a few minutes)...")
			p.waiting = true
		}
		return
	}
	if p.waiting {
		_, _ = fmt.Fprintln(p.out)
		p.waiting = false
	}
	message := map[client.ProvisionStage]string{
		client.StageCreatingTunnel: "Creating tunnel...",
		client.StageGeneratingKey:  "Generating private key...",
		client.StageGeneratingCSR:  "Generating certificate request...",
		client.StageResuming:       "Resuming pending certificate verification...",
		client.StageRequesting:     "Requesting certificate...",
		client.StageSavingIdentity: "Saving tunnel identity...",
		client.StageReady:          "Tunnel is ready.",
	}[stage]
	if message != "" {
		_, _ = fmt.Fprintln(p.out, message)
	}
}

// createCommand creates and issues a tunnel identity.
func createCommand(apiClient *client.Client, profile string, stdout io.Writer) (*client.Identity, error) {
	printer := &progressPrinter{out: stdout}
	identity, err := apiClient.Create(context.Background(), profile, printer.progress)
	if printer.waiting {
		_, _ = fmt.Fprintln(stdout)
	}
	return identity, err
}

// statusCommand prints tunnel and service status.
func statusCommand(apiClient *client.Client, profile string, stdout io.Writer, brand protocol.Brand) error {
	_, _ = fmt.Fprintf(stdout, "Profile: %s\n", profile)
	var hostname string
	if identity, err := apiClient.Get(profile); err != nil {
		return err
	} else if identity != nil {
		_, _ = fmt.Fprintf(stdout, "Tunnel ID: %s\n", identity.ID)
		_, _ = fmt.Fprintf(stdout, "Hostname: %s\n", identity.Hostname)
		_, _ = fmt.Fprintf(stdout, "Certificate expiry: %s\n", identity.CertificateExpiry)
		hostname = identity.Hostname
	} else if pending, err := apiClient.Pending(profile); err != nil {
		return err
	} else if pending != nil {
		_, _ = fmt.Fprintf(stdout, "Tunnel ID: %s\n", pending.ID)
		_, _ = fmt.Fprintf(stdout, "Hostname: %s\n", pending.Hostname)
		_, _ = fmt.Fprintln(stdout, "Status: waiting for certificate verification")
		hostname = pending.Hostname
	} else {
		_, _ = fmt.Fprintf(stdout, "No tunnel exists for this profile. Create one with: %s up\n", brand.Name)
	}
	_, _ = fmt.Fprintln(stdout)
	if err := printRoutes(profile, hostname, stdout); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout)
	printService(profile, daemonStatus(profile), stdout, brand)
	return nil
}

// printRoutes prints the configured routes.
func printRoutes(profile, hostname string, stdout io.Writer) error {
	config, err := loadConfig(profile)
	if err != nil {
		return err
	}
	if len(config.Routes) == 0 {
		_, _ = fmt.Fprintln(stdout, "No routes configured.")
		return nil
	}
	display := make([]displayRoute, 0, len(config.Routes))
	width := 0
	for name, route := range config.Routes {
		visible := name
		if hostname != "" {
			visible = publicHostname(name, hostname)
		}
		if len(visible) > width {
			width = len(visible)
		}
		display = append(display, displayRoute{public: visible, route: route})
	}
	sortDisplay(display)
	for _, item := range display {
		_, _ = fmt.Fprintf(stdout, "%-*s  →  %s\n", width, item.public, item.route.String())
	}
	return nil
}

// displayRoute is a sortable item for printRoutes.
type displayRoute struct {
	public string
	route  protocol.Route
}

func sortDisplay(display []displayRoute) {
	for i := 1; i < len(display); i++ {
		for j := i; j > 0 && display[j].public < display[j-1].public; j-- {
			display[j], display[j-1] = display[j-1], display[j]
		}
	}
}

// printService prints service status.
func printService(profile string, status *DaemonStatus, stdout io.Writer, brand protocol.Brand) {
	if status == nil {
		_, _ = fmt.Fprintf(stdout, "Service: stopped (connect with: %s up)\n", brand.Name)
		return
	}
	phase := string(status.Phase)
	switch status.Phase {
	case PhaseNoTunnel:
		phase = "running, waiting for a tunnel"
	case PhaseProvisioning:
		phase = "running, waiting for certificate verification"
	case PhaseStopped:
		phase = "running, tunnel stopped after an error"
	case PhaseRunning:
		if status.Tunnel != nil {
			switch status.Tunnel.State {
			case "connected":
				phase = fmt.Sprintf("connected, %d active connection(s)", status.Tunnel.Connections)
			case "waiting-routes":
				phase = "running, waiting for routes"
			default:
				phase = strings.ReplaceAll(status.Tunnel.State, "-", " ")
			}
		} else {
			phase = "running"
		}
	}
	_, _ = fmt.Fprintf(stdout, "Service: %s (pid %d, profile %s)\n", phase, status.PID, profile)
	_, _ = fmt.Fprintf(stdout, "Log: %s\n", controlPaths(profile).Log)
	if status.LastError != "" {
		_, _ = fmt.Fprintf(stdout, "Last error: %s\n", status.LastError)
	} else if status.Tunnel != nil && status.Tunnel.LastError != nil {
		_, _ = fmt.Fprintf(stdout, "Last error: %s\n", *status.Tunnel.LastError)
	}
}

// deleteCommand deletes a tunnel and its local identity.
func deleteCommand(apiClient *client.Client, profile string, arguments []string, stdout io.Writer, brand protocol.Brand) error {
	yes := false
	for _, argument := range arguments {
		if argument == "--yes" {
			yes = true
		}
	}
	if !yes {
		return errors.New("this deletes the tunnel and its hostname; rerun with --yes to confirm")
	}
	if _, err := downService(profile, brand); err != nil {
		return err
	}
	if err := apiClient.Remove(context.Background(), profile); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Deleted the tunnel for profile %s.\n", profile)
	return nil
}

// splitRouteAddArguments splits route add arguments into flags and positionals,
// so route add <target> --name api accepts options after the target.
func splitRouteAddArguments(arguments []string) (flagArgs, positional []string) {
	takesValue := map[string]bool{
		"-name": true, "--name": true,
		"-proxy-protocol": true, "--proxy-protocol": true,
	}
	for index := 0; index < len(arguments); index++ {
		arg := arguments[index]
		if arg == "--" {
			positional = append(positional, arguments[index+1:]...)
			break
		}
		if len(arg) > 1 && arg[0] == '-' {
			flagArgs = append(flagArgs, arg)
			name := arg
			if assignment := strings.IndexByte(name, '='); assignment >= 0 {
				name = name[:assignment]
			}
			if takesValue[name] && !strings.Contains(arg, "=") && index+1 < len(arguments) {
				flagArgs = append(flagArgs, arguments[index+1])
				index++
			}
			continue
		}
		positional = append(positional, arg)
	}
	return flagArgs, positional
}

// routeCommand handles the route subcommands.
func routeCommand(apiClient *client.Client, profile string, arguments []string, serviceArgs []string, stdout, stderr io.Writer, brand protocol.Brand) error {
	if len(arguments) == 0 {
		return errors.New("route requires a subcommand: add, remove, or list")
	}
	switch arguments[0] {
	case "add":
		flags := flag.NewFlagSet("route add", flag.ContinueOnError)
		flags.SetOutput(stderr)
		name := flags.String("name", "", "route name")
		proxy := flags.String("proxy-protocol", "", "v1 or v2")
		// Options may follow the target: route add 3000 --name api.
		// Go's flag package stops parsing at the first positional argument, so separate flags from positionals first.
		flagArgs, positional := splitRouteAddArguments(arguments[1:])
		if err := flags.Parse(flagArgs); err != nil {
			return err
		}
		if len(positional) == 0 {
			return errors.New("route add requires a target")
		}
		target := positional[0]
		if len(positional) == 2 {
			if *name != "" {
				return errors.New("give the route name either with --name or before the target, not both")
			}
			_, _ = fmt.Fprintln(stderr, "note: `route add <name> <target>` is now `route add <target> --name <name>`")
			*name = target
			target = positional[1]
		} else if len(positional) > 2 {
			return errors.New("route add takes one target")
		}
		route := protocol.NewRoute(normalizeTarget(target))
		if *proxy != "" {
			parsed, err := parseProxyProtocolFlag(*proxy)
			if err != nil {
				return err
			}
			route = route.WithProxyProtocol(&parsed)
		}
		config, err := loadConfig(profile)
		if err != nil {
			return err
		}
		var explicit *string
		if *name != "" {
			explicit = name
		}
		chosen, change, err := chooseRoute(config.Routes, route, explicit)
		if err != nil {
			return err
		}
		if change.Kind != ChangeUnchanged {
			config.Routes[chosen] = route
			if err := saveConfig(profile, config); err != nil {
				return err
			}
		}
		hostname, err := upCommand(apiClient, profile, serviceArgs, stdout, brand)
		if err != nil {
			return err
		}
		switch change.Kind {
		case ChangeAdded:
			_, _ = fmt.Fprintf(stdout, "Added route %s → %s\n", chosen, route.String())
		case ChangeUnchanged:
			_, _ = fmt.Fprintf(stdout, "Route %s → %s already exists\n", chosen, route.String())
		case ChangeUpdated:
			_, _ = fmt.Fprintf(stdout, "Updated route %s → %s (was %s)\n", chosen, route.String(), change.Previous.String())
		}
		_, _ = fmt.Fprintf(stdout, "https://%s\n", publicHostname(chosen, hostname))
		return nil
	case "remove":
		if len(arguments) != 2 {
			return errors.New("route remove requires a route name")
		}
		name := arguments[1]
		config, err := loadConfig(profile)
		if err != nil {
			return err
		}
		if _, ok := config.Routes[name]; !ok {
			return fmt.Errorf("no route named '%s' in profile %s", name, profile)
		}
		delete(config.Routes, name)
		if err := saveConfig(profile, config); err != nil {
			return err
		}
		if err := reloadIfRunning(profile, brand); err != nil {
			return err
		}
		hostname := ""
		if identity, err := apiClient.Get(profile); err == nil && identity != nil {
			hostname = identity.Hostname
		}
		_, _ = fmt.Fprintf(stdout, "Removed route %s\n", publicHostname(name, hostname))
		return nil
	case "list":
		hostname := ""
		if identity, err := apiClient.Get(profile); err == nil && identity != nil {
			hostname = identity.Hostname
		}
		return printRoutes(profile, hostname, stdout)
	default:
		return fmt.Errorf("unknown route subcommand %q", arguments[0])
	}
}

// printUsage prints a command overview.
func printUsage(out io.Writer, brand protocol.Brand) {
	_, _ = fmt.Fprintln(out, "Create and manage blind TLS tunnels")
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintf(out, "Usage: %s [--profile NAME] <command>\n", brand.Name)
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "Commands:")
	_, _ = fmt.Fprintln(out, "  up             connect this device and run the service")
	_, _ = fmt.Fprintln(out, "  down           stop the service and stop starting it at login")
	_, _ = fmt.Fprintln(out, "  status         show the tunnel, routes, and connection")
	_, _ = fmt.Fprintln(out, "  route add|remove|list  manage subdomain routes")
	_, _ = fmt.Fprintln(out, "  serve          run the service in the foreground")
	_, _ = fmt.Fprintln(out, "  delete --yes   delete the tunnel for good")
	_, _ = fmt.Fprintln(out, "  peer host|join <code>  peer byte stream over stdin/stdout")
}
