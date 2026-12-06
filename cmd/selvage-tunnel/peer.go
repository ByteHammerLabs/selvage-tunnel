//go:build unix

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
	peerclient "github.com/ByteHammerLabs/selvage-tunnel/pkg/client/peer"
	peerproto "github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol/p2p"
)

type stringList []string

func (values *stringList) String() string { return strings.Join(*values, ",") }

func (values *stringList) Set(value string) error {
	*values = append(*values, value)
	return nil
}

func peerCommand(apiClient *client.Client, arguments []string, stdout, stderr io.Writer) error {
	if len(arguments) == 0 {
		return fmt.Errorf("usage: %s peer host [--code-file <path>] | peer join <code>|--code-file <path> | peer identity|trust|verify", apiClient.Brand().Name)
	}
	switch arguments[0] {
	case "host":
		return runPeer(apiClient, true, "", arguments[1:], stdout, stderr)
	case "join":
		code := ""
		flags := arguments[1:]
		if len(arguments) >= 2 && !strings.HasPrefix(arguments[1], "-") {
			code = arguments[1]
			flags = arguments[2:]
		}
		return runPeer(apiClient, false, code, flags, stdout, stderr)
	case "identity":
		return runPeerIdentity(apiClient, stdout)
	case "trust":
		return runPeerTrust(apiClient, arguments[1:], stdout)
	case "verify":
		return runPeerVerify(apiClient, arguments[1:], stdout)
	default:
		return fmt.Errorf("unknown peer command %q", arguments[0])
	}
}

func runPeer(apiClient *client.Client, creator bool, code string, arguments []string, stdout, stderr io.Writer) error {
	name := "join"
	if creator {
		name = "host"
	}
	flags := flag.NewFlagSet("peer "+name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var stuns stringList
	var transports stringList
	var relayURLs stringList
	flags.Var(&stuns, "stun", "STUN/TURN URL (repeatable; default SELVAGE_P2P_STUN)")
	flags.Var(&transports, "transport", "transport name (repeatable; default ice-quic)")
	flags.Var(&relayURLs, "relay-url", "relay base URL (repeatable; default SELVAGE_P2P_RELAY_URLS)")
	relayOnly := flags.Bool("relay-only", false, "force the relay path")
	privateMode := flags.Bool("private-mode", false, "force relay with fixed-size padded/cover cells")
	codeFile := flags.String("code-file", "", "read/write the room code from a 0600 file")
	v2Pairing := flags.Bool("v2-pairing", false, "use v2 pairing with a 26-character code (transition for old servers)")
	expectedSAS := flags.String("sas", "", "require this six-digit SAS (compare it out of band)")
	expectedIdentity := flags.String("expect-identity", "", "require this peer identity fingerprint")
	directTimeout := flags.Duration("direct-timeout", 5*time.Second, "direct attempt budget")
	portMin := flags.Uint("port-min", 0, "ICE UDP port range minimum (0 = system)")
	portMax := flags.Uint("port-max", 0, "ICE UDP port range maximum (0 = system)")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *portMin > 65535 || *portMax > 65535 || (*portMax != 0 && *portMin > *portMax) {
		return fmt.Errorf("invalid ICE port range %d-%d", *portMin, *portMax)
	}
	positional := flags.Args()
	if code == "" && len(positional) > 0 {
		code = positional[0]
		positional = positional[1:]
	}
	if len(positional) > 0 {
		return fmt.Errorf("unexpected argument %q", positional[0])
	}
	if code != "" && *codeFile != "" {
		return fmt.Errorf("use either a room code or --code-file, not both")
	}
	if *expectedIdentity != "" && *v2Pairing {
		return fmt.Errorf("--expect-identity requires v3 pairing")
	}
	if *expectedIdentity != "" && !peerproto.ValidIdentityFingerprint(*expectedIdentity) {
		return fmt.Errorf("invalid peer identity fingerprint")
	}
	if *expectedSAS != "" {
		if len(*expectedSAS) != 6 {
			return fmt.Errorf("invalid SAS")
		}
		for _, character := range *expectedSAS {
			if character < '0' || character > '9' {
				return fmt.Errorf("invalid SAS")
			}
		}
	}
	if len(stuns) == 0 {
		stuns = envList(apiClient.Brand().Env("P2P_STUN"))
	}
	if len(relayURLs) == 0 {
		relayURLs = envList(apiClient.Brand().Env("P2P_RELAY_URLS"))
	}
	if len(transports) == 0 && !*relayOnly && !*privateMode {
		transports = envList(apiClient.Brand().Env("P2P_TRANSPORTS"))
	}
	if len(transports) == 0 && !*relayOnly && !*privateMode {
		transports = []string{"ice-quic"}
	}
	selected := []string(transports)
	if *relayOnly || *privateMode {
		selected = []string{}
	}
	if !*v2Pairing {
		if identity, err := peerclient.LoadIdentity(apiClient); err == nil {
			_, _ = fmt.Fprintf(stderr, "identity: %s\n", identity.Fingerprint)
			_, _ = fmt.Fprintf(stderr, "identity qr: %s://peer/%s\n", apiClient.Brand().Name, identity.Fingerprint)
		}
	}
	if creator {
		var generated string
		var err error
		if *v2Pairing {
			generated, err = peerclient.NewCode()
		} else {
			generated, err = peerclient.NewCodeV3()
		}
		if err != nil {
			return fmt.Errorf("generating a room code: %w", err)
		}
		code = generated
		if *codeFile != "" {
			if err := writeRoomCode(*codeFile, code); err != nil {
				return fmt.Errorf("writing the room code: %w", err)
			}
			_, _ = fmt.Fprintf(stderr, "room code file: %s\n", *codeFile)
		} else {
			_, _ = fmt.Fprintf(stderr, "room code: %s\n", code)
		}
		_, _ = fmt.Fprintln(stderr, "waiting for peer...")
	} else {
		if *codeFile != "" {
			read, err := readRoomCode(*codeFile)
			if err != nil {
				return fmt.Errorf("reading the room code: %w", err)
			}
			code = read
		}
		if code == "" {
			return fmt.Errorf("usage: %s peer join <code> or --code-file <path>", apiClient.Brand().Name)
		}
		if !validPeerCode(code, *v2Pairing) {
			return fmt.Errorf("invalid room code")
		}
		if *codeFile != "" {
			_, _ = fmt.Fprintf(stderr, "joining room from %s...\n", *codeFile)
		} else {
			_, _ = fmt.Fprintf(stderr, "joining room %s...\n", code)
		}
	}
	config := peerclient.Config{
		Client:           apiClient,
		STUN:             append([]string(nil), stuns...),
		Transports:       selected,
		DirectBudget:     *directTimeout,
		PortMin:          uint16(*portMin),
		PortMax:          uint16(*portMax),
		V2Pairing:        *v2Pairing,
		PrivateMode:      *privateMode,
		RelayURLs:        relayURLs,
		ExpectedSAS:      *expectedSAS,
		ExpectedIdentity: *expectedIdentity,
	}
	if len(config.STUN) == 0 {
		_, _ = fmt.Fprintln(stderr, "stun: (host candidates only)")
	} else {
		_, _ = fmt.Fprintf(stderr, "stun: %s\n", strings.Join(config.STUN, ", "))
	}
	var (
		session *peerclient.Session
		err     error
	)
	if creator {
		session, err = peerclient.Host(context.Background(), config, code)
	} else {
		session, err = peerclient.Join(context.Background(), config, code)
	}
	if err != nil {
		return err
	}
	defer func() { _ = session.Close() }()
	path := "relay"
	if session.Direct() {
		path = "direct"
	}
	_, _ = fmt.Fprintf(stderr, "SAS: %s\n", session.SAS())
	_, _ = fmt.Fprintf(stderr, "peer identity: %s\n", session.PeerIdentity())
	_, _ = fmt.Fprintf(stderr, "path: %s\n", path)
	return peerclient.Pump(session, os.Stdin, stdout)
}

func runPeerIdentity(apiClient *client.Client, stdout io.Writer) error {
	identity, err := peerclient.LoadIdentity(apiClient)
	if err != nil {
		return fmt.Errorf("loading peer identity: %w", err)
	}
	_, _ = fmt.Fprintf(stdout, "identity: %s\n", identity.Fingerprint)
	_, _ = fmt.Fprintf(stdout, "qr: %s://peer/%s\n", apiClient.Brand().Name, identity.Fingerprint)
	return nil
}

func runPeerTrust(apiClient *client.Client, arguments []string, stdout io.Writer) error {
	trust, err := peerclient.LoadTrust(apiClient)
	if err != nil {
		return fmt.Errorf("loading trust store: %w", err)
	}
	switch {
	case len(arguments) == 0 || arguments[0] == "list":
		for _, entry := range trust.List() {
			_, _ = fmt.Fprintf(stdout, "%s %s\n", entry.Fingerprint, entry.Name)
		}
		return nil
	case arguments[0] == "add":
		if len(arguments) < 2 || !peerproto.ValidIdentityFingerprint(arguments[1]) {
			return fmt.Errorf("usage: %s peer trust add <fingerprint> [name]", apiClient.Brand().Name)
		}
		name := ""
		if len(arguments) > 2 {
			name = strings.Join(arguments[2:], " ")
		}
		if err := trust.Add(arguments[1], name); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "trusted %s\n", arguments[1])
		return nil
	case arguments[0] == "remove":
		if len(arguments) != 2 || !peerproto.ValidIdentityFingerprint(arguments[1]) {
			return fmt.Errorf("usage: %s peer trust remove <fingerprint>", apiClient.Brand().Name)
		}
		if err := trust.Remove(arguments[1]); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "removed %s\n", arguments[1])
		return nil
	default:
		return fmt.Errorf("unknown peer trust command %q", arguments[0])
	}
}

func runPeerVerify(apiClient *client.Client, arguments []string, stdout io.Writer) error {
	if len(arguments) != 1 || !peerproto.ValidIdentityFingerprint(arguments[0]) {
		return fmt.Errorf("usage: %s peer verify <fingerprint>", apiClient.Brand().Name)
	}
	trust, err := peerclient.LoadTrust(apiClient)
	if err != nil {
		return fmt.Errorf("loading trust store: %w", err)
	}
	if trust.Known(arguments[0]) {
		_, _ = fmt.Fprintln(stdout, "trusted")
	} else {
		_, _ = fmt.Fprintln(stdout, "unknown")
	}
	return nil
}

func writeRoomCode(path, code string) error {
	return writePrivate(path, []byte(code+"\n"))
}

func readRoomCode(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("room code file must be 0600")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	code := strings.TrimSpace(string(content))
	if code == "" {
		return "", fmt.Errorf("room code file is empty")
	}
	return code, nil
}

func validPeerCode(code string, v2 bool) bool {
	if v2 {
		return peerproto.ValidCode(code)
	}
	return peerproto.ValidCodeV3(code)
}

func envList(name string) []string {
	value := os.Getenv(name)
	if value == "" {
		return nil
	}
	return splitList(value)
}

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
