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
		return fmt.Errorf("usage: %s peer host|join <code> [flags] | peer identity|trust|verify", apiClient.Brand().Name)
	}
	switch arguments[0] {
	case "host":
		return runPeer(apiClient, true, "", arguments[1:], stdout, stderr)
	case "join":
		if len(arguments) < 2 {
			return fmt.Errorf("usage: %s peer join <code> [flags]", apiClient.Brand().Name)
		}
		return runPeer(apiClient, false, arguments[1], arguments[2:], stdout, stderr)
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
	flags.Var(&stuns, "stun", "STUN/TURN URL (repeatable; default SELVAGE_P2P_STUN)")
	flags.Var(&transports, "transport", "transport name (repeatable; default ice-quic)")
	relayOnly := flags.Bool("relay-only", false, "force the relay path")
	legacyPairing := flags.Bool("legacy-pairing", false, "use the legacy v1 pairing (not blind against a malicious server)")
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
	if *legacyPairing && *v2Pairing {
		return fmt.Errorf("--legacy-pairing and --v2-pairing are mutually exclusive")
	}
	if *expectedIdentity != "" && (*legacyPairing || *v2Pairing) {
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
	if len(transports) == 0 && !*relayOnly {
		transports = envList(apiClient.Brand().Env("P2P_TRANSPORTS"))
	}
	if len(transports) == 0 && !*relayOnly {
		transports = []string{"ice-quic"}
	}
	selected := []string(transports)
	if *relayOnly {
		selected = []string{}
	}
	if !*legacyPairing && !*v2Pairing {
		if identity, err := peerclient.LoadIdentity(apiClient); err == nil {
			_, _ = fmt.Fprintf(stderr, "identity: %s\n", identity.Fingerprint)
			_, _ = fmt.Fprintf(stderr, "identity qr: %s://peer/%s\n", apiClient.Brand().Name, identity.Fingerprint)
		}
	}
	if creator {
		var generated string
		var err error
		if *legacyPairing || *v2Pairing {
			generated, err = peerclient.NewCode()
		} else {
			generated, err = peerclient.NewCodeV3()
		}
		if err != nil {
			return fmt.Errorf("generating a room code: %w", err)
		}
		code = generated
		_, _ = fmt.Fprintf(stderr, "room code: %s\n", code)
		_, _ = fmt.Fprintln(stderr, "waiting for peer...")
	} else if !validPeerCode(code, *legacyPairing || *v2Pairing) {
		return fmt.Errorf("invalid room code")
	} else {
		_, _ = fmt.Fprintf(stderr, "joining room %s...\n", code)
	}
	config := peerclient.Config{
		Client:           apiClient,
		STUN:             append([]string(nil), stuns...),
		Transports:       selected,
		DirectBudget:     *directTimeout,
		PortMin:          uint16(*portMin),
		PortMax:          uint16(*portMax),
		LegacyPairing:    *legacyPairing,
		V2Pairing:        *v2Pairing,
		ExpectedSAS:      *expectedSAS,
		ExpectedIdentity: *expectedIdentity,
	}
	if config.LegacyPairing {
		_, _ = fmt.Fprintln(stderr, "warning: legacy v1 pairing is not blind against a malicious signaling/relay server")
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

func validPeerCode(code string, legacy bool) bool {
	if legacy {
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
