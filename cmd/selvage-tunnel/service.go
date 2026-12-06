//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// requestTimeout is the service control request timeout.
const requestTimeout = 3 * time.Second

// ensureRunning starts the service when it is not running and reports whether it started a new process.
func ensureRunning(profile string, arguments []string, brand protocol.Brand) (bool, error) {
	if daemonStatus(profile) != nil {
		return false, nil
	}
	paths := controlPaths(profile)
	log, err := openServiceLog(paths.Log)
	if err != nil {
		return false, err
	}
	executable, err := os.Executable()
	if err != nil {
		_ = log.Close()
		return false, err
	}
	command := exec.Command(executable, append([]string{"--profile", profile}, append(arguments, "serve")...)...)
	environment := append(os.Environ(), brandEnvironment()...)
	command.Env = append(environment, brand.EnvPrefix+"_DAEMON=1")
	command.Stdin = nil
	command.Stdout = log
	command.Stderr = log
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		_ = log.Close()
		return false, fmt.Errorf("starting background service: %w", err)
	}
	_ = log.Close()
	_ = command.Process.Release()
	return true, waitUntilRunning(profile)
}

// openServiceLog opens the service log with the state directory at 0700 and the log at 0600.
func openServiceLog(path string) (*os.File, error) {
	if err := createPrivateDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
	}
	file, err := openPrivateAppend(path)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	return file, nil
}

// waitUntilRunning waits for the service control socket to become available.
func waitUntilRunning(profile string) error {
	for attempt := 0; attempt < 50; attempt++ {
		time.Sleep(100 * time.Millisecond)
		if daemonStatus(profile) != nil {
			return nil
		}
	}
	return fmt.Errorf("background service did not start; see %s", controlPaths(profile).Log)
}

// waitUntilConnected waits for the daemon to finish attaching, not just for the
// control socket to exist.
func waitUntilConnected(profile string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last *DaemonStatus
	for {
		last = daemonStatus(profile)
		if last != nil && last.Phase == PhaseRunning && last.Tunnel != nil && last.Tunnel.State == string(client.StateConnected) {
			return nil
		}
		if time.Now().After(deadline) {
			if last == nil {
				return fmt.Errorf("background service did not start; see %s", controlPaths(profile).Log)
			}
			state := "unknown"
			if last.Tunnel != nil {
				state = last.Tunnel.State
			}
			return fmt.Errorf("background service did not attach (phase %s, state %s, last error %q)", last.Phase, state, last.LastError)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// upService installs and starts the service, or starts it in the background when the platform has no service manager.
func upService(profile string, arguments []string, brand protocol.Brand) error {
	if _, err := runtimeDir(); err != nil {
		return err
	}
	if !platformSupported() {
		started, err := ensureRunning(profile, arguments, brand)
		if err != nil {
			return err
		}
		if !started {
			_, err = request(profile, CommandReload)
		}
		return err
	}
	if platformInstalled(profile, brand) && daemonStatus(profile) != nil {
		_, err := request(profile, CommandReload)
		return err
	}
	if _, err := stopService(profile, brand); err != nil {
		return err
	}
	if _, err := installService(profile, arguments, brand); err != nil {
		return err
	}
	return waitUntilRunning(profile)
}

// downService uninstalls and stops the service.
func downService(profile string, brand protocol.Brand) (bool, error) {
	_, registered, err := uninstallService(profile, brand)
	if err != nil {
		return registered, err
	}
	stopped, err := stopService(profile, brand)
	return registered || stopped, err
}

// reloadIfRunning reloads the service when it is running.
func reloadIfRunning(profile string, brand protocol.Brand) error {
	if daemonStatus(profile) == nil {
		return nil
	}
	_, err := request(profile, CommandReload)
	return err
}

// stopService stops the service and reports whether it was running.
func stopService(profile string, brand protocol.Brand) (bool, error) {
	if daemonStatus(profile) == nil {
		return false, nil
	}
	if _, err := request(profile, CommandStop); err != nil {
		return false, err
	}
	for attempt := 0; attempt < 150; attempt++ {
		if daemonStatus(profile) == nil {
			return true, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false, errors.New("background service did not stop")
}

// installService installs the service with the current executable, global arguments, and the serve command.
func installService(profile string, arguments []string, brand protocol.Brand) (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	full := []string{executable, "--profile", profile}
	full = append(full, arguments...)
	full = append(full, "serve")
	return platformInstall(profile, full, brand)
}

// uninstallService removes the installed service.
func uninstallService(profile string, brand protocol.Brand) (string, bool, error) {
	return platformUninstall(profile, brand)
}

// runQuiet runs a command quietly and includes stderr in the error.
func runQuiet(program string, arguments ...string) error {
	command := exec.Command(program, arguments...)
	command.Stdin = nil
	_, err := command.Output()
	if err == nil {
		return nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return fmt.Errorf("%s %s failed: %s", program, strings.Join(arguments, " "), strings.TrimSpace(string(exit.Stderr)))
	}
	return fmt.Errorf("running %s: %w", program, err)
}

// platformSupported reports whether a service manager is available.
func platformSupported() bool {
	switch runtime.GOOS {
	case "linux":
		return exec.Command("systemctl", "--user", "show-environment").Run() == nil
	case "darwin":
		return exec.Command("launchctl", "print", "gui/"+currentUserID()).Run() == nil
	default:
		return false
	}
}

func platformInstalled(profile string, brand protocol.Brand) bool {
	switch runtime.GOOS {
	case "linux":
		_, err := os.Stat(systemdUnitPath(profile, brand))
		return err == nil
	case "darwin":
		_, err := os.Stat(launchdPlistPath(profile, brand))
		return err == nil
	default:
		return false
	}
}

func platformInstall(profile string, arguments []string, brand protocol.Brand) (string, error) {
	switch runtime.GOOS {
	case "linux":
		return installSystemd(profile, arguments, brand)
	case "darwin":
		return installLaunchd(profile, arguments, brand)
	default:
		return "", errors.New("starting at login is supported on Linux (systemd) and macOS (launchd)")
	}
}

func platformUninstall(profile string, brand protocol.Brand) (string, bool, error) {
	switch runtime.GOOS {
	case "linux":
		return uninstallSystemd(profile, brand)
	case "darwin":
		return uninstallLaunchd(profile, brand)
	default:
		return "", false, nil
	}
}

// systemdUnitPath returns the systemd unit path for a profile.
func systemdUnitPath(profile string, brand protocol.Brand) string {
	config := os.Getenv("XDG_CONFIG_HOME")
	if config == "" {
		config = filepath.Join(os.Getenv("HOME"), ".config")
	}
	return filepath.Join(config, "systemd", "user", brand.ServicePrefix+"-"+profile+".service")
}

// installSystemd installs the systemd unit on Linux.
func installSystemd(profile string, arguments []string, brand protocol.Brand) (string, error) {
	path := systemdUnitPath(profile, brand)
	log := controlPaths(profile).Log
	if _, err := openServiceLog(log); err != nil {
		return "", err
	}
	unit := systemdUnit(profile, arguments, brand, log)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
		return "", fmt.Errorf("writing %s: %w", path, err)
	}
	if err := runQuiet("systemctl", "--user", "daemon-reload"); err != nil {
		return "", err
	}
	if err := runQuiet("systemctl", "--user", "enable", "--now", brand.ServicePrefix+"-"+profile+".service"); err != nil {
		return "", err
	}
	return path, nil
}

func systemdUnit(profile string, arguments []string, brand protocol.Brand, log string) string {
	quoted := make([]string, 0, len(arguments))
	for _, argument := range arguments {
		quoted = append(quoted, systemdQuote(argument))
	}
	environment := ""
	for _, entry := range append(brandEnvironment(), brand.EnvPrefix+"_DAEMON=1") {
		environment += "Environment=" + systemdQuote(entry) + "\n"
	}
	return fmt.Sprintf(`[Unit]
Description=%s (%s)
Wants=network-online.target
After=network-online.target

[Service]
%sExecStart=%s
Restart=on-failure
RestartSec=5
UMask=0077
StandardOutput=append:%s
StandardError=append:%s

[Install]
WantedBy=default.target
`, brand.DisplayName, profile, environment, strings.Join(quoted, " "), log, log)
}

// uninstallSystemd removes the systemd unit on Linux.
func uninstallSystemd(profile string, brand protocol.Brand) (string, bool, error) {
	path := systemdUnitPath(profile, brand)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	_ = runQuiet("systemctl", "--user", "disable", "--now", brand.ServicePrefix+"-"+profile+".service")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", true, fmt.Errorf("removing %s: %w", path, err)
	}
	_ = runQuiet("systemctl", "--user", "daemon-reload")
	return path, true, nil
}

// systemdQuote quotes an argument for systemd; safe characters pass through, otherwise it uses double quotes and escapes.
func systemdQuote(argument string) string {
	safe := argument != ""
	for _, char := range argument {
		if !safeServiceArgumentChar(char) {
			safe = false
			break
		}
	}
	if safe {
		return argument
	}
	escaped := strings.ReplaceAll(argument, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	escaped = strings.ReplaceAll(escaped, "%", "%%")
	escaped = strings.ReplaceAll(escaped, "$", "$$")
	return `"` + escaped + `"`
}

// safeServiceArgumentChar reports whether a character can appear unescaped in systemd ExecStart.
func safeServiceArgumentChar(char rune) bool {
	return (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
		(char >= '0' && char <= '9') || strings.ContainsRune("/-_.:", char)
}

// launchdPlistPath returns the launchd plist path for a profile.
func launchdPlistPath(profile string, brand protocol.Brand) string {
	return filepath.Join(os.Getenv("HOME"), "Library", "LaunchAgents", brand.LaunchdLabel+"."+profile+".plist")
}

// launchdDomain returns the launchd domain for the current user.
func launchdDomain() string { return "gui/" + currentUserID() }

// currentUserID returns the current uid as a decimal string.
func currentUserID() string { return fmt.Sprint(os.Getuid()) }

// installLaunchd installs the launchd service on macOS.
func installLaunchd(profile string, arguments []string, brand protocol.Brand) (string, error) {
	path := launchdPlistPath(profile, brand)
	log := controlPaths(profile).Log
	if _, err := openServiceLog(log); err != nil {
		return "", err
	}
	plist := launchdPlist(profile, arguments, brand, log)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(plist), 0o644); err != nil {
		return "", fmt.Errorf("writing %s: %w", path, err)
	}
	_ = runQuiet("launchctl", "bootout", launchdDomain()+"/"+brand.LaunchdLabel+"."+profile)
	if err := runQuiet("launchctl", "bootstrap", launchdDomain(), path); err != nil {
		return "", err
	}
	return path, nil
}

func launchdPlist(profile string, arguments []string, brand protocol.Brand, log string) string {
	var items strings.Builder
	for _, argument := range arguments {
		fmt.Fprintf(&items, "    <string>%s</string>\n", xmlEscape(argument))
	}
	var environment strings.Builder
	for _, entry := range brandEnvironment() {
		key, value, _ := strings.Cut(entry, "=")
		fmt.Fprintf(&environment, "    <key>%s</key>\n    <string>%s</string>\n", xmlEscape(key), xmlEscape(value))
	}
	fmt.Fprintf(&environment, "    <key>%s_DAEMON</key>\n    <string>1</string>\n", xmlEscape(brand.EnvPrefix))
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s.%s</string>
  <key>ProgramArguments</key>
  <array>
%s  </array>
  <key>EnvironmentVariables</key>
  <dict>
%s  </dict>
  <key>Umask</key>
  <integer>63</integer>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, brand.LaunchdLabel, profile, items.String(), environment.String(), xmlEscape(log), xmlEscape(log))
}

// uninstallLaunchd removes the launchd service on macOS.
func uninstallLaunchd(profile string, brand protocol.Brand) (string, bool, error) {
	path := launchdPlistPath(profile, brand)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	_ = runQuiet("launchctl", "bootout", launchdDomain()+"/"+brand.LaunchdLabel+"."+profile)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", true, fmt.Errorf("removing %s: %w", path, err)
	}
	return path, true, nil
}

// xmlEscape escapes XML special characters.
func xmlEscape(value string) string {
	value = strings.ReplaceAll(value, "&", "&amp;")
	value = strings.ReplaceAll(value, "<", "&lt;")
	value = strings.ReplaceAll(value, ">", "&gt;")
	return value
}

// brandEnvironment returns the brand-selection environment explicitly, because
// systemd/launchd do not inherit the user's shell environment. BRAND_FILE is
// made absolute so the service works from any working directory.
func brandEnvironment() []string {
	var environment []string
	if profile := os.Getenv("BRAND_PROFILE"); profile != "" {
		environment = append(environment, "BRAND_PROFILE="+profile)
	}
	if file := os.Getenv("BRAND_FILE"); file != "" {
		if absolute, err := filepath.Abs(file); err == nil {
			file = absolute
		}
		environment = append(environment, "BRAND_FILE="+file)
	}
	return environment
}

// serviceArguments converts global client arguments to service startup arguments.
func serviceArguments(api, caCert string) []string {
	var arguments []string
	if api != "" {
		arguments = append(arguments, "--api", api)
	}
	if caCert != "" {
		arguments = append(arguments, "--ca-cert", caCert)
	}
	return arguments
}

// clientFor builds a client with the API and CA settings for the CLI and tests.
func clientFor(brand protocol.Brand, api, caCert string) (*client.Client, error) {
	options := client.ClientOptions{CACert: caCert, Brand: &brand}
	if api != "" {
		parsed, err := parseURL(api)
		if err != nil {
			return nil, err
		}
		options.API = parsed
	}
	return client.NewClient(options), nil
}
