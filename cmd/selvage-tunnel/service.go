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

// requestTimeout 对齐上游 `REQUEST_TIMEOUT`。
const requestTimeout = 3 * time.Second

// ensureRunning 对齐上游 `service::ensure_running`：已在运行返回 false。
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
	command.Env = append(os.Environ(), brand.EnvPrefix+"_DAEMON=1")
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

// openServiceLog 对齐上游 `service::open_log`：state 目录 0700、log 0600。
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

// waitUntilRunning 对齐上游 `service::wait_until_running`。
func waitUntilRunning(profile string) error {
	for attempt := 0; attempt < 50; attempt++ {
		time.Sleep(100 * time.Millisecond)
		if daemonStatus(profile) != nil {
			return nil
		}
	}
	return fmt.Errorf("background service did not start; see %s", controlPaths(profile).Log)
}

// upService 对齐上游 `service::up`：注册并启动，或直接后台启动。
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

// downService 对齐上游 `service::down`：注销并停止。
func downService(profile string, brand protocol.Brand) (bool, error) {
	_, registered, err := uninstallService(profile, brand)
	if err != nil {
		return registered, err
	}
	stopped, err := stopService(profile, brand)
	return registered || stopped, err
}

// reloadIfRunning 对齐上游 `service::reload_if_running`。
func reloadIfRunning(profile string, brand protocol.Brand) error {
	if daemonStatus(profile) == nil {
		return nil
	}
	_, err := request(profile, CommandReload)
	return err
}

// stopService 对齐上游 `service::stop`：返回是否曾运行。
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

// installService 对齐上游 `service::install`：当前可执行文件 + 全局参数 + serve。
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

// uninstallService 对齐上游 `service::uninstall`。
func uninstallService(profile string, brand protocol.Brand) (string, bool, error) {
	return platformUninstall(profile, brand)
}

// runQuiet 对齐上游 `service::run`：静默执行，失败时带 stderr。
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

// platformSupported 报告当前是否有可用的服务管理器。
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

// systemdUnitPath 对齐上游 `unit_path`。
func systemdUnitPath(profile string, brand protocol.Brand) string {
	config := os.Getenv("XDG_CONFIG_HOME")
	if config == "" {
		config = filepath.Join(os.Getenv("HOME"), ".config")
	}
	return filepath.Join(config, "systemd", "user", brand.ServicePrefix+"-"+profile+".service")
}

// installSystemd 对齐上游 `platform::install`（Linux）。
func installSystemd(profile string, arguments []string, brand protocol.Brand) (string, error) {
	path := systemdUnitPath(profile, brand)
	log := controlPaths(profile).Log
	if _, err := openServiceLog(log); err != nil {
		return "", err
	}
	quoted := make([]string, 0, len(arguments))
	for _, argument := range arguments {
		quoted = append(quoted, systemdQuote(argument))
	}
	unit := fmt.Sprintf(`[Unit]
Description=%s (%s)
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=%s
Restart=on-failure
RestartSec=5
UMask=0077
StandardOutput=append:%s
StandardError=append:%s

[Install]
WantedBy=default.target
`, brand.DisplayName, profile, strings.Join(quoted, " "), log, log)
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

// uninstallSystemd 对齐上游 `platform::uninstall`（Linux）。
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

// systemdQuote 对齐上游 `quote`：安全字符原样，否则双引号 + 转义。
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
	return `"` + escaped + `"`
}

// safeServiceArgumentChar 报告字符是否可原样放进 systemd ExecStart。
func safeServiceArgumentChar(char rune) bool {
	return (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
		(char >= '0' && char <= '9') || strings.ContainsRune("/-_.:", char)
}

// launchdPlistPath 对齐上游 `plist_path`。
func launchdPlistPath(profile string, brand protocol.Brand) string {
	return filepath.Join(os.Getenv("HOME"), "Library", "LaunchAgents", brand.LaunchdLabel+"."+profile+".plist")
}

// launchdDomain 对齐上游 `domain()`。
func launchdDomain() string { return "gui/" + currentUserID() }

// currentUserID 返回当前 uid 的十进制字符串。
func currentUserID() string { return fmt.Sprint(os.Getuid()) }

// installLaunchd 对齐上游 `platform::install`（macOS）。
func installLaunchd(profile string, arguments []string, brand protocol.Brand) (string, error) {
	path := launchdPlistPath(profile, brand)
	log := controlPaths(profile).Log
	if _, err := openServiceLog(log); err != nil {
		return "", err
	}
	var items strings.Builder
	for _, argument := range arguments {
		fmt.Fprintf(&items, "    <string>%s</string>\n", xmlEscape(argument))
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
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
    <key>%s_DAEMON</key>
    <string>1</string>
  </dict>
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
`, brand.LaunchdLabel, profile, brand.EnvPrefix, items.String(), xmlEscape(log), xmlEscape(log))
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

// uninstallLaunchd 对齐上游 `platform::uninstall`（macOS）。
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

// xmlEscape 对齐上游 `escape`。
func xmlEscape(value string) string {
	value = strings.ReplaceAll(value, "&", "&amp;")
	value = strings.ReplaceAll(value, "<", "&lt;")
	value = strings.ReplaceAll(value, ">", "&gt;")
	return value
}

// serviceArguments 把全局 client 参数转成服务启动参数。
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

// clientFor 构造带 API/CA 的 client；保留给 CLI 与测试。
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
