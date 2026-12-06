//go:build unix

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
)

// Command is a control command.
type Command string

// Control command values, using lowercase wire values.
const (
	CommandStatus Command = "status"
	CommandReload Command = "reload"
	CommandStop   Command = "stop"
)

// Request is a control request.
type Request struct {
	Command Command `json:"command"`
}

// Response is a control response.
type Response struct {
	OK     bool          `json:"ok"`
	Status *DaemonStatus `json:"status,omitempty"`
	Error  string        `json:"error,omitempty"`
}

// Phase identifies a service phase.
type Phase string

// Service phases, using kebab-case wire values.
const (
	PhaseNoTunnel     Phase = "no-tunnel"
	PhaseProvisioning Phase = "provisioning"
	PhaseRunning      Phase = "running"
	PhaseStopped      Phase = "stopped"
)

// DaemonStatus is the status returned by the service daemon.
type DaemonStatus struct {
	PID       int           `json:"pid"`
	Version   string        `json:"version"`
	Profile   string        `json:"profile"`
	Phase     Phase         `json:"phase"`
	Tunnel    *TunnelStatus `json:"tunnel,omitempty"`
	LastError string        `json:"last_error,omitempty"`
	StartedAt uint64        `json:"started_at"`
}

// TunnelStatus is a deserializable mirror of client.Status.
type TunnelStatus struct {
	State       string        `json:"state"`
	Hostname    string        `json:"hostname"`
	Routes      client.Routes `json:"routes"`
	Session     *string       `json:"session"`
	Connections int           `json:"connections"`
	LastError   *string       `json:"last_error"`
	ConnectedAt *uint64       `json:"connected_at"`
}

// tunnelStatus converts client.Status to the control socket shape.
func tunnelStatus(status client.Status) *TunnelStatus {
	return &TunnelStatus{
		State:       string(status.State),
		Hostname:    status.Hostname,
		Routes:      status.Routes,
		Session:     status.Session,
		Connections: status.Connections,
		LastError:   status.LastError,
		ConnectedAt: status.ConnectedAt,
	}
}

// Paths holds the control socket and service paths for a profile.
type Paths struct {
	Socket    string
	Lock      string
	Log       string
	LastError string
}

// controlPaths returns the control paths for a profile.
func controlPaths(profile string) Paths {
	runtime := client.RuntimeDir()
	socket := filepath.Join(runtime, profile+".sock")
	if len(socket) > 100 {
		sum := sha256.Sum256([]byte(profile))
		socket = filepath.Join(runtime, "sock-"+hex.EncodeToString(sum[:8])+".sock")
	}
	state := filepath.Join(client.StateDir(), profile)
	return Paths{
		Socket:    socket,
		Lock:      filepath.Join(runtime, profile+".lock"),
		Log:       filepath.Join(state, "daemon.log"),
		LastError: filepath.Join(state, "last-error.json"),
	}
}

// runtimeDir creates and validates the runtime directory: mode 0700 and owned by the current user.
func runtimeDir() (string, error) {
	dir := client.RuntimeDir()
	if parent := filepath.Dir(dir); parent != "" {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return "", fmt.Errorf("creating %s: %w", parent, err)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("creating %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("creating %s: %w", dir, err)
	}
	if err := checkRuntimeDir(dir, os.Getuid()); err != nil {
		return "", err
	}
	return dir, nil
}

// checkRuntimeDir rejects non-directories, directories owned by another user, and directories accessible by others.
func checkRuntimeDir(dir string, uid int) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("inspecting %s: %w", dir, err)
	}
	insecure := ""
	switch {
	case !info.IsDir():
		insecure = "is not a directory"
	case info.Sys().(*syscall.Stat_t).Uid != uint32(uid):
		insecure = "is owned by another user"
	case info.Mode().Perm()&0o077 != 0:
		insecure = "is accessible to other users"
	default:
		return nil
	}
	return fmt.Errorf("refusing to use %s for the control socket: it %s; remove it or set XDG_RUNTIME_DIR", dir, insecure)
}

// request sends one JSON request line and reads one JSON response line with a 3-second timeout.
func request(profile string, command Command) (Response, error) {
	if _, err := runtimeDir(); err != nil {
		return Response{}, err
	}
	socket := controlPaths(profile).Socket
	connection, err := net.DialTimeout("unix", socket, requestTimeout)
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = connection.Close() }()
	_ = connection.SetDeadline(time.Now().Add(requestTimeout))
	body, err := json.Marshal(Request{Command: command})
	if err != nil {
		return Response{}, err
	}
	if _, err := connection.Write(append(body, '\n')); err != nil {
		return Response{}, err
	}
	var response Response
	if err := json.NewDecoder(io.LimitReader(connection, 1<<20)).Decode(&response); err != nil {
		return Response{}, err
	}
	if !response.OK {
		if response.Error == "" {
			return Response{}, errors.New("request failed")
		}
		return Response{}, errors.New(response.Error)
	}
	return response, nil
}

// daemonStatus returns the daemon status, or nil when the service is not running.
func daemonStatus(profile string) *DaemonStatus {
	response, err := request(profile, CommandStatus)
	if err != nil {
		return nil
	}
	return response.Status
}
