//go:build unix

package main

import (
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

// Command 对齐上游 `enum Command`。
type Command string

// 控制命令取值，与上游 serde lowercase 一致。
const (
	CommandStatus Command = "status"
	CommandReload Command = "reload"
	CommandStop   Command = "stop"
)

// Request 对齐上游 `struct Request`。
type Request struct {
	Command Command `json:"command"`
}

// Response 对齐上游 `struct Response`。
type Response struct {
	OK     bool          `json:"ok"`
	Status *DaemonStatus `json:"status,omitempty"`
	Error  string        `json:"error,omitempty"`
}

// Phase 对齐上游 `enum Phase`。
type Phase string

// 服务阶段，与上游 serde kebab-case 一致。
const (
	PhaseNoTunnel     Phase = "no-tunnel"
	PhaseProvisioning Phase = "provisioning"
	PhaseRunning      Phase = "running"
	PhaseStopped      Phase = "stopped"
)

// DaemonStatus 对齐上游 `struct DaemonStatus`。
type DaemonStatus struct {
	PID       int           `json:"pid"`
	Version   string        `json:"version"`
	Profile   string        `json:"profile"`
	Phase     Phase         `json:"phase"`
	Tunnel    *TunnelStatus `json:"tunnel,omitempty"`
	LastError string        `json:"last_error,omitempty"`
	StartedAt uint64        `json:"started_at"`
}

// TunnelStatus 对齐上游 `struct TunnelStatus`（可反序列化的 Status 镜像）。
type TunnelStatus struct {
	State       string        `json:"state"`
	Hostname    string        `json:"hostname"`
	Routes      client.Routes `json:"routes"`
	Session     *string       `json:"session"`
	Connections int           `json:"connections"`
	LastError   *string       `json:"last_error"`
	ConnectedAt *uint64       `json:"connected_at"`
}

// tunnelStatus 把 client.Status 转成控制 socket 的形状。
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

// Paths 对齐上游 `struct Paths`。
type Paths struct {
	Socket    string
	Lock      string
	Log       string
	LastError string
}

// controlPaths 对齐上游 `control::paths`。
func controlPaths(profile string) Paths {
	runtime := client.RuntimeDir()
	state := filepath.Join(client.StateDir(), profile)
	return Paths{
		Socket:    filepath.Join(runtime, profile+".sock"),
		Lock:      filepath.Join(runtime, profile+".lock"),
		Log:       filepath.Join(state, "daemon.log"),
		LastError: filepath.Join(state, "last-error.json"),
	}
}

// runtimeDir 对齐上游 `control::runtime_dir`：创建并校验 0700 且属于当前用户。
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

// checkRuntimeDir 对齐上游 `check_runtime_dir`：拒绝非目录、他人所有、他人可访问。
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

// request 对齐上游 `service::request`：一行 JSON 请求 + 一行 JSON 响应，3 秒超时。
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

// daemonStatus 对齐上游 `service::status`：未运行时返回 nil。
func daemonStatus(profile string) *DaemonStatus {
	response, err := request(profile, CommandStatus)
	if err != nil {
		return nil
	}
	return response.Status
}
