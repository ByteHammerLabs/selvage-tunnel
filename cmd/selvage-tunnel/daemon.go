//go:build unix

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
)

// reconcileInterval is how often the daemon reconciles routes.
const reconcileInterval = 2 * time.Second

// tunnelHandle is the subset of client.Tunnel the daemon needs. Keeping it
// small lets lifecycle tests use a fake without a live API/bridge.
type tunnelHandle interface {
	Status() client.Status
	Close() error
	SetRoutes(client.Routes) error
}

// runningTunnel tracks a running tunnel.
type runningTunnel struct {
	identity *client.Identity
	tunnel   tunnelHandle
	cancel   context.CancelFunc
}

// serviceDaemon is the background service daemon.
type serviceDaemon struct {
	client        *client.Client
	profile       string
	paths         Paths
	running       *runningTunnel
	provision     context.CancelFunc
	provisionDone chan struct{}
	provErr       chan error
	stopped       bool
	lastError     string
	configMod     *time.Time
	startedAt     uint64
}

// commandRequest carries a control socket command and its response channel.
type commandRequest struct {
	command Command
	reply   chan Response
}

// serveService runs the service daemon for a profile.
func serveService(apiClient *client.Client, profile string) error {
	syscall.Umask(0o077)
	if _, err := runtimeDir(); err != nil {
		return err
	}
	paths := controlPaths(profile)

	lock, err := os.OpenFile(paths.Lock, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("opening %s: %w", paths.Lock, err)
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return fmt.Errorf("the background service is already running for profile '%s'", profile)
		}
		return fmt.Errorf("locking service: %w", err)
	}

	_ = os.Remove(paths.Socket)
	listener, err := net.Listen("unix", paths.Socket)
	if err != nil {
		return fmt.Errorf("binding %s: %w", paths.Socket, err)
	}
	defer func() { _ = listener.Close() }()
	if err := os.Chmod(paths.Socket, 0o600); err != nil {
		return err
	}

	commands := make(chan commandRequest, 16)
	go acceptLoop(listener, commands)

	daemon := &serviceDaemon{
		client:    apiClient,
		profile:   profile,
		paths:     paths,
		provErr:   make(chan error, 1),
		startedAt: nowMS(),
	}
	slog.Info("service started", "profile", profile, "pid", os.Getpid())
	daemon.reconcile()

	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(signals)
	ticker := time.NewTicker(reconcileInterval)
	defer ticker.Stop()

	for {
		select {
		case incoming := <-commands:
			switch incoming.command {
			case CommandStatus:
				incoming.reply <- Response{OK: true, Status: daemon.status()}
			case CommandReload:
				daemon.stopped = false
				daemon.reconcile()
				incoming.reply <- Response{OK: true, Status: daemon.status()}
			case CommandStop:
				incoming.reply <- Response{OK: true}
				daemon.shutdown()
				return nil
			default:
				incoming.reply <- Response{OK: false, Error: "invalid request"}
			}
		case signalValue := <-signals:
			if signalValue == syscall.SIGHUP {
				daemon.reconcile()
				continue
			}
			daemon.shutdown()
			return nil
		case <-ticker.C:
			daemon.check()
		}
	}
}

// shutdown stops running tunnels and provisioning and removes the socket.
func (d *serviceDaemon) shutdown() {
	slog.Info("service stopping")
	if d.running != nil {
		d.running.cancel()
		_ = d.running.tunnel.Close()
		d.running = nil
	}
	if d.provision != nil {
		d.provision()
		d.provision = nil
	}
	_ = os.Remove(d.paths.Socket)
}

// status returns the daemon status snapshot.
func (d *serviceDaemon) status() *DaemonStatus {
	phase := PhaseNoTunnel
	switch {
	case d.running != nil && d.running.tunnel.Status().State == client.StateStopped:
		phase = PhaseStopped
	case d.running != nil:
		phase = PhaseRunning
	case d.provision != nil:
		phase = PhaseProvisioning
	case d.stopped:
		phase = PhaseStopped
	}
	var tunnel *TunnelStatus
	if d.running != nil {
		tunnel = tunnelStatus(d.running.tunnel.Status())
	}
	return &DaemonStatus{
		PID:       os.Getpid(),
		Version:   client.Version,
		Profile:   d.profile,
		Phase:     phase,
		Tunnel:    tunnel,
		LastError: d.lastError,
		StartedAt: d.startedAt,
	}
}

// check polls provisioning results and reconciles the tunnel and configuration state.
func (d *serviceDaemon) check() {
	select {
	case err := <-d.provErr:
		if err != nil {
			d.recordError(err.Error())
		}
	default:
	}
	if d.provision != nil && d.provisionDone != nil {
		select {
		case <-d.provisionDone:
			d.provision = nil
			d.provisionDone = nil
			d.reconcile()
		default:
		}
	}
	if d.running != nil && d.running.tunnel.Status().State == client.StateStopped {
		running := d.running
		d.running = nil
		running.cancel()
		_ = running.tunnel.Close()
		d.stopped = true
		message := "tunnel stopped"
		if running.tunnel.Status().LastError != nil {
			message = *running.tunnel.Status().LastError
		}
		d.recordError(message)
		return
	}
	if !d.stopped {
		modified := configModified(d.profile)
		if !sameTime(modified, d.configMod) {
			slog.Info("config changed")
			d.reconcile()
		}
	}
}

// reconcile reconciles configured routes with the running tunnel.
func (d *serviceDaemon) reconcile() {
	if err := d.tryReconcile(); err != nil {
		d.recordError(err.Error())
	}
}

// tryReconcile starts provisioning or a tunnel when needed, or updates the routes of the running tunnel.
func (d *serviceDaemon) tryReconcile() error {
	d.configMod = configModified(d.profile)
	identity, err := d.client.Get(d.profile)
	if err != nil {
		return err
	}
	if identity == nil {
		if d.running != nil {
			d.running.cancel()
			_ = d.running.tunnel.Close()
			d.running = nil
		}
		pending, err := d.client.Pending(d.profile)
		if err != nil {
			return err
		}
		if d.provision == nil && pending != nil {
			d.startProvisioning()
		}
		return nil
	}
	config, err := loadConfig(d.profile)
	if err != nil {
		return err
	}
	if d.running != nil && d.running.identity.ID == identity.ID && d.running.identity.Token == identity.Token {
		return d.running.tunnel.SetRoutes(config.Routes)
	}
	if d.running != nil {
		d.running.cancel()
		_ = d.running.tunnel.Close()
		d.running = nil
	}
	slog.Info("starting tunnel", "hostname", identity.Hostname, "routes", len(config.Routes))
	tunnel, err := d.client.Connect(d.profile, config.Routes)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	go logEvents(ctx, tunnel)
	d.stopped = false
	d.running = &runningTunnel{identity: identity, tunnel: tunnel, cancel: cancel}
	return nil
}

// logEvents logs tunnel events until the context is canceled.
func logEvents(ctx context.Context, tunnel *client.Tunnel) {
	events := tunnel.Subscribe()
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-events:
			if !ok {
				return
			}
			encoded, err := json.Marshal(event)
			if err != nil {
				continue
			}
			slog.Info("tunnel event", "event", string(encoded))
		}
	}
}

// startProvisioning starts provisioning for a missing identity.
func (d *serviceDaemon) startProvisioning() {
	slog.Info("resuming pending certificate verification")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	d.provision = cancel
	d.provisionDone = done
	go func() {
		defer close(done)
		_, err := d.client.Resume(ctx, d.profile, nil)
		if err != nil {
			slog.Warn("provisioning failed", "error", err)
			select {
			case d.provErr <- err:
			default:
			}
			return
		}
		slog.Info("certificate ready")
		select {
		case d.provErr <- nil:
		default:
		}
	}()
}

// recordError records a daemon error.
func (d *serviceDaemon) recordError(message string) {
	slog.Error(message)
	record := struct {
		Time    uint64 `json:"time"`
		Message string `json:"message"`
	}{Time: nowMS(), Message: message}
	encoded, err := json.Marshal(record)
	if err == nil {
		if err := createPrivateDir(filepath.Dir(d.paths.LastError)); err == nil {
			_ = writePrivate(d.paths.LastError, append(encoded, '\n'))
		}
	}
	d.lastError = message
}

// acceptLoop accepts control socket connections.
func acceptLoop(listener net.Listener, commands chan commandRequest) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go handleConnection(connection, commands)
	}
}

// handleConnection handles one control connection with one request line and one response line.
func handleConnection(connection net.Conn, commands chan commandRequest) {
	defer func() { _ = connection.Close() }()
	reader := bufio.NewReader(io.LimitReader(connection, 4096))
	line, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	var request Request
	var response Response
	if err := json.Unmarshal([]byte(line), &request); err != nil {
		response = Response{OK: false, Error: fmt.Sprintf("invalid request: %v", err)}
	} else {
		reply := make(chan Response, 1)
		commands <- commandRequest{command: request.Command, reply: reply}
		response = <-reply
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		return
	}
	_, _ = connection.Write(append(encoded, '\n'))
}

// nowMS returns the current Unix time in milliseconds.
func nowMS() uint64 { return uint64(time.Now().UnixMilli()) }

// sameTime compares two nullable times.
func sameTime(left, right *time.Time) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.Equal(*right)
}
