// Package cluster implements the multi-machine view: visitors land on the nearest machine;
// if that machine has no bridge for the route, it forwards the connection over the private
// network to the machine that holds it (a header line + ClientHello + a bidirectional copy).
// Cross-machine route conflicts are resolved by asking the holder (a small HTTP API on the
// same internal listener), and deletes / creates / certificate changes are broadcast as mesh events.
//
// The internal listener binds only the private network, and every connection proves knowledge
// of the shared secret instead of sending it (peer_auth): mesh links use a challenge-response, forwarding and control requests use HMACs over fields, timestamps, and nonces, and each nonce is accepted once within its freshness window.
package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/limits"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/mesh"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
	inet "github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/peer_auth"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/relay"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

const (
	// Unauthenticated is the limit on internal connections that have not yet proved the secret:
	// each such connection holds at most one header line, which bounds what anyone on the private network can make a machine hold.
	Unauthenticated = 256
	// MaxHeader is the maximum length of the first line of an internal connection.
	MaxHeader = 1024
)

// Duration constants; each value is fixed.
const (
	// ConnectTimeout is the limit for connecting to the holder machine.
	ConnectTimeout = 3 * time.Second
	// AckTimeout is the limit for receiving the forwarding acknowledgement:
	// the receiver may need to load the tunnel from the database first.
	AckTimeout = 10 * time.Second
	// ControlTimeout is both the connection and total limit for control requests.
	ControlTimeout = 3 * time.Second
	// headerTimeout is the limit for reading the first line of an internal connection.
	headerTimeout = 10 * time.Second
	// controlConnTimeout is the total limit for a control connection.
	controlConnTimeout = 60 * time.Second
	// reconcileDelay is how long to wait after a link comes up before checking for deletions.
	reconcileDelay = 500 * time.Millisecond
)

var (
	// Log records a log line; level is `debug` / `info` / `warn`.
	Log func(level string, message string, fields map[string]any)
)

// notices is the mesh notification stream.
type notices interface {
	Recv() (mesh.Notice, bool)
}

// Cluster is one machine's view of the cluster.
type Cluster struct {
	// MachineID is this machine's name in the mesh.
	MachineID string
	// Region is the region this machine belongs to.
	Region string
	// Mesh is the shared location table and event stream.
	Mesh *mesh.Mesh
	// Stats is the forwarding counters.
	Stats *api.Stats

	protocol        protocol.Protocol
	secret          *peer_auth.Secret
	nonces          *peer_auth.Nonces
	clock           clock.Clock
	http            *http.Client
	noticesMu       sync.Mutex
	noticeStream    notices
	reconcileQueued atomic.Bool
}

// HeldRoutes is the control-plane response body.
type HeldRoutes struct {
	Routes []string `json:"routes"`
}

// New validates the token, builds an HTTP client, creates the mesh, and keeps the notification stream open.
func New(
	machineID string,
	region string,
	token string,
	clk clock.Clock,
	stats *api.Stats,
	config mesh.Config,
	protocolConfig protocol.Protocol,
) (*Cluster, error) {
	if token == "" || strings.IndexFunc(token, unicode.IsSpace) >= 0 {
		return nil, errors.New("INTERNAL_TOKEN must be set (without whitespace) with INTERNAL_LISTEN")
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&stdnet.Dialer{Timeout: ControlTimeout}).DialContext,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       20 * time.Second,
		TLSHandshakeTimeout:   ControlTimeout,
		ResponseHeaderTimeout: ControlTimeout,
	}
	client := &http.Client{Transport: transport, Timeout: ControlTimeout}
	shared, stream := mesh.New(machineID, region, token, clk, config)
	return &Cluster{
		MachineID:    machineID,
		Region:       region,
		Mesh:         shared,
		Stats:        stats,
		protocol:     protocolConfig,
		secret:       peer_auth.NewSecret(token),
		nonces:       &peer_auth.Nonces{},
		clock:        clk,
		http:         client,
		noticeStream: stream,
	}, nil
}

// SetAddress sets the machine's mesh address.
func (c *Cluster) SetAddress(value string) {
	c.Mesh.SetAddress(value)
}

// Address returns the machine's mesh address.
func (c *Cluster) Address() string {
	return c.Mesh.Address()
}

// checkSender reports whether a signed request from sender arrived from the address where that machine linked:
// requests signed by a machine this one has not linked, or arriving from another address, are rejected.
func (c *Cluster) checkSender(sender string, connection netip.AddrPort) error {
	address, ok := c.Mesh.PeerAddress(sender)
	if !ok {
		return fmt.Errorf("%s is not linked", sender)
	}
	if peer, err := netip.ParseAddrPort(address); err == nil &&
		limits.Canonical(peer.Addr()) == limits.Canonical(connection.Addr()) {
		return nil
	}
	return fmt.Errorf("%s is linked at %s, not %s", sender, address, connection)
}

// sign builds `<sender> <receiver> <timestamp> <nonce> <proof>`; the proof covers the label, these fields, and fields.
// The label separates forwarding from control requests.
func (c *Cluster) sign(label string, receiver string, fields []string) string {
	timestamp := strconv.FormatUint(c.clock.NowMS(), 10)
	nonce := peer_auth.Nonce()
	parts := []string{label, c.MachineID, receiver, timestamp, nonce}
	parts = append(parts, fields...)
	proof := c.secret.Sign(parts...)
	return c.MachineID + " " + receiver + " " + timestamp + " " + nonce + " " + proof
}

// verify checks a value produced by sign: addressed to this machine, fresh, unseen, and with a valid proof.
// parts are sender / receiver / timestamp / nonce / proof.
func (c *Cluster) verify(label string, parts [5]string, fields []string) error {
	sender, receiver, timestamp, nonce, proof := parts[0], parts[1], parts[2], parts[3], parts[4]
	if receiver != c.MachineID {
		return errors.New("signed for another machine")
	}
	now := c.clock.NowMS()
	at, err := strconv.ParseUint(timestamp, 10, 64)
	if err != nil {
		return fmt.Errorf("a signed timestamp: %w", err)
	}
	if !peer_auth.Fresh(at, now) {
		return fmt.Errorf("a stale signature (clock %d, signed %d)", now, at)
	}
	all := []string{label, sender, receiver, timestamp, nonce}
	all = append(all, fields...)
	if !c.secret.Verify(all, proof) {
		return errors.New("a bad signature")
	}
	// Only record the nonce after a valid proof, so others cannot fill the table.
	if !c.nonces.FirstUse(nonce, at, now) {
		return errors.New("a replayed signature")
	}
	return nil
}

// OnlineElsewhere reports whether another machine has a live bridge for this tunnel, for the API state.
func (c *Cluster) OnlineElsewhere(tunnel string) bool {
	return len(c.Mesh.Holders(tunnel, nil)) > 0
}

// Complete reports whether the mesh has links to all peers.
func (c *Cluster) Complete() bool {
	return c.Mesh.Complete()
}

// Publish broadcasts a tunnel event.
func (c *Cluster) Publish(event mesh.Event) {
	c.Mesh.Publish(event)
}

// Attached registers a bridge attached on this machine.
func (c *Cluster) Attached(tunnel string, bridge uint64, routes []string, attachedAt uint64) {
	c.Mesh.Attached(tunnel, bridge, routes, attachedAt)
}

// Detached unregisters a bridge detached from this machine.
func (c *Cluster) Detached(tunnel string, bridge uint64) {
	c.Mesh.Detached(tunnel, bridge)
}

// Forward brings a visitor to the machine holding the route; when nobody holds it, the connection is returned to the caller.
// A true bool means the connection was forwarded off this machine; false means it is returned unchanged.
func (c *Cluster) Forward(
	ctx context.Context,
	accepted relay.Accepted,
	tunnelID string,
	route string,
	timeouts inet.Timeouts,
) (relay.Accepted, bool) {
	var tried *string
	for attempt := 0; attempt < 2; attempt++ {
		location := c.Mesh.Locate(tunnelID, route, tried)
		if location == nil {
			if attempt == 0 {
				metrics.MeshLookup("miss")
			}
			return accepted, false
		}
		if attempt == 0 {
			metrics.MeshLookup("hit")
		}
		internal, opened, err := c.open(ctx, location, &accepted, tunnelID, route)
		switch {
		case err == nil && opened:
			api.Count(&c.Stats.ForwardedOut)
			splice(accepted, internal, timeouts)
			return relay.Accepted{}, true
		case err == nil:
			metrics.ForwardFailure("refused")
			logDebug("the machine no longer holds the route", map[string]any{
				"tunnel":  tunnelID,
				"route":   route,
				"machine": location.MachineID,
			})
		default:
			reason := metrics.ForwardErrorReason(err)
			metrics.ForwardFailure(reason)
			logWarn("forwarding failed", map[string]any{
				"tunnel":      tunnelID,
				"machine":     location.MachineID,
				"address":     location.Address,
				"error":       err.Error(),
				"error_class": reason,
			})
		}
		api.Count(&c.Stats.ForwardFailures)
		machine := location.MachineID
		tried = &machine
	}
	return accepted, false
}

// open connects, sends the header and ClientHello, and waits for one acknowledgement byte; a false second result means refused.
func (c *Cluster) open(
	ctx context.Context,
	location *mesh.Location,
	accepted *relay.Accepted,
	tunnelID string,
	route string,
) (*stdnet.TCPConn, bool, error) {
	dialer := &stdnet.Dialer{Timeout: ConnectTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", location.Address)
	if err != nil {
		if isTimeout(err) {
			return nil, false, errors.New("connecting timed out")
		}
		return nil, false, err
	}
	stream := conn.(*stdnet.TCPConn)
	_ = stream.SetNoDelay(true)
	inet.Keepalive(stream)
	visitor := accepted.Peer.String()
	signed := c.sign(c.protocol.ForwardLabel, location.MachineID, []string{tunnelID, route, visitor})
	split := strings.LastIndex(signed, " ")
	identity := signed[:split]
	proof := signed[split+1:]
	header := make([]byte, 0, 256+len(accepted.Initial))
	header = append(header, c.protocol.ForwardMagic...)
	header = append(header, []byte(identity+" "+tunnelID+" "+route+" "+visitor+" "+proof+"\n")...)
	header = append(header, accepted.Initial...)
	if err := stream.SetWriteDeadline(time.Now().Add(AckTimeout)); err != nil {
		_ = stream.Close()
		return nil, false, err
	}
	if err := writeAll(stream, header); err != nil {
		_ = stream.Close()
		if isTimeout(err) {
			return nil, false, errors.New("sending the header timed out")
		}
		return nil, false, err
	}
	_ = stream.SetWriteDeadline(time.Time{})
	if err := stream.SetReadDeadline(time.Now().Add(AckTimeout)); err != nil {
		_ = stream.Close()
		return nil, false, err
	}
	var answer [1]byte
	read, err := stream.Read(answer[:])
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		_ = stream.Close()
		if isTimeout(err) {
			return nil, false, errors.New("no answer")
		}
		return nil, false, err
	}
	if read == 1 && answer[0] == relay.ForwardAccepted {
		return stream, true, nil
	}
	_ = stream.Close()
	return nil, false, nil
}

// HeldElsewhere reports whether another machine's live bridge holds any of the routes.
// It asks only machines the mesh table says hold one of them and trusts only their answers; a bridge there may already be silent (it is retired when asked).
func (c *Cluster) HeldElsewhere(ctx context.Context, tunnel string, routes []string) (bool, error) {
	for _, location := range c.Mesh.Holders(tunnel, routes) {
		path := "/internal/tunnel/" + tunnel + "/routes"
		url := "http://" + location.Address + path
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			logWarn("could not ask a machine about its routes", map[string]any{
				"tunnel":  tunnel,
				"machine": location.MachineID,
				"error":   err.Error(),
			})
			continue
		}
		request.Header.Set(c.protocol.ControlAuthHeader, c.sign(c.protocol.ControlLabel, location.MachineID, []string{"GET", path}))
		response, err := c.http.Do(request)
		if err != nil {
			logWarn("could not ask a machine about its routes", map[string]any{
				"tunnel":  tunnel,
				"machine": location.MachineID,
				"error":   err.Error(),
			})
			continue
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			_ = response.Body.Close()
			logWarn("could not ask a machine about its routes", map[string]any{
				"tunnel":  tunnel,
				"machine": location.MachineID,
				"error":   "status " + strconv.Itoa(response.StatusCode),
			})
			continue
		}
		var held HeldRoutes
		decodeErr := json.NewDecoder(response.Body).Decode(&held)
		_ = response.Body.Close()
		if decodeErr != nil {
			logWarn("could not ask a machine about its routes", map[string]any{
				"tunnel":  tunnel,
				"machine": location.MachineID,
				"error":   decodeErr.Error(),
			})
			continue
		}
		for _, route := range held.Routes {
			for _, wanted := range routes {
				if route == wanted {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// View returns the mesh view of each machine for `/api/admin/stats`.
func (c *Cluster) View() map[string]any {
	return c.Mesh.View()
}

// Start begins discovering and connecting peers and handling what they broadcast.
// The returned tasks each block until done; the caller starts them in goroutines and waits.
func (c *Cluster) Start(svc *service.Service) []func() {
	logInfo("joining the mesh", map[string]any{
		"machine": c.MachineID,
		"region":  c.Region,
		"address": c.Address(),
		"epoch":   c.Mesh.Epoch,
	})
	tasks := []func(){c.Mesh.Run}
	c.noticesMu.Lock()
	stream := c.noticeStream
	c.noticeStream = nil
	c.noticesMu.Unlock()
	if stream != nil {
		tasks = append(tasks, func() { runNotices(svc, c, stream) })
	}
	return tasks
}

// Shutdown tells every peer to stop forwarding visitors before this machine's bridges move.
func (c *Cluster) Shutdown() {
	c.Mesh.Leave()
}

// isTimeout reports whether an error is a timeout.
func isTimeout(err error) bool {
	var netErr stdnet.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// writeAll writes the whole block of bytes.
func writeAll(conn io.Writer, data []byte) error {
	for len(data) > 0 {
		count, err := conn.Write(data)
		if count > 0 {
			data = data[count:]
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// validUTF8 reports whether the header line is valid UTF-8.
func validUTF8(data []byte) bool {
	return utf8.Valid(data)
}

func logDebug(message string, fields map[string]any) {
	if Log != nil {
		Log("debug", message, fields)
	}
}

func logInfo(message string, fields map[string]any) {
	if Log != nil {
		Log("info", message, fields)
	}
}

func logWarn(message string, fields map[string]any) {
	if Log != nil {
		Log("warn", message, fields)
	}
}
