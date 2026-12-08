package cluster

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/mesh"
	stdnet "github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/peer_auth"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/relay"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

const testToken = "test-internal-token"

// testCluster builds a machine with no peers.
func testCluster(t *testing.T, machineID string, clk clock.Clock) *Cluster {
	t.Helper()
	cluster, err := New(machineID, "r1", testToken, clk, &api.Stats{}, mesh.DefaultConfig(), protocol.DefaultBrand().Protocol)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return cluster
}

func TestNewRejectsBadTokens(t *testing.T) {
	clk := clock.NewSystem()
	for _, token := range []string{"", "a b", "a\tb", "a\nb"} {
		if _, err := New("m1", "r1", token, clk, &api.Stats{}, mesh.DefaultConfig(), protocol.DefaultBrand().Protocol); err == nil {
			t.Fatalf("New(%q) accepted a bad token", token)
		}
	}
}

func TestVerifyAcceptsOwnSignatureAndRefusesReplay(t *testing.T) {
	clk := clock.NewSystem()
	cluster := testCluster(t, "m1", clk)
	fields := []string{"t1", "route", "10.0.0.1:1234"}
	signed := cluster.sign(protocol.DefaultBrand().Protocol.ForwardLabel, "m1", fields)
	parts := signedParts(t, signed)
	if err := cluster.verify(protocol.DefaultBrand().Protocol.ForwardLabel, parts, fields); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := cluster.verify(protocol.DefaultBrand().Protocol.ForwardLabel, parts, fields); err == nil {
		t.Fatal("verify accepted a replayed signature")
	}
}

func TestVerifyRefusesSignatureForAnotherMachine(t *testing.T) {
	cluster := testCluster(t, "m1", clock.NewSystem())
	fields := []string{"t1", "route", "10.0.0.1:1234"}
	parts := signedParts(t, cluster.sign(protocol.DefaultBrand().Protocol.ForwardLabel, "m2", fields))
	if err := cluster.verify(protocol.DefaultBrand().Protocol.ForwardLabel, parts, fields); err == nil {
		t.Fatal("verify accepted a signature for another machine")
	}
}

func TestVerifyRefusesTamperedAndStale(t *testing.T) {
	clk, now := clock.NewManual(1_000_000)
	cluster := testCluster(t, "m1", clk)
	fields := []string{"t1", "route", "10.0.0.1:1234"}
	parts := signedParts(t, cluster.sign(protocol.DefaultBrand().Protocol.ForwardLabel, "m1", fields))
	if err := cluster.verify(protocol.DefaultBrand().Protocol.ForwardLabel, parts, []string{"t2", "route", "10.0.0.1:1234"}); err == nil {
		t.Fatal("verify accepted a signature over other fields")
	}
	parts = signedParts(t, cluster.sign(protocol.DefaultBrand().Protocol.ForwardLabel, "m1", fields))
	now.Add(peer_auth.MaxSkewMS + 1)
	if err := cluster.verify(protocol.DefaultBrand().Protocol.ForwardLabel, parts, fields); err == nil {
		t.Fatal("verify accepted a stale signature")
	}
}

// signedParts splits sign's output into the five parts verify needs.
func signedParts(t *testing.T, signed string) [5]string {
	t.Helper()
	fields := strings.Split(signed, " ")
	if len(fields) != 5 {
		t.Fatalf("sign produced %d fields: %q", len(fields), signed)
	}
	return [5]string{fields[0], fields[1], fields[2], fields[3], fields[4]}
}

func TestCheckSenderRefusesUnlinkedPeer(t *testing.T) {
	cluster := testCluster(t, "m1", clock.NewSystem())
	err := cluster.checkSender("m2", netip.MustParseAddrPort("10.0.0.2:443"))
	if err == nil {
		t.Fatal("checkSender accepted a machine with no link")
	}
	if !strings.Contains(err.Error(), "is not linked") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReadHeader(t *testing.T) {
	stream, client := tcpPair(t)
	defer func() { _ = stream.Close() }()
	defer func() { _ = client.Close() }()
	if _, err := client.Write([]byte(protocol.DefaultBrand().Protocol.ForwardMagic + "a b c d e f g h\nrest")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buffer := make([]byte, 0, MaxHeader)
	end, err := readHeader(stream, &buffer)
	if err != nil {
		t.Fatalf("readHeader: %v", err)
	}
	if end != len(protocol.DefaultBrand().Protocol.ForwardMagic)+15 {
		t.Fatalf("readHeader returned %d, want %d", end, len(protocol.DefaultBrand().Protocol.ForwardMagic)+15)
	}
}

func TestReadHeaderRefusesOversized(t *testing.T) {
	stream, client := tcpPair(t)
	defer func() { _ = stream.Close() }()
	defer func() { _ = client.Close() }()
	if _, err := client.Write([]byte(strings.Repeat("x", MaxHeader+8))); err != nil {
		t.Fatalf("write: %v", err)
	}
	buffer := make([]byte, 0, MaxHeader)
	if _, err := readHeader(stream, &buffer); err == nil {
		t.Fatal("readHeader accepted a header over MaxHeader")
	}
}

func TestInternalConnectionReleasesPermitOnMeshReject(t *testing.T) {
	cluster := testCluster(t, "m1", clock.NewSystem())
	stream, client := tcpPair(t)
	defer func() { _ = stream.Close() }()
	defer func() { _ = client.Close() }()
	if _, err := client.Write([]byte(cluster.Mesh.Magic() + "bad\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	released := 0
	err := cluster.internalConnection(stream, netip.MustParseAddrPort("127.0.0.1:1"), nil, func() { released++ })
	if err == nil {
		t.Fatal("internalConnection accepted a malformed mesh greeting")
	}
	if released != 1 {
		t.Fatalf("permit released %d times, want 1", released)
	}
}

func TestForwardHeaderErrorClosesStream(t *testing.T) {
	cluster := testCluster(t, "m1", clock.NewSystem())
	stream, client := tcpPair(t)
	defer func() { _ = stream.Close() }()
	defer func() { _ = client.Close() }()
	if _, err := client.Write([]byte(cluster.protocol.ForwardMagic + "bad\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	released := 0
	permit := releaseOnce(func() { released++ })
	err := cluster.internalConnection(stream, netip.MustParseAddrPort("127.0.0.1:1"), nil, permit)
	if err == nil {
		t.Fatal("internalConnection accepted a malformed forward header")
	}
	if released != 1 {
		t.Fatalf("permit released %d times, want 1", released)
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("read deadline: %v", err)
	}
	var buffer [1]byte
	if _, err := client.Read(buffer[:]); err == nil {
		t.Fatal("forward stream stayed open after a malformed header")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatal("forward stream was not closed after a malformed header")
	}
}

// tcpPair creates a connected TCP pair on loopback for header reading (readHeader only accepts *net.TCPConn).
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	dialed := make(chan *net.TCPConn, 1)
	go func() {
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			dialed <- nil
			return
		}
		dialed <- conn.(*net.TCPConn)
	}()
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	client := <-dialed
	if client == nil {
		t.Fatal("dial failed")
	}
	return accepted.(*net.TCPConn), client
}

func TestControlRefusesUnauthenticated(t *testing.T) {
	cluster := testCluster(t, "m1", clock.NewSystem())
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/internal/tunnel/t1/routes", nil)
	cluster.control(recorder, request, netip.MustParseAddrPort("10.0.0.2:443"), nil)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("control returned %d, want 401", recorder.Code)
	}
}

func TestControlRefusesUnlinkedSignature(t *testing.T) {
	cluster := testCluster(t, "m1", clock.NewSystem())
	path := "/internal/tunnel/t1/routes"
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set(protocol.DefaultBrand().Protocol.ControlAuthHeader, cluster.sign(protocol.DefaultBrand().Protocol.ControlLabel, "m1", []string{http.MethodGet, path}))
	cluster.control(recorder, request, netip.MustParseAddrPort("10.0.0.2:443"), nil)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("control returned %d, want 401", recorder.Code)
	}
}

func TestForwardErrorsWhenNothingHoldsTheRoute(t *testing.T) {
	cluster := testCluster(t, "m1", clock.NewSystem())
	if _, forwarded := cluster.Forward(
		context.Background(),
		relay.Accepted{},
		"t1",
		"route",
		stdnet.DefaultTimeouts(),
	); forwarded {
		t.Fatal("Forward reported a forward with no holder")
	}
}
