package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	selvagenet "github.com/ByteHammerLabs/selvage-tunnel/internal/net"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/sni"
)

func u16be(n int) []byte {
	return []byte{byte(n >> 8), byte(n)}
}

// clientHello builds a ClientHello record with SNI and ALPN, mirroring the
// internal/sni tests.
func clientHello(name string, alpn []string) []byte {
	names := []byte{0}
	names = append(names, u16be(len(name))...)
	names = append(names, []byte(name)...)
	list := u16be(len(names))
	list = append(list, names...)
	extensions := []byte{0, 0}
	extensions = append(extensions, u16be(len(list))...)
	extensions = append(extensions, list...)
	if len(alpn) > 0 {
		protocols := []byte{}
		for _, protocol := range alpn {
			protocols = append(protocols, byte(len(protocol)))
			protocols = append(protocols, []byte(protocol)...)
		}
		body := u16be(len(protocols))
		body = append(body, protocols...)
		extensions = append(extensions, 0, 16)
		extensions = append(extensions, u16be(len(body))...)
		extensions = append(extensions, body...)
	}
	hello := []byte{3, 3}
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 0, 0, 2, 0x13, 1, 1, 0)
	hello = append(hello, u16be(len(extensions))...)
	hello = append(hello, extensions...)
	handshake := []byte{1, 0}
	handshake = append(handshake, u16be(len(hello))...)
	handshake = append(handshake, hello...)
	record := []byte{0x16, 3, 1}
	record = append(record, u16be(len(handshake))...)
	return append(record, handshake...)
}

// TestNamesRoutes covers tunnel and route name extraction.
func TestNamesRoutes(t *testing.T) {
	domain := "selvage-tunnel.example"
	if got, ok := TunnelID("api.abcdefghijkl.selvage-tunnel.example", domain); !ok || got != "abcdefghijkl" {
		t.Fatalf("tunnel_id = %q,%v; want abcdefghijkl,true", got, ok)
	}
	if got, ok := RouteName("abcdefghijkl.selvage-tunnel.example", "abcdefghijkl", domain); !ok || got != "@" {
		t.Fatalf("route_name = %q,%v; want @,true", got, ok)
	}
	if got, ok := RouteName("api.abcdefghijkl.selvage-tunnel.example", "abcdefghijkl", domain); !ok || got != "api" {
		t.Fatalf("route_name = %q,%v; want api,true", got, ok)
	}
	if got, ok := RouteName("a.b.abcdefghijkl.selvage-tunnel.example", "abcdefghijkl", domain); ok {
		t.Fatalf("route_name = %q; want none", got)
	}
	if got, ok := RouteName("xabcdefghijkl.selvage-tunnel.example", "abcdefghijkl", domain); ok {
		t.Fatalf("route_name = %q; want none", got)
	}
}

// Accept reads the PROXY header and ClientHello from the same buffer while keeping
// the Hello itself as the initial bytes.
func TestAcceptReadsHelloBehindProxyHeader(t *testing.T) {
	server, visitor := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = visitor.Close() }()
	header := []byte("PROXY TCP4 192.0.2.1 198.51.100.2 51234 443\r\n")
	hello := clientHello("api.abcdefghijkl.selvage-tunnel.example", []string{"h2"})
	go func() {
		_, _ = visitor.Write(header)
		_, _ = visitor.Write(hello)
	}()
	peer := &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 4433}
	accepted, err := Accept(server, peer, true, trustAll{})
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	if accepted.Peer.String() != "192.0.2.1:51234" {
		t.Fatalf("peer = %v; want PROXY source", accepted.Peer)
	}
	if accepted.SNI != "api.abcdefghijkl.selvage-tunnel.example" || accepted.ALPN != "h2" {
		t.Fatalf("sni,alpn = %q,%q", accepted.SNI, accepted.ALPN)
	}
	if !bytes.Equal(accepted.Initial, hello) {
		t.Fatalf("initial = %d bytes; want the ClientHello alone", len(accepted.Initial))
	}
}

type trustAll struct{}

func (trustAll) Contains(netip.Addr) bool { return true }

type trustNone struct{}

func (trustNone) Contains(netip.Addr) bool { return false }

func TestAcceptRejectsProxyHeaderFromUntrustedPeer(t *testing.T) {
	peer := &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 4433}
	header := []byte("PROXY TCP4 192.0.2.1 198.51.100.2 51234 443\r\n")
	_, err := AcceptWith(timeoutConn{}, peer, true, trustNone{}, header)
	if err == nil || err.Error() != "PROXY protocol connection from an untrusted peer" {
		t.Fatalf("err = %v; want untrusted peer", err)
	}
}

type timeoutConn struct{}

func (timeoutConn) Read([]byte) (int, error)         { return 0, os.ErrDeadlineExceeded }
func (timeoutConn) Write(data []byte) (int, error)   { return len(data), nil }
func (timeoutConn) Close() error                     { return nil }
func (timeoutConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (timeoutConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (timeoutConn) SetDeadline(time.Time) error      { return nil }
func (timeoutConn) SetReadDeadline(time.Time) error  { return nil }
func (timeoutConn) SetWriteDeadline(time.Time) error { return nil }

func TestAcceptTimesOutWithoutHello(t *testing.T) {
	_, err := Accept(timeoutConn{}, &net.TCPAddr{}, false, nil)
	if err == nil || err.Error() != "ClientHello timeout" {
		t.Fatalf("err = %v; want ClientHello timeout", err)
	}
}

func TestAcceptRejectsOversizedHello(t *testing.T) {
	buffer := make([]byte, sni.ClientHelloLimit)
	buffer[0], buffer[1], buffer[2] = 0x16, 3, 1
	buffer[3], buffer[4] = 0xff, 0xff
	_, err := AcceptWith(timeoutConn{}, &net.TCPAddr{}, false, nil, buffer)
	if err == nil || err.Error() != "ClientHello exceeded inspection limit" {
		t.Fatalf("err = %v; want inspection limit", err)
	}
}

func TestAcceptRejectsInvalidProxyHeader(t *testing.T) {
	_, err := AcceptWith(timeoutConn{}, &net.TCPAddr{}, true, trustAll{}, []byte{0x16, 3, 1})
	if err == nil || err.Error() != "invalid PROXY protocol header" {
		t.Fatalf("err = %v; want invalid PROXY protocol header", err)
	}
}

func TestRejectedOutcomeNames(t *testing.T) {
	cases := []struct {
		exists  bool
		outcome string
		want    string
	}{
		{false, "no_bridge", "rejected_unknown_tunnel"},
		{true, "certificate_not_ready", "rejected_cert_not_ready"},
		{true, "unknown_route", "rejected_unknown_route"},
		{true, "too_many_connections", "rejected_too_many_connections"},
		{true, "no_bridge", "rejected_no_bridge"},
	}
	for _, test := range cases {
		if got := RejectedOutcome(test.exists, test.outcome); got != test.want {
			t.Fatalf("rejected_outcome(%v,%q) = %q; want %q", test.exists, test.outcome, got, test.want)
		}
	}
}

// tcpPair returns both ends of a real TCP connection to cover WriteWatched's socket path.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		accepted <- conn
	}()
	dialed, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	server := <-accepted
	t.Cleanup(func() {
		_ = server.Close()
		_ = dialed.Close()
		_ = listener.Close()
	})
	return server.(*net.TCPConn), dialed.(*net.TCPConn)
}

func TestWriteWatchedWithoutDrainedAt(t *testing.T) {
	server, visitor := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = visitor.Close() }()
	received := make(chan []byte, 1)
	go func() {
		data := make([]byte, 1024)
		read, err := visitor.Read(data)
		if err != nil {
			received <- nil
			return
		}
		received <- data[:read]
	}()
	payload := bytes.Repeat([]byte("a"), 1024)
	if err := WriteWatched(server, payload, nil); err != nil {
		t.Fatalf("write_watched: %v", err)
	}
	if got := <-received; !bytes.Equal(got, payload) {
		t.Fatalf("visitor read %d bytes; want %d", len(got), len(payload))
	}
}

func TestWriteWatchedCountsProgress(t *testing.T) {
	server, visitor := tcpPair(t)
	received := make(chan int, 1)
	go func() {
		data := make([]byte, 4096)
		total := 0
		for total < len(data) {
			read, err := visitor.Read(data[total:])
			if err != nil {
				break
			}
			total += read
		}
		received <- total
	}()
	var drainedAt atomic.Uint64
	payload := bytes.Repeat([]byte("b"), 4096)
	if err := WriteWatched(server, payload, &drainedAt); err != nil {
		t.Fatalf("write_watched: %v", err)
	}
	if got := <-received; got != len(payload) {
		t.Fatalf("visitor read %d bytes; want %d", got, len(payload))
	}
}

func TestElapsedSaturates(t *testing.T) {
	if got := elapsed(5, 10); got != 0 {
		t.Fatalf("elapsed = %d; want 0", got)
	}
	if got := elapsed(10, 5); got != 5 {
		t.Fatalf("elapsed = %d; want 5", got)
	}
}

func testBridge(outbound uint64) *service.Bridge {
	return &service.Bridge{
		Tx:             make(chan service.Outbound, service.OutboundQueue),
		InboundBudget:  service.NewBudget(service.BridgeBudget),
		OutboundBudget: service.NewBudget(outbound),
		Buffer:         service.NewBudget(service.OutboundBudget),
	}
}

type eofConn struct{ timeoutConn }

func (eofConn) Read([]byte) (int, error) { return 0, io.EOF }

// On EOF, upload takes the clean half-close path: half_close plus End, no error,
// and no finish.
func TestUploadSendsEndOnHalfClose(t *testing.T) {
	link := testBridge(service.OutboundBudget)
	finish, abort := service.NewFinish()
	var total atomic.Uint64
	done := make(chan struct{})
	go func() {
		defer close(done)
		upload(context.Background(), eofConn{}, link, 7, finish, abort, selvagenet.NewActivity(), &total)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("upload did not return on EOF")
	}
	if outcome := finish.Outcome(); outcome != nil {
		t.Fatalf("outcome = %v; want none", *outcome)
	}
	if total.Load() != 0 {
		t.Fatalf("total = %d; want 0", total.Load())
	}
}

func TestUploadReportsBridgeDisconnected(t *testing.T) {
	link := testBridge(0)
	finish, abort := service.NewFinish()
	server, visitor := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = visitor.Close() }()
	go func() {
		_, _ = visitor.Write([]byte("data"))
		_ = visitor.Close()
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var total atomic.Uint64
	done := make(chan struct{})
	go func() {
		defer close(done)
		upload(ctx, server, link, 9, finish, abort, selvagenet.NewActivity(), &total)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for total.Load() != 4 {
		if time.Now().After(deadline) {
			t.Fatalf("total = %d; want the read chunk before the hold", total.Load())
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("upload did not return after the hold was cancelled")
	}
	outcome := finish.Outcome()
	if outcome == nil || *outcome != service.OutcomeBridgeDisconnected {
		t.Fatalf("outcome = %v; want bridge_disconnected", outcome)
	}
}

func TestDownloadReleasesBudget(t *testing.T) {
	link := testBridge(service.OutboundBudget)
	channel := &service.ChannelHandle{
		Budget:   service.NewBudget(16),
		BytesOut: &atomic.Uint64{},
	}
	before := service.Ticks()
	held, ok := service.NewHeld(channel.Budget, link.InboundBudget, link.Buffer, 4, &channel.DrainedAt)
	if !ok {
		t.Fatal("holding inbound budget failed")
	}
	inbound := service.NewInboundQueue()
	inbound.Send(service.Inbound{Kind: service.InboundData, Data: []byte("abcd"), Held: held})
	inbound.Close()
	finish, abort := service.NewFinish()
	server, visitor := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = visitor.Close() }()
	received := make(chan string, 1)
	go func() {
		data := make([]byte, 4)
		read, err := visitor.Read(data)
		if err != nil {
			received <- ""
			return
		}
		received <- string(data[:read])
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		download(server, inbound, link, 3, finish, abort, selvagenet.NewActivity())
	}()
	if got := <-received; got != "abcd" {
		t.Fatalf("visitor read %q; want abcd", got)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("download did not return after the inbound channel closed")
	}
	if available := channel.Budget.Available(); available != 16 {
		t.Fatalf("channel budget available %d; want 16", available)
	}
	if available := link.InboundBudget.Available(); available != service.BridgeBudget {
		t.Fatalf("bridge budget available %d; want %d", available, service.BridgeBudget)
	}
	if drained := channel.DrainedAt.Load(); drained < before {
		t.Fatalf("drained_at = %d; want >= %d", drained, before)
	}
}

type recordingPublisher struct {
	kind    string
	payload map[string]any
}

func (publisher *recordingPublisher) Publish(kind string, payload map[string]any) {
	publisher.kind = kind
	publisher.payload = payload
}

// TestRejectPublishesConnectionClosed checks that a rejected connection for a known
// tunnel publishes connection.closed with the expected fields.
func TestRejectPublishesConnectionClosed(t *testing.T) {
	publisher := &recordingPublisher{}
	svc := service.New("example.test", nil, clock.NewSystem(), publisher)
	accepted := Accepted{Initial: []byte("hello")}
	if err := reject(svc, "abcdefghijkl", true, "no_bridge", 1, accepted); err != nil {
		t.Fatalf("reject: %v", err)
	}
	if publisher.kind != "connection.closed" {
		t.Fatalf("event kind = %q, want connection.closed", publisher.kind)
	}
	for key, want := range map[string]any{
		"tunnel_id": "abcdefghijkl",
		"outcome":   "no_bridge",
		"bytes_in":  len(accepted.Initial),
		"bytes_out": 0,
	} {
		if got := publisher.payload[key]; got != want {
			t.Errorf("payload[%q] = %v, want %v", key, got, want)
		}
	}
	if _, ok := publisher.payload["duration_ms"]; !ok {
		t.Error("payload has no duration_ms")
	}
}
