package peer

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5/vnet"
	"github.com/pion/turn/v5"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/peerroom"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
)

const (
	vnetWANIP    = "1.2.3.4"
	vnetGlobalA  = "27.1.1.1"
	vnetLocalA   = "192.168.0.1"
	vnetGlobalB  = "28.1.1.1"
	vnetLocalB   = "10.2.0.1"
	vnetSTUNPort = 3478
)

type vnetLab struct {
	wan    *vnet.Router
	netA   *vnet.Net
	netB   *vnet.Net
	server *turn.Server
	stun   *stun.URI
}

func newVNetLab(t *testing.T, natA, natB *vnet.NATType) *vnetLab {
	t.Helper()
	logger := logging.NewDefaultLoggerFactory()
	wan, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "0.0.0.0/0", LoggerFactory: logger})
	if err != nil {
		t.Fatalf("wan router: %v", err)
	}
	wanNet, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{vnetWANIP}})
	if err != nil {
		t.Fatalf("wan net: %v", err)
	}
	if err := wan.AddNet(wanNet); err != nil {
		t.Fatalf("wan add net: %v", err)
	}
	makeLAN := func(global, local, cidr string, nat *vnet.NATType) *vnet.Net {
		router, err := vnet.NewRouter(&vnet.RouterConfig{
			StaticIPs:     []string{global},
			CIDR:          cidr,
			NATType:       nat,
			LoggerFactory: logger,
		})
		if err != nil {
			t.Fatalf("lan router: %v", err)
		}
		network, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{local}})
		if err != nil {
			t.Fatalf("lan net: %v", err)
		}
		if err := router.AddNet(network); err != nil {
			t.Fatalf("lan add net: %v", err)
		}
		if err := wan.AddRouter(router); err != nil {
			t.Fatalf("wan add router: %v", err)
		}
		return network
	}
	netA := makeLAN(vnetGlobalA, vnetLocalA, vnetLocalA+"/24", natA)
	netB := makeLAN(vnetGlobalB, vnetLocalB, vnetLocalB+"/24", natB)
	if err := wan.Start(); err != nil {
		t.Fatalf("wan start: %v", err)
	}
	packetConn, err := wanNet.ListenPacket("udp", fmt.Sprintf("%s:%d", vnetWANIP, vnetSTUNPort))
	if err != nil {
		t.Fatalf("stun socket: %v", err)
	}
	server, err := turn.NewServer(turn.ServerConfig{
		AuthHandler: func(attributes *turn.RequestAttributes) (string, []byte, bool) {
			if attributes.Username == "user" {
				return attributes.Username, turn.GenerateAuthKey(attributes.Username, attributes.Realm, "pass"), true
			}
			return "", nil, false
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: packetConn,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP(vnetWANIP),
				Address:      "0.0.0.0",
				Net:          wanNet,
			},
		}},
		Realm:         "pion.ly",
		LoggerFactory: logger,
	})
	if err != nil {
		t.Fatalf("stun server: %v", err)
	}
	return &vnetLab{
		wan:    wan,
		netA:   netA,
		netB:   netB,
		server: server,
		stun:   &stun.URI{Scheme: stun.SchemeTypeSTUN, Host: vnetWANIP, Port: vnetSTUNPort, Proto: stun.ProtoTypeUDP},
	}
}

func (l *vnetLab) close() {
	_ = l.server.Close()
	_ = l.wan.Stop()
}

func newVNetServer(t *testing.T) (*httptest.Server, *client.Client) {
	t.Helper()
	manager := peerroom.NewManager(peerroom.Config{})
	server := httptest.NewServer(&api.App{Peer: manager})
	t.Cleanup(func() {
		manager.Close()
		server.Close()
	})
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	return server, client.NewClient(client.ClientOptions{API: base, Storage: client.NewStorage(t.TempDir())})
}

func vnetPair(t *testing.T, apiClient *client.Client, lab *vnetLab, transports []string, budget time.Duration) (*Session, *Session) {
	t.Helper()
	code, err := NewCodeV3()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	hostConfig := Config{
		Client:       apiClient,
		STUN:         []string{lab.stun.String()},
		Transports:   transports,
		DirectBudget: budget,
		net:          lab.netA,
	}
	brand := apiClient.Brand()
	joinClient := client.NewClient(client.ClientOptions{
		API:     apiClient.API().Base(),
		Storage: client.NewStorage(t.TempDir()),
		Brand:   &brand,
	})
	joinConfig := Config{
		Client:       joinClient,
		STUN:         []string{lab.stun.String()},
		Transports:   transports,
		DirectBudget: budget,
		net:          lab.netB,
	}
	type result struct {
		session *Session
		err     error
	}
	hostCh := make(chan result, 1)
	go func() {
		session, err := Host(context.Background(), hostConfig, code)
		hostCh <- result{session: session, err: err}
	}()
	join, joinErr := Join(context.Background(), joinConfig, code)
	host := <-hostCh
	if host.err != nil || joinErr != nil {
		if host.session != nil {
			_ = host.session.Close()
		}
		if join != nil {
			_ = join.Close()
		}
		t.Fatalf("pair: host=%v join=%v", host.err, joinErr)
	}
	t.Cleanup(func() {
		_ = host.session.Close()
		_ = join.Close()
	})
	return host.session, join
}

func vnetExchange(t *testing.T, host, join *Session) {
	t.Helper()
	payload := make([]byte, 1<<20)
	for index := range payload {
		payload[index] = byte(index)
	}
	writeErr := make(chan error, 1)
	go func() {
		_, err := host.Write(payload)
		writeErr <- err
	}()
	got := make([]byte, len(payload))
	readErr := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(join, got)
		readErr <- err
	}()
	wait := func(name string, channel chan error) {
		select {
		case err := <-channel:
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("%s timed out", name)
		}
	}
	wait("read", readErr)
	wait("write", writeErr)
	if !bytes.Equal(got, payload) {
		t.Fatalf("join read = %d bytes, want %d", len(got), len(payload))
	}
}

func checkVNetSAS(t *testing.T, host, join *Session) {
	t.Helper()
	if len(host.SAS()) != 6 || host.SAS() != join.SAS() {
		t.Fatalf("SAS = %q/%q", host.SAS(), join.SAS())
	}
}

func TestProductionPeerVNetMatrix(t *testing.T) {
	full := &vnet.NATType{MappingBehavior: vnet.EndpointIndependent, FilteringBehavior: vnet.EndpointIndependent}
	port := &vnet.NATType{MappingBehavior: vnet.EndpointIndependent, FilteringBehavior: vnet.EndpointAddrPortDependent}
	symmetric := &vnet.NATType{MappingBehavior: vnet.EndpointAddrPortDependent, FilteringBehavior: vnet.EndpointAddrPortDependent}
	cases := []struct {
		name       string
		left       *vnet.NATType
		right      *vnet.NATType
		transports []string
		budget     time.Duration
		direct     bool
	}{
		{name: "full-full", left: full, right: full, transports: []string{"ice-quic"}, budget: 10 * time.Second, direct: true},
		{name: "full-port", left: full, right: port, transports: []string{"ice-quic"}, budget: 10 * time.Second, direct: true},
		{name: "port-port", left: port, right: port, transports: []string{"ice-quic"}, budget: 10 * time.Second, direct: true},
		{name: "sym-sym", left: symmetric, right: symmetric, transports: []string{}, budget: time.Second, direct: false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			lab := newVNetLab(t, test.left, test.right)
			t.Cleanup(lab.close)
			_, apiClient := newVNetServer(t)
			host, join := vnetPair(t, apiClient, lab, test.transports, test.budget)
			if host.Direct() != test.direct || join.Direct() != test.direct {
				t.Fatalf("direct = %v/%v, want %v", host.Direct(), join.Direct(), test.direct)
			}
			checkVNetSAS(t, host, join)
			vnetExchange(t, host, join)
		})
	}
}
