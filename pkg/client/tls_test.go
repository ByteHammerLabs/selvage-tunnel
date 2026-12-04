package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
	"github.com/coder/websocket"
)

// testAuthority is a one-off CA and the
// localhost / 127.0.0.1 leaf certificate it issues, shared by TLS and proxy tests.
type testAuthority struct {
	caPEM       []byte
	certificate tls.Certificate
	roots       *x509.CertPool
}

func newTestAuthority(t *testing.T) *testAuthority {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "selvage-tunnel test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCertificate, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCertificate, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCertificate)
	return &testAuthority{
		caPEM:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		certificate: pair,
		roots:       roots,
	}
}

// serveHTTPS starts an HTTPS server that responds "200 ok" to every request.
func (a *testAuthority) serveHTTPS(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte("ok"))
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{a.certificate}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// serveWebSocket starts a WebSocket server that accepts the bridge subprotocol.
func (a *testAuthority) serveWebSocket(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		connection, err := websocket.Accept(writer, request, &websocket.AcceptOptions{
			Subprotocols: []string{protocol.DefaultBrand().Protocol.BridgeSubprotocol},
		})
		if err != nil {
			return
		}
		defer func() { _ = connection.CloseNow() }()
		for {
			if _, _, err := connection.Read(request.Context()); err != nil {
				return
			}
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{a.certificate}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// reaches reports whether the API (HTTPS) and bridge (WSS) both trust the root pool.
func reaches(t *testing.T, trust *Trust, httpURL, websocketURL string) (bool, bool) {
	t.Helper()
	apiClient := &http.Client{Transport: apiTransport(trust, nil)}
	response, err := apiClient.Get(httpURL)
	httpOK := err == nil
	if response != nil {
		_ = response.Body.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	socket, _, err := websocket.Dial(ctx, websocketURL, &websocket.DialOptions{
		HTTPClient:   bridgeHTTPClient(trust, &ProxyConfig{}, true),
		Subprotocols: []string{protocol.DefaultBrand().Protocol.BridgeSubprotocol},
	})
	websocketOK := err == nil
	if socket != nil {
		_ = socket.Close(websocket.StatusNormalClosure, "")
	}
	return httpOK, websocketOK
}

func websocketURL(server *httptest.Server) string {
	return "wss" + server.URL[len("https"):] + "/api/tunnel/demo/connect"
}

func TestBundledRootsRejectAPrivateCA(t *testing.T) {
	t.Setenv(protocol.DefaultBrand().Env("CA_CERT"), "")
	t.Setenv("SSL_CERT_FILE", "")
	t.Setenv("SSL_CERT_DIR", "")
	authority := newTestAuthority(t)
	httpServer := authority.serveHTTPS(t)
	websocketServer := authority.serveWebSocket(t)
	if httpOK, websocketOK := reaches(t, NewTrust(Roots("")), httpServer.URL, websocketURL(websocketServer)); httpOK || websocketOK {
		t.Fatalf("bundled roots reached the private CA: http=%v websocket=%v", httpOK, websocketOK)
	}
}

func TestTrustsAnExplicitCAFile(t *testing.T) {
	authority := newTestAuthority(t)
	httpServer := authority.serveHTTPS(t)
	websocketServer := authority.serveWebSocket(t)
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, authority.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	certificates, err := ReadCACertificates(path)
	if err != nil {
		t.Fatalf("ReadCACertificates: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	for _, certificate := range certificates {
		roots.AddCert(certificate)
	}
	if httpOK, websocketOK := reaches(t, NewTrust(roots), httpServer.URL, websocketURL(websocketServer)); !httpOK || !websocketOK {
		t.Fatalf("explicit CA not trusted: http=%v websocket=%v", httpOK, websocketOK)
	}
}

// TestTrustsTheNativeStoreDespiteErrors verifies that a system root read error (bad PEM)
// is only logged and skipped, without preventing other trusted roots from taking effect.
func TestTrustsTheNativeStoreDespiteErrors(t *testing.T) {
	authority := newTestAuthority(t)
	httpServer := authority.serveHTTPS(t)
	websocketServer := authority.serveWebSocket(t)
	directory := t.TempDir()
	bad := filepath.Join(directory, "bad.pem")
	if err := os.WriteFile(bad, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	explicit := filepath.Join(directory, "ca.pem")
	if err := os.WriteFile(explicit, authority.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(protocol.DefaultBrand().Env("CA_CERT"), "")
	t.Setenv("SSL_CERT_FILE", bad)
	t.Setenv("SSL_CERT_DIR", directory)
	if httpOK, websocketOK := reaches(t, NewTrust(Roots(explicit)), httpServer.URL, websocketURL(websocketServer)); !httpOK || !websocketOK {
		t.Fatalf("trust was lost with an unreadable store: http=%v websocket=%v", httpOK, websocketOK)
	}
}

func TestRejectsFilesWithoutCertificates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCACertificates(path); err == nil {
		t.Fatal("ReadCACertificates accepted a file without certificates")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCACertificates(path); err == nil {
		t.Fatal("ReadCACertificates accepted a missing file")
	}
}

// TestTrustOffersALPNOnlyForTheAPI verifies that the API offers
// h2 then http/1.1, while the bridge offers no ALPN.
func TestTrustOffersALPNOnlyForTheAPI(t *testing.T) {
	trust := NewTrust(x509.NewCertPool())
	if len(trust.HTTP.NextProtos) != 2 || trust.HTTP.NextProtos[0] != "h2" || trust.HTTP.NextProtos[1] != "http/1.1" {
		t.Fatalf("HTTP ALPN = %v, want [h2 http/1.1]", trust.HTTP.NextProtos)
	}
	if len(trust.WebSocket.NextProtos) != 0 {
		t.Fatalf("WebSocket ALPN = %v, want empty", trust.WebSocket.NextProtos)
	}
}
