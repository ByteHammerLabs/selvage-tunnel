package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/analytics"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/bridge"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/service"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/testconfig"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

const (
	contractFixtureSHA256 = "00754f0306c91c4855f3e7710d5c1a1b3da6f624b4544a7d47b321fdab8f8940"
	openapiSHA256         = "deff37cf29fca022033298a4b4949f9f5265f37e04acf68416d383d7f70c9695"
	contractCaseCount     = 65
)

var _ BridgeRunner = bridge.Runner{}

// contractCase is one worker-contract.json case with the fields used by the replay.
type contractCase struct {
	Name     string          `json:"name"`
	Request  contractRequest `json:"request"`
	Response struct {
		Status      int             `json:"status"`
		ContentType *string         `json:"contentType"`
		Body        json.RawMessage `json:"body"`
	} `json:"response"`
}

// contractRequest is the request part of a case.
type contractRequest struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    *string           `json:"body"`
}

// TestContract replays worker-contract.json one request per case and asserts the
// status, content type, body, and error-body key order against the fixture.
func TestContract(t *testing.T) {
	cases := loadContract(t)
	domain := testconfig.Get().Contract.Domain
	app := &App{Service: service.New(domain, store.TestStore(t), clock.NewSystem(), nil)}
	server := httptest.NewServer(app)
	t.Cleanup(server.Close)
	client := &http.Client{
		// Redirects are returned as-is and never followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	values := make([][2]string, 0, 6)
	failures := make([]string, 0, 8)
	for _, contract := range cases {
		name := contract.Name
		path := substitute(contract.Request.Path, values)
		var body io.Reader
		if contract.Request.Body != nil {
			body = strings.NewReader(substitute(*contract.Request.Body, values))
		}
		request, err := http.NewRequest(contract.Request.Method, server.URL+path, body)
		if err != nil {
			t.Fatalf("%s: building the request: %v", name, err)
		}
		for header, value := range contract.Request.Headers {
			request.Header.Set(header, substitute(value, values))
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("%s: sending the request: %v", name, err)
		}
		raw, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatalf("%s: reading the response: %v", name, err)
		}
		text := string(raw)
		if err := response.Body.Close(); err != nil {
			t.Fatalf("%s: closing the response: %v", name, err)
		}
		var contentType *string
		if found := response.Header.Values("Content-Type"); len(found) > 0 {
			value := found[0]
			contentType = &value
		}

		// The tunnel created by the first case supplies every later $ID, $TOKEN, and CSR.
		if name == "create" {
			var created struct {
				Tunnel struct {
					ID       string `json:"id"`
					Hostname string `json:"hostname"`
				} `json:"tunnel"`
				Token string `json:"token"`
			}
			if err := json.Unmarshal(raw, &created); err != nil {
				t.Fatalf("%s: parsing the created tunnel: %v", name, err)
			}
			if created.Tunnel.Hostname != created.Tunnel.ID+"."+domain {
				t.Fatalf("%s: hostname %q, want %q", name, created.Tunnel.Hostname, created.Tunnel.ID+"."+domain)
			}
			hostname := created.Tunnel.Hostname
			values = [][2]string{
				{"$TOKEN", created.Token},
				{"$HOSTNAME", hostname},
				{"$CSR", escaped(tunnelCSR(t, hostname))},
				{"$OTHER", escaped(tunnelCSR(t, hostname))},
				{"$WRONG", escaped(tunnelCSR(t, "other."+domain))},
				{"$ID", created.Tunnel.ID},
			}
		}

		problems := make([]string, 0, 4)
		if response.StatusCode != contract.Response.Status {
			problems = append(problems, fmt.Sprintf("status %d, expected %d", response.StatusCode, contract.Response.Status))
		}
		if expected := contract.Response.ContentType; expected != nil {
			if strings.HasPrefix(*expected, "application/json") {
				if contentType == nil || *contentType != "application/json" {
					problems = append(problems, fmt.Sprintf("content type %v", contentType))
				}
			} else if *expected == "text/plain" {
				if contentType == nil || *contentType != "text/plain" {
					problems = append(problems, fmt.Sprintf("content type %v, expected text/plain", contentType))
				}
			}
		}
		problems = append(problems, checkBody(text, contract.Response.Body, values)...)
		if len(problems) > 0 {
			failures = append(failures, name+": "+strings.Join(problems, "; "))
		}
	}
	if len(failures) > 0 {
		t.Fatalf("%d of %d cases differ:\n%s", len(failures), len(cases), strings.Join(failures, "\n"))
	}
}

// checkBody compares a response body using the fixture's body rules.
func checkBody(text string, expected json.RawMessage, values [][2]string) []string {
	var want any
	if err := json.Unmarshal(expected, &want); err != nil {
		return []string{fmt.Sprintf("parsing the expected body: %v", err)}
	}
	if wantText, ok := want.(string); ok {
		if wantText == "<openapi.json>" {
			if text != openapiJSON {
				return []string{"OpenAPI document differs"}
			}
			return nil
		}
		if normalizeText(text, values) != wantText {
			return []string{fmt.Sprintf("body %q, expected %q", text, wantText)}
		}
		return nil
	}
	var got any
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		return []string{fmt.Sprintf("body %q is not JSON", text)}
	}
	got = normalize(got, values)
	problems := make([]string, 0, 2)
	if !reflect.DeepEqual(got, want) {
		problems = append(problems, fmt.Sprintf("body %v, expected %v", got, want))
	}
	// Error bodies keep the expected key order: _tag first and message last.
	if object, ok := want.(map[string]any); ok {
		if _, has := object["message"]; has {
			first := strings.Index(text, `"_tag"`)
			if first != 1 || !strings.Contains(strings.TrimRight(text, "}"), `"message":`) {
				problems = append(problems, "key order in "+text)
			}
		}
	}
	return problems
}

// normalize restores placeholders and masks random values that differ on every run.
func normalize(value any, values [][2]string) any {
	switch value := value.(type) {
	case string:
		return normalizeText(value, values)
	case map[string]any:
		result := make(map[string]any, len(value))
		for key, item := range value {
			result[key] = normalize(item, values)
		}
		if _, hasToken := result["token"]; hasToken {
			if _, hasTunnel := result["tunnel"]; hasTunnel {
				result["token"] = "*"
				if tunnel, ok := result["tunnel"].(map[string]any); ok {
					tunnel["id"] = "*"
					tunnel["hostname"] = "*"
				}
			}
		}
		return result
	case []any:
		result := make([]any, len(value))
		for index, item := range value {
			result[index] = normalize(item, values)
		}
		return result
	default:
		return value
	}
}

// normalizeText normalizes strings: certificate IDs become cert_*, and tokens and
// tunnel IDs are replaced with their placeholders.
func normalizeText(text string, values [][2]string) string {
	if strings.HasPrefix(text, "cert_") && len(text) == 41 {
		return "cert_*"
	}
	for _, pair := range values {
		if pair[0] != "$TOKEN" && pair[0] != "$ID" {
			continue
		}
		text = strings.ReplaceAll(text, pair[1], pair[0])
	}
	return text
}

// substitute replaces placeholders in a request with values from the created tunnel.
func substitute(text string, values [][2]string) string {
	for _, pair := range values {
		text = strings.ReplaceAll(text, pair[0], pair[1])
	}
	return text
}

// escaped escapes a string so it can be placed inside a JSON string literal.
func escaped(value string) string {
	quoted := string(marshal(value))
	return quoted[1 : len(quoted)-1]
}

// tunnelCSR creates a P-256 CSR covering hostname and *.hostname.
func tunnelCSR(t *testing.T, hostname string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}
	template := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: hostname},
		DNSNames: []string{hostname, "*." + hostname},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatalf("creating a certificate request: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// The created event receives each client field by name.
func TestCreateCarriesClientFields(t *testing.T) {
	manual, _ := clock.NewManual(0)
	collector, events := analytics.Channel(manual)
	tunnels := service.New(testconfig.Get().Contract.Domain, store.TestStore(t), manual, nil)
	tunnels.Analytics = collector
	server := httptest.NewServer(&App{Service: tunnels})
	t.Cleanup(server.Close)
	for _, test := range []struct {
		agent   string
		client  string
		version any
	}{
		{testconfig.Get().Contract.UserAgent, "cli", "0.4.1"},
		{"Bun/1.4.2", "sdk", nil},
		{"curl/8.0", "other", nil},
	} {
		request, err := http.NewRequest(http.MethodPost, server.URL+"/api/tunnel", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("%s: building the request: %v", test.agent, err)
		}
		request.Header.Set("content-type", "application/json")
		request.Header.Set("User-Agent", test.agent)
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatalf("%s: sending the request: %v", test.agent, err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusCreated {
			t.Fatalf("%s: status %d, want %d", test.agent, response.StatusCode, http.StatusCreated)
		}
		select {
		case event := <-events:
			if event.Type != "tunnel.created" {
				t.Fatalf("%s: event type %q, want tunnel.created", test.agent, event.Type)
			}
			if event.Payload["client"] != test.client {
				t.Fatalf("%s: payload[client] = %v, want %q", test.agent, event.Payload["client"], test.client)
			}
			if event.Payload["client_version"] != test.version {
				t.Fatalf("%s: payload[client_version] = %v, want %v", test.agent, event.Payload["client_version"], test.version)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s: no event arrived", test.agent)
		}
	}
}

// loadContract reads the contract fixture and verifies the fixture and openapi.json bytes.
func loadContract(t *testing.T) []contractCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "worker-contract.json"))
	if err != nil {
		t.Fatalf("reading the contract fixture: %v", err)
	}
	if digest := fmt.Sprintf("%x", sha256.Sum256(data)); digest != contractFixtureSHA256 {
		t.Fatalf("worker-contract.json sha256 %s, want %s (fixture changed; update contractFixtureSHA256)", digest, contractFixtureSHA256)
	}
	if digest := fmt.Sprintf("%x", sha256.Sum256([]byte(openapiBaseJSON))); digest != openapiSHA256 {
		t.Fatalf("openapi.json sha256 %s, want %s (fixture changed; update openapiSHA256)", digest, openapiSHA256)
	}
	var fixture struct {
		Cases []contractCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatalf("parsing the contract fixture: %v", err)
	}
	if len(fixture.Cases) != contractCaseCount {
		t.Fatalf("%d cases, want %d", len(fixture.Cases), contractCaseCount)
	}
	return fixture.Cases
}

func TestContractTunnelInfoCertificateID(t *testing.T) {
	for _, contract := range loadContract(t) {
		if contract.Name != "get after bind" {
			continue
		}
		var info protocol.TunnelInfo
		if err := json.Unmarshal(contract.Response.Body, &info); err != nil {
			t.Fatalf("decoding get after bind: %v", err)
		}
		if info.CertificateID == nil || *info.CertificateID == "" {
			t.Fatalf("certificate ID = %v, want the contract certificateID", info.CertificateID)
		}
		return
	}
	t.Fatal("worker contract has no get after bind case")
}
