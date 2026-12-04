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
)

const (
	contractFixtureSHA256 = "00754f0306c91c4855f3e7710d5c1a1b3da6f624b4544a7d47b321fdab8f8940"
	openapiSHA256         = "0bb459d3853cd7f194a33e65ac5250840b2fe0c7966f27408262dff8c0ebb4d9"
	contractCaseCount     = 65
)

var _ BridgeRunner = bridge.Runner{}

// contractCase 是 worker-contract.json 的一个用例，字段对齐上游 contract.rs 的读取方式。
type contractCase struct {
	Name     string          `json:"name"`
	Request  contractRequest `json:"request"`
	Response struct {
		Status      int             `json:"status"`
		ContentType *string         `json:"contentType"`
		Body        json.RawMessage `json:"body"`
	} `json:"response"`
}

// contractRequest 是用例的请求部分。
type contractRequest struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    *string           `json:"body"`
}

// TestContract 回放上游 worker-contract.json：每个用例逐请求重放，
// 断言 status / content-type / body / 错误体键序与 Worker 一致。
// 上游证据：tests/contract.rs::matches_the_worker。
func TestContract(t *testing.T) {
	cases := loadContract(t)
	domain := testconfig.Get().Contract.Domain
	app := &App{Service: service.New(domain, store.TestStore(t), clock.NewSystem(), nil)}
	server := httptest.NewServer(app)
	t.Cleanup(server.Close)
	client := &http.Client{
		// 上游用 redirect::Policy::none()：重定向原样返回，不跟随。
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

		// 第一条用例创建的 tunnel 是后面所有 $ID / $TOKEN / CSR 的来源。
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

// checkBody 比较响应体，规则对齐上游 contract.rs 的 body 分支。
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
	// 错误体保留 Worker 的键序：_tag 在最前，message 在最后。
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

// normalize 把占位符放回去，并隐藏每次运行都不同的随机值，对齐上游 contract.rs::normalize。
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

// normalizeText 归一化字符串：证书 ID 变成 cert_*，token 与 tunnel ID 换回占位符。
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

// substitute 用已创建 tunnel 的真实值替换请求里的占位符。
func substitute(text string, values [][2]string) string {
	for _, pair := range values {
		text = strings.ReplaceAll(text, pair[0], pair[1])
	}
	return text
}

// escaped 把字符串转义成可以放进 JSON 字符串字面量的形式，对齐上游 contract.rs::escaped。
func escaped(value string) string {
	quoted := string(marshal(value))
	return quoted[1 : len(quoted)-1]
}

// tunnelCSR 生成一条覆盖 hostname 与 *.hostname 的 P-256 CSR，对齐上游 contract.rs::csr。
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

// 上游证据：http.rs::create 里 `for (key, value) in client.fields()` 逐键并入事件。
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

// loadContract 读入并校验 fixture 与 openapi.json 的上游锚点。
func loadContract(t *testing.T) []contractCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "worker-contract.json"))
	if err != nil {
		t.Fatalf("reading the contract fixture: %v", err)
	}
	if digest := fmt.Sprintf("%x", sha256.Sum256(data)); digest != contractFixtureSHA256 {
		t.Fatalf("worker-contract.json sha256 %s, want %s (upstream pin moved?)", digest, contractFixtureSHA256)
	}
	if digest := fmt.Sprintf("%x", sha256.Sum256([]byte(openapiUpstreamJSON))); digest != openapiSHA256 {
		t.Fatalf("openapi.json sha256 %s, want %s (upstream pin moved?)", digest, openapiSHA256)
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
