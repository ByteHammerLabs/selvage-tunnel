//go:build unix

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

func plainRoute(target string) protocol.Route { return protocol.NewRoute(target) }

func routeMap(entries ...[2]string) client.Routes {
	routes := client.Routes{}
	for _, entry := range entries {
		routes[entry[0]] = plainRoute(entry[1])
	}
	return routes
}

func TestRandomNamesAreValidHexRoutes(t *testing.T) {
	seen := map[string]struct{}{}
	for index := 0; index < 1000; index++ {
		name, err := randomRouteName(client.Routes{})
		if err != nil {
			t.Fatal(err)
		}
		if len(name) != randomRouteLength {
			t.Fatalf("length = %d, want %d", len(name), randomRouteLength)
		}
		for _, char := range name {
			if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
				t.Fatalf("name %q is not lowercase hex", name)
			}
		}
		if !protocol.IsValidRoute(name) {
			t.Fatalf("name %q is not a valid route", name)
		}
		if _, exists := seen[name]; exists {
			t.Fatalf("random route name repeated: %s", name)
		}
		seen[name] = struct{}{}
	}
}

func TestANewTargetGetsARandomName(t *testing.T) {
	existing := routeMap([2]string{"api", "127.0.0.1:3000"})
	name, change, err := chooseRoute(existing, plainRoute("127.0.0.1:4000"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(name) != randomRouteLength || change.Kind != ChangeAdded {
		t.Fatalf("name = %q, change = %+v", name, change)
	}
}

func TestRepeatingATargetKeepsItsRoute(t *testing.T) {
	existing := routeMap([2]string{"0123456789abcdef", "127.0.0.1:3000"})
	name, change, err := chooseRoute(existing, plainRoute("127.0.0.1:3000"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if name != "0123456789abcdef" || change.Kind != ChangeUnchanged {
		t.Fatalf("name = %q, change = %+v", name, change)
	}
}

func TestRepeatingATargetWithOtherOptionsUpdatesItsRoute(t *testing.T) {
	existing := routeMap([2]string{"0123456789abcdef", "127.0.0.1:3000"})
	version := protocol.ProxyV2
	proxied := plainRoute("127.0.0.1:3000").WithProxyProtocol(&version)
	name, change, err := chooseRoute(existing, proxied, nil)
	if err != nil {
		t.Fatal(err)
	}
	if name != "0123456789abcdef" || change.Kind != ChangeUpdated || change.Previous.Target != "127.0.0.1:3000" {
		t.Fatalf("name = %q, change = %+v", name, change)
	}
	other := "other"
	name, change, err = chooseRoute(existing, proxied, &other)
	if err != nil {
		t.Fatal(err)
	}
	if name != "other" || change.Kind != ChangeAdded {
		t.Fatalf("name = %q, change = %+v", name, change)
	}
}

// TestProfileVectors reads the local spec/vectors/route-options.json test vectors.
func TestProfileVectors(t *testing.T) {
	path := filepath.Join("..", "..", "spec", "vectors", "route-options.json")
	content, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("local vectors unavailable: %v", err)
	}
	var vectors struct {
		Profiles []struct {
			TOML   string `json:"toml"`
			Error  bool   `json:"error"`
			Routes map[string]struct {
				Target        string `json:"target"`
				ProxyProtocol string `json:"proxyProtocol"`
			} `json:"routes"`
			Written string `json:"written"`
		} `json:"profiles"`
	}
	if err := json.Unmarshal(content, &vectors); err != nil {
		t.Fatal(err)
	}
	for index, testCase := range vectors.Profiles {
		config, err := parseConfig(testCase.TOML)
		if testCase.Error {
			if err == nil {
				t.Fatalf("case %d: parse succeeded, want an error", index)
			}
			continue
		}
		if err != nil {
			t.Fatalf("case %d: %v", index, err)
		}
		expected := client.Routes{}
		for name, route := range testCase.Routes {
			value := protocol.NewRoute(route.Target)
			if route.ProxyProtocol != "" {
				version, ok := protocol.ParseProxyProtocol(route.ProxyProtocol)
				if !ok {
					t.Fatalf("case %d: bad proxy protocol %q", index, route.ProxyProtocol)
				}
				value = value.WithProxyProtocol(&version)
			}
			expected[name] = value
		}
		if !sameRoutes(config.Routes, expected) {
			t.Fatalf("case %d: routes = %+v, want %+v", index, config.Routes, expected)
		}
		written := renderConfig(config)
		if testCase.Written != "" && written != testCase.Written {
			t.Fatalf("case %d: written = %q, want %q", index, written, testCase.Written)
		}
		reparsed, err := parseConfig(written)
		if err != nil {
			t.Fatalf("case %d: reparse: %v", index, err)
		}
		if !sameRoutes(reparsed.Routes, expected) {
			t.Fatalf("case %d: reparse routes = %+v, want %+v", index, reparsed.Routes, expected)
		}
	}
}

func sameRoutes(left, right client.Routes) bool {
	if len(left) != len(right) {
		return false
	}
	for name, value := range left {
		other, ok := right[name]
		if !ok || !sameRoute(value, other) {
			return false
		}
	}
	return true
}

func TestRejectsUnknownRouteKeysClearly(t *testing.T) {
	_, err := parseConfig("[routes]\napi = { target = \"127.0.0.1:1\", proxy = \"v2\" }\n")
	if err == nil || !strings.Contains(err.Error(), `unknown field "proxy"`) {
		t.Fatalf("error = %v", err)
	}
	_, err = parseConfig("[routes]\napi = { target = \"127.0.0.1:1\", proxy_protocol = \"v3\" }\n")
	if err == nil || !strings.Contains(err.Error(), `"v1" or "v2"`) {
		t.Fatalf("error = %v", err)
	}
}

func TestParsesProxyProtocolVersions(t *testing.T) {
	if version, err := parseProxyProtocolFlag("v1"); err != nil || version != protocol.ProxyV1 {
		t.Fatalf("v1 = %v, %v", version, err)
	}
	if version, err := parseProxyProtocolFlag("v2"); err != nil || version != protocol.ProxyV2 {
		t.Fatalf("v2 = %v, %v", version, err)
	}
	if _, err := parseProxyProtocolFlag("V2"); err == nil {
		t.Fatal("V2 accepted")
	}
	if _, err := parseProxyProtocolFlag("2"); err == nil {
		t.Fatal("2 accepted")
	}
}

func TestWritesPlainRoutesAndOptions(t *testing.T) {
	config := Config{Routes: client.Routes{}}
	config.Routes["@"] = plainRoute("127.0.0.1:8080")
	config.Routes["web"] = plainRoute("127.0.0.1:3000")
	if got, want := renderConfig(config), "[routes]\n\"@\" = \"127.0.0.1:8080\"\nweb = \"127.0.0.1:3000\"\n"; got != want {
		t.Fatalf("rendered = %q, want %q", got, want)
	}
	version := protocol.ProxyV1
	config.Routes["api"] = plainRoute("127.0.0.1:4000").WithProxyProtocol(&version)
	if got, want := renderConfig(config), "[routes]\n\"@\" = \"127.0.0.1:8080\"\napi = { target = \"127.0.0.1:4000\", proxy_protocol = \"v1\" }\nweb = \"127.0.0.1:3000\"\n"; got != want {
		t.Fatalf("rendered = %q, want %q", got, want)
	}
}

func TestAnExplicitNameIsValidatedAndUsed(t *testing.T) {
	existing := routeMap([2]string{"api", "127.0.0.1:3000"})
	api := "api"
	name, change, err := chooseRoute(existing, plainRoute("127.0.0.1:3000"), &api)
	if err != nil || name != "api" || change.Kind != ChangeUnchanged {
		t.Fatalf("name = %q, change = %+v, err = %v", name, change, err)
	}
	name, change, err = chooseRoute(existing, plainRoute("127.0.0.1:4000"), &api)
	if err != nil || name != "api" || change.Kind != ChangeUpdated {
		t.Fatalf("name = %q, change = %+v, err = %v", name, change, err)
	}
	root := "@"
	name, change, err = chooseRoute(existing, plainRoute("127.0.0.1:4000"), &root)
	if err != nil || name != "@" || change.Kind != ChangeAdded {
		t.Fatalf("name = %q, change = %+v, err = %v", name, change, err)
	}
	bad := "Not_Valid"
	if _, _, err := chooseRoute(existing, plainRoute("127.0.0.1:4000"), &bad); err == nil {
		t.Fatal("invalid explicit name accepted")
	}
	if _, _, err := chooseRoute(existing, plainRoute("not a target"), nil); err == nil {
		t.Fatal("invalid target accepted")
	}
}

func TestRejectsUnknownTopLevelKeys(t *testing.T) {
	if _, err := parseConfig("other = 1\n[routes]\n"); err == nil || !strings.Contains(err.Error(), `unknown top-level key "other"`) {
		t.Fatalf("error = %v", err)
	}
}
