package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/testconfig"
)

func loadBrand(t *testing.T, env map[string]string) Brand {
	t.Helper()
	brand, err := LoadBrand(func(key string) (string, bool) {
		value, ok := env[key]
		return value, ok
	})
	if err != nil {
		t.Fatalf("LoadBrand: %v", err)
	}
	return brand
}

func TestDefaultBrandComesFromConfig(t *testing.T) {
	brand := DefaultBrand()
	if brand.Profile != "selvage-tunnel" || brand.Name != "selvage-tunnel" {
		t.Fatalf("default profile = %+v", brand)
	}
	if brand.Protocol.BridgeSubprotocol == "" || brand.Protocol.P2PSubprotocolV2 == "" {
		t.Fatalf("protocol tokens = %+v", brand.Protocol)
	}
	if brand.UserAgentFor("1.2.3") != "selvage-tunnel/1.2.3" {
		t.Fatalf("client user agent = %q", brand.UserAgentFor("1.2.3"))
	}
}

func TestDefaultBrandKeepsUpstreamWireTokens(t *testing.T) {
	upstream := testconfig.Get().Protocol
	for _, profile := range []string{DefaultBrand().Profile, testconfig.Get().Brand.Upstream.Profile} {
		brand, err := LoadBrand(func(key string) (string, bool) {
			if key == "BRAND_PROFILE" {
				return profile, true
			}
			return "", false
		})
		if err != nil {
			t.Fatalf("LoadBrand(%q): %v", profile, err)
		}
		for name, pair := range map[string][2]string{
			"bridge subprotocol": {brand.Protocol.BridgeSubprotocol, upstream.BridgeSubprotocol},
			"mesh magic":         {brand.Protocol.MeshMagic, upstream.MeshMagic},
			"mesh accept label":  {brand.Protocol.MeshAcceptLabel, upstream.MeshAcceptLabel},
			"mesh dial label":    {brand.Protocol.MeshDialLabel, upstream.MeshDialLabel},
			"forward magic":      {brand.Protocol.ForwardMagic, upstream.ForwardMagic},
			"forward label":      {brand.Protocol.ForwardLabel, upstream.ForwardLabel},
			"control auth":       {brand.Protocol.ControlAuthHeader, upstream.ControlAuthHeader},
			"control label":      {brand.Protocol.ControlLabel, upstream.ControlLabel},
		} {
			if pair[0] != pair[1] {
				t.Fatalf("profile %q %s = %q, upstream = %q", profile, name, pair[0], pair[1])
			}
		}
	}
}

func TestProfilesAreConfigData(t *testing.T) {
	expected := testconfig.Get().Brand.Upstream
	upstream := loadBrand(t, map[string]string{"BRAND_PROFILE": expected.Profile})
	if upstream.Name != expected.Name || upstream.EnvPrefix != expected.EnvPrefix {
		t.Fatalf("upstream profile = %+v", upstream)
	}
	if upstream.DefaultAPI != expected.DefaultAPI || upstream.Domain != expected.Domain ||
		upstream.ACMEEmail != expected.ACMEEmail {
		t.Fatalf("upstream defaults = %+v", upstream)
	}
	if upstream.UserAgentFor("1.2.3") != expected.UserAgentPrefix+"/1.2.3" {
		t.Fatalf("upstream user agent = %q", upstream.UserAgentFor("1.2.3"))
	}
	def := loadBrand(t, map[string]string{"BRAND_PROFILE": DefaultBrand().Profile})
	if def.DefaultAPI != "" || def.Domain != "" || def.ACMEEmail != "" {
		t.Fatalf("default profile should require configuration: %+v", def)
	}
}

func TestUnknownProfileIsRejected(t *testing.T) {
	_, err := LoadBrand(func(key string) (string, bool) {
		if key == "BRAND_PROFILE" {
			return "missing", true
		}
		return "", false
	})
	if err == nil {
		t.Fatal("LoadBrand accepted an unknown profile")
	}
}

func TestRenderPlaceholders(t *testing.T) {
	brand := DefaultBrand()
	got := brand.Render("{name}/{display_name}/{env_prefix}/{version}", "9.9.9")
	want := "selvage-tunnel/Selvage Tunnel/SELVAGE/9.9.9"
	if got != want {
		t.Fatalf("Render = %q, want %q", got, want)
	}
}

// The TS client reads the same config/brand.json. This test enforces the
// fields its loader needs, so a Go-only profile edit cannot silently break it.
func TestSharedBrandConfigCoversTSSchema(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "brand.json"))
	if err != nil {
		t.Fatalf("reading config/brand.json: %v", err)
	}
	var doc struct {
		DefaultProfile string `json:"default_profile"`
		Protocol       struct {
			BridgeSubprotocol string `json:"bridge_subprotocol"`
		} `json:"protocol"`
		Profiles map[string]struct {
			Name         string `json:"name"`
			DisplayName  string `json:"display_name"`
			SDKUserAgent string `json:"sdk_user_agent"`
			EnvPrefix    string `json:"env_prefix"`
			StorageDir   string `json:"storage_dir"`
			DefaultAPI   string `json:"default_api"`
			NoAPIError   string `json:"no_api_error"`
		} `json:"profiles"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parsing config/brand.json: %v", err)
	}
	if doc.DefaultProfile != DefaultBrand().Profile {
		t.Fatalf("config default profile = %q, Go = %q", doc.DefaultProfile, DefaultBrand().Profile)
	}
	if doc.Protocol.BridgeSubprotocol != DefaultBrand().Protocol.BridgeSubprotocol {
		t.Fatalf("config bridge token = %q, Go = %q", doc.Protocol.BridgeSubprotocol, DefaultBrand().Protocol.BridgeSubprotocol)
	}
	for _, name := range []string{DefaultBrand().Profile, testconfig.Get().Brand.Upstream.Profile} {
		profile, ok := doc.Profiles[name]
		if !ok {
			t.Fatalf("config profile %q missing", name)
		}
		for field, value := range map[string]string{
			"name": profile.Name, "display_name": profile.DisplayName,
			"sdk_user_agent": profile.SDKUserAgent, "env_prefix": profile.EnvPrefix,
			"storage_dir": profile.StorageDir, "no_api_error": profile.NoAPIError,
		} {
			if value == "" {
				t.Fatalf("config profile %q field %s is empty", name, field)
			}
		}
		goBrand, err := LoadBrand(func(key string) (string, bool) {
			if key == "BRAND_PROFILE" {
				return name, true
			}
			return "", false
		})
		if err != nil {
			t.Fatalf("Go profile %q: %v", name, err)
		}
		if profile.Name != goBrand.Name || profile.EnvPrefix != goBrand.EnvPrefix ||
			profile.StorageDir != goBrand.StorageDir || profile.DefaultAPI != goBrand.DefaultAPI {
			t.Fatalf("config profile %q = %+v, Go = %+v", name, profile, goBrand)
		}
	}
}

func TestBrandRejectsInvalidURLDomainAndStorageDir(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Brand)
	}{
		{name: "bad API scheme", mutate: func(brand *Brand) { brand.DefaultAPI = "ftp://example.com" }},
		{name: "API with query", mutate: func(brand *Brand) { brand.DefaultAPI = "https://example.com?x=1" }},
		{name: "domain with slash", mutate: func(brand *Brand) { brand.Domain = "example.com/path" }},
		{name: "domain label", mutate: func(brand *Brand) { brand.Domain = "_example.com" }},
		{name: "storage path", mutate: func(brand *Brand) { brand.StorageDir = "a/b" }},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			brand := DefaultBrand()
			testCase.mutate(&brand)
			if err := brand.validate(); err == nil {
				t.Fatal("invalid brand was accepted")
			}
		})
	}
}
