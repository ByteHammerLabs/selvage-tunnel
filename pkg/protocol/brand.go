package protocol

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	rootconfig "github.com/ByteHammerLabs/selvage-tunnel/config"
)

// Protocol is the wire naming shared by the product profiles. The values live
// in config/brand.json; changing them is a protocol change, not a cosmetic
// rename.
type Protocol struct {
	BridgeSubprotocol         string `json:"bridge_subprotocol"`
	P2PSubprotocol            string `json:"p2p_subprotocol"`
	P2PRelaySubprotocol       string `json:"p2p_relay_subprotocol"`
	P2PLegacySubprotocol      string `json:"p2p_legacy_subprotocol"`
	P2PLegacyRelaySubprotocol string `json:"p2p_legacy_relay_subprotocol"`
	P2PSubprotocolV2          string `json:"p2p_subprotocol_v2"`
	P2PRelaySubprotocolV2     string `json:"p2p_relay_subprotocol_v2"`
	P2PSubprotocolV3          string `json:"p2p_subprotocol_v3"`
	P2PRelaySubprotocolV3     string `json:"p2p_relay_subprotocol_v3"`
	P2PALPN                   string `json:"p2p_alpn"`
	P2PALPNV2                 string `json:"p2p_alpn_v2"`
	P2PALPNV3                 string `json:"p2p_alpn_v3"`
	P2PSASDomain              string `json:"p2p_sas_domain"`
	P2PSASDomainV2            string `json:"p2p_sas_domain_v2"`
	P2PSASDomainV3            string `json:"p2p_sas_domain_v3"`
	P2PCertCommonName         string `json:"p2p_cert_common_name"`
	MeshMagic                 string `json:"mesh_magic"`
	MeshAcceptLabel           string `json:"mesh_accept_label"`
	MeshDialLabel             string `json:"mesh_dial_label"`
	ForwardMagic              string `json:"forward_magic"`
	ForwardLabel              string `json:"forward_label"`
	ControlAuthHeader         string `json:"control_auth_header"`
	ControlLabel              string `json:"control_label"`
}

// Brand is one product profile. All values come from config/brand.json.
type Brand struct {
	Profile            string   `json:"-"`
	Name               string   `json:"name"`
	DisplayName        string   `json:"display_name"`
	UserAgent          string   `json:"user_agent"`
	ServerUserAgent    string   `json:"server_user_agent"`
	SDKUserAgent       string   `json:"sdk_user_agent"`
	MetricsPrefix      string   `json:"metrics_prefix"`
	MetricsRuntimeName string   `json:"metrics_runtime_name"`
	MetricsRuntimeHelp string   `json:"metrics_runtime_help"`
	StorageDir         string   `json:"storage_dir"`
	EnvPrefix          string   `json:"env_prefix"`
	ServicePrefix      string   `json:"service_prefix"`
	LaunchdLabel       string   `json:"launchd_label"`
	AnalyticsSource    string   `json:"analytics_source"`
	AnalyticsCLINames  []string `json:"analytics_cli_names"`
	AnalyticsSDKNames  []string `json:"analytics_sdk_names"`
	DefaultAPI         string   `json:"default_api"`
	Domain             string   `json:"domain"`
	ACMEEmail          string   `json:"acme_email"`
	CloudflareZoneID   string   `json:"cloudflare_zone_id"`
	NoAPIError         string   `json:"no_api_error"`
	NoDomainError      string   `json:"no_domain_error"`
	ServiceDescription string   `json:"service_description"`
	OpenAPITitle       string   `json:"openapi_title"`
	LocalCACommonName  string   `json:"local_ca_common_name"`
	Protocol           Protocol `json:"-"`
}

type brandFile struct {
	DefaultProfile string           `json:"default_profile"`
	Protocol       Protocol         `json:"protocol"`
	Profiles       map[string]Brand `json:"profiles"`
}

// DefaultBrand returns the default profile from the embedded configuration.
// The embedded file is validated by tests; a malformed file is a build error.
func DefaultBrand() Brand {
	brand, err := resolveBrand(rootconfig.BrandJSON, "")
	if err != nil {
		panic("protocol: embedded config/brand.json is invalid: " + err.Error())
	}
	return brand
}

// LoadBrand loads the brand configuration. BRAND_FILE overrides the embedded
// file; BRAND_PROFILE selects a profile. The selected profile chooses its own
// environment-variable prefix.
func LoadBrand(getenv func(string) (string, bool)) (Brand, error) {
	data := rootconfig.BrandJSON
	if path, ok := getenv("BRAND_FILE"); ok && path != "" {
		read, err := os.ReadFile(path)
		if err != nil {
			return Brand{}, fmt.Errorf("reading BRAND_FILE %s: %w", path, err)
		}
		data = read
	}
	profile := ""
	if value, ok := getenv("BRAND_PROFILE"); ok {
		profile = value
	}
	return resolveBrand(data, profile)
}

// MustLoadBrand is LoadBrand for call sites that cannot return an error. The
// embedded configuration is valid; only a bad BRAND_FILE can make this panic.
func MustLoadBrand(getenv func(string) (string, bool)) Brand {
	brand, err := LoadBrand(getenv)
	if err != nil {
		panic("protocol: " + err.Error())
	}
	return brand
}

func resolveBrand(data []byte, profile string) (Brand, error) {
	var file brandFile
	if err := json.Unmarshal(data, &file); err != nil {
		return Brand{}, fmt.Errorf("parsing brand configuration: %w", err)
	}
	if profile == "" {
		profile = file.DefaultProfile
	}
	if profile == "" {
		return Brand{}, fmt.Errorf("brand configuration has no default_profile")
	}
	brand, ok := file.Profiles[profile]
	if !ok {
		return Brand{}, fmt.Errorf("brand profile %q not found", profile)
	}
	brand.Profile = profile
	brand.Protocol = file.Protocol
	if err := brand.validate(); err != nil {
		return Brand{}, fmt.Errorf("brand profile %q: %w", profile, err)
	}
	return brand, nil
}

func (b Brand) validate() error {
	required := map[string]string{
		"name": b.Name, "display_name": b.DisplayName, "user_agent": b.UserAgent,
		"server_user_agent": b.ServerUserAgent, "sdk_user_agent": b.SDKUserAgent,
		"metrics_prefix":       b.MetricsPrefix,
		"metrics_runtime_name": b.MetricsRuntimeName, "metrics_runtime_help": b.MetricsRuntimeHelp,
		"storage_dir": b.StorageDir, "env_prefix": b.EnvPrefix, "service_prefix": b.ServicePrefix,
		"launchd_label": b.LaunchdLabel, "analytics_source": b.AnalyticsSource,
		"no_api_error": b.NoAPIError, "no_domain_error": b.NoDomainError,
		"service_description": b.ServiceDescription, "openapi_title": b.OpenAPITitle,
		"local_ca_common_name": b.LocalCACommonName,
	}
	for name, value := range required {
		if value == "" {
			return fmt.Errorf("%s is empty", name)
		}
	}
	protocol := map[string]string{
		"bridge_subprotocol": b.Protocol.BridgeSubprotocol, "p2p_subprotocol": b.Protocol.P2PSubprotocol,
		"p2p_relay_subprotocol":        b.Protocol.P2PRelaySubprotocol,
		"p2p_legacy_subprotocol":       b.Protocol.P2PLegacySubprotocol,
		"p2p_legacy_relay_subprotocol": b.Protocol.P2PLegacyRelaySubprotocol,
		"p2p_subprotocol_v2":           b.Protocol.P2PSubprotocolV2,
		"p2p_relay_subprotocol_v2":     b.Protocol.P2PRelaySubprotocolV2,
		"p2p_subprotocol_v3":           b.Protocol.P2PSubprotocolV3,
		"p2p_relay_subprotocol_v3":     b.Protocol.P2PRelaySubprotocolV3,
		"p2p_alpn":                     b.Protocol.P2PALPN,
		"p2p_alpn_v2":                  b.Protocol.P2PALPNV2,
		"p2p_alpn_v3":                  b.Protocol.P2PALPNV3,
		"p2p_sas_domain":               b.Protocol.P2PSASDomain,
		"p2p_sas_domain_v2":            b.Protocol.P2PSASDomainV2,
		"p2p_sas_domain_v3":            b.Protocol.P2PSASDomainV3,
		"mesh_magic":                   b.Protocol.MeshMagic, "mesh_accept_label": b.Protocol.MeshAcceptLabel,
		"mesh_dial_label": b.Protocol.MeshDialLabel, "forward_magic": b.Protocol.ForwardMagic,
		"forward_label": b.Protocol.ForwardLabel, "control_auth_header": b.Protocol.ControlAuthHeader,
		"control_label": b.Protocol.ControlLabel,
	}
	for name, value := range protocol {
		if value == "" {
			return fmt.Errorf("protocol.%s is empty", name)
		}
	}
	return nil
}

// Env returns the profile's environment variable name.
func (b Brand) Env(name string) string { return b.EnvPrefix + "_" + name }

// Render expands the placeholders allowed in config/brand.json templates.
func (b Brand) Render(template, version string) string {
	return strings.NewReplacer(
		"{version}", version,
		"{name}", b.Name,
		"{display_name}", b.DisplayName,
		"{env_prefix}", b.EnvPrefix,
	).Replace(template)
}

// UserAgentFor renders the client User-Agent.
func (b Brand) UserAgentFor(version string) string { return b.Render(b.UserAgent, version) }

// ServerUserAgentFor renders the server User-Agent.
func (b Brand) ServerUserAgentFor(version string) string { return b.Render(b.ServerUserAgent, version) }
