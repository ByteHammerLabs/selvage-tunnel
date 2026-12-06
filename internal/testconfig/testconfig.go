// Package testconfig loads the compatibility oracle used by tests.
// It is test scaffolding, not product configuration; the values live in
// the embedded JSON file so tests do not hardcode protocol contracts.
package testconfig

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
)

//go:embed upstream.json
var embedded string

type Contract struct {
	Domain    string `json:"domain"`
	UserAgent string `json:"user_agent"`
}

type MySQL struct {
	User     string `json:"user"`
	Password string `json:"password"`
	Database string `json:"database"`
}

type CLI struct {
	StorageDir string `json:"storage_dir"`
}

type Protocol struct {
	BridgeSubprotocol string `json:"bridge_subprotocol"`
	MeshMagic         string `json:"mesh_magic"`
	MeshAcceptLabel   string `json:"mesh_accept_label"`
	MeshDialLabel     string `json:"mesh_dial_label"`
	ForwardMagic      string `json:"forward_magic"`
	ForwardLabel      string `json:"forward_label"`
	ControlAuthHeader string `json:"control_auth_header"`
	ControlLabel      string `json:"control_label"`
}

type Brand struct {
	Profile            string `json:"profile"`
	Name               string `json:"name"`
	DisplayName        string `json:"display_name"`
	EnvPrefix          string `json:"env_prefix"`
	UserAgentPrefix    string `json:"user_agent_prefix"`
	SDKUserAgentPrefix string `json:"sdk_user_agent_prefix"`
	DefaultAPI         string `json:"default_api"`
	Domain             string `json:"domain"`
	ACMEEmail          string `json:"acme_email"`
	MetricsPrefix      string `json:"metrics_prefix"`
	StorageDir         string `json:"storage_dir"`
	AnalyticsSource    string `json:"analytics_source"`
}

type Config struct {
	Contract Contract `json:"contract"`
	MySQL    MySQL    `json:"mysql"`
	CLI      CLI      `json:"cli"`
	Protocol Protocol `json:"protocol"`
	Brand    struct {
		Upstream Brand `json:"upstream"`
	} `json:"brand"`
}

var (
	once sync.Once
	cfg  Config
)

// Get returns the parsed compatibility oracle.
func Get() Config {
	once.Do(func() {
		if err := json.Unmarshal([]byte(embedded), &cfg); err != nil {
			panic(fmt.Sprintf("testconfig: parsing the embedded compatibility data: %v", err))
		}
	})
	return cfg
}
