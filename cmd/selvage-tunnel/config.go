//go:build unix

package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
	toml "github.com/pelletier/go-toml/v2"
)

// Config 对齐上游 `struct Config`：一个 profile 的 routes。
type Config struct {
	Routes client.Routes
}

// configPath 对齐上游 `config::path`。
func configPath(profile string) string {
	return filepath.Join(client.ConfigDir(), profile+".toml")
}

// loadConfig 对齐上游 `config::load`：文件不存在时返回空配置。
func loadConfig(profile string) (Config, error) {
	path := configPath(profile)
	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Config{Routes: client.Routes{}}, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("reading %s: %w", path, err)
	}
	config, err := parseConfig(string(content))
	if err != nil {
		return Config{}, fmt.Errorf("in %s: %w", path, err)
	}
	return config, nil
}

// parseConfig 对齐上游 `config::parse`：解析 `[routes]`，校验 route 名与 target。
func parseConfig(content string) (Config, error) {
	var document map[string]any
	if err := toml.Unmarshal([]byte(content), &document); err != nil {
		return Config{}, err
	}
	routes := client.Routes{}
	rawRoutes, ok := document["routes"]
	if !ok {
		return Config{Routes: routes}, nil
	}
	table, ok := rawRoutes.(map[string]any)
	if !ok {
		return Config{}, errors.New("routes must be a table")
	}
	for name, raw := range table {
		route, err := parseRoute(raw)
		if err != nil {
			return Config{}, err
		}
		if err := route.Validate(name); err != nil {
			return Config{}, err
		}
		routes[name] = route
	}
	return Config{Routes: routes}, nil
}

// parseRoute 解析一个 route 值：字符串 target，或 { target, proxy_protocol } inline table。
func parseRoute(raw any) (protocol.Route, error) {
	switch value := raw.(type) {
	case string:
		return protocol.NewRoute(value), nil
	case map[string]any:
		for key := range value {
			if key != "target" && key != "proxy_protocol" {
				return protocol.Route{}, fmt.Errorf("unknown field %q", key)
			}
		}
		target, ok := value["target"].(string)
		if !ok {
			return protocol.Route{}, errors.New("missing field \"target\"")
		}
		route := protocol.NewRoute(target)
		if rawVersion, ok := value["proxy_protocol"]; ok {
			version, ok := rawVersion.(string)
			if !ok {
				return protocol.Route{}, errors.New("invalid field \"proxy_protocol\"")
			}
			parsed, ok := protocol.ParseProxyProtocol(version)
			if !ok {
				return protocol.Route{}, fmt.Errorf("invalid proxy_protocol %q: want \"v1\" or \"v2\"", version)
			}
			route = route.WithProxyProtocol(&parsed)
		}
		return route, nil
	default:
		return protocol.Route{}, fmt.Errorf("route must be a string or a table")
	}
}

// saveConfig 对齐上游 `config::save`：config 目录 0700、文件 0600。
func saveConfig(profile string, config Config) error {
	path := configPath(profile)
	if err := createPrivateDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
	}
	if err := writePrivate(path, []byte(renderConfig(config))); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

// renderConfig 对齐上游 `config::render`：`[routes]` 一行一条，options 用 inline table。
func renderConfig(config Config) string {
	var content strings.Builder
	content.WriteString("[routes]\n")
	names := make([]string, 0, len(config.Routes))
	for name := range config.Routes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		route := config.Routes[name]
		key := name
		if !bareKey(name) {
			key = tomlString(name)
		}
		value := tomlString(route.Target)
		if route.ProxyProtocol != nil {
			value = fmt.Sprintf("{ target = %s, proxy_protocol = %s }", value, tomlString(route.ProxyProtocol.String()))
		}
		fmt.Fprintf(&content, "%s = %s\n", key, value)
	}
	return content.String()
}

// bareKey 报告是否可以不加引号写入 TOML key。
func bareKey(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if !bareKeyChar(char) {
			return false
		}
	}
	return true
}

// bareKeyChar 报告字符是否可裸写为 TOML key。
func bareKeyChar(char rune) bool {
	return (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
		(char >= '0' && char <= '9') || char == '-' || char == '_'
}

// tomlString 输出 TOML basic string；输入域是主机名/route 名/端口，控制字符按 \u 转义。
func tomlString(value string) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, char := range value {
		switch char {
		case '\\':
			out.WriteString(`\\`)
		case '"':
			out.WriteString(`\"`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if char < 0x20 || char == 0x7f {
				fmt.Fprintf(&out, `\u%04X`, char)
			} else {
				out.WriteRune(char)
			}
		}
	}
	out.WriteByte('"')
	return out.String()
}

// configModified 对齐上游 `config::modified`。
func configModified(profile string) *time.Time {
	info, err := os.Stat(configPath(profile))
	if err != nil {
		return nil
	}
	modified := info.ModTime()
	return &modified
}

// normalizeTarget 对齐上游 `config::normalize_target`：纯数字端口补 127.0.0.1。
func normalizeTarget(target string) string {
	if target != "" {
		digits := true
		for index := 0; index < len(target); index++ {
			if target[index] < '0' || target[index] > '9' {
				digits = false
				break
			}
		}
		if digits {
			return "127.0.0.1:" + target
		}
	}
	return target
}

// ChangeKind 对齐上游 `enum Change` 的变体。
type ChangeKind int

// route add 的三种结果。
const (
	ChangeAdded ChangeKind = iota
	ChangeUnchanged
	ChangeUpdated
)

// Change 对齐上游 `Change`；Updated 携带旧 route。
type Change struct {
	Kind     ChangeKind
	Previous protocol.Route
}

// randomRouteLength 对齐上游 `RANDOM_ROUTE_LENGTH`。
const randomRouteLength = 16

// randomRouteName 对齐上游 `random_route_name`：CSPRNG 生成 16 位小写 hex。
func randomRouteName(routes client.Routes) (string, error) {
	for attempt := 0; attempt < 8; attempt++ {
		raw := make([]byte, randomRouteLength/2)
		if _, err := rand.Read(raw); err != nil {
			return "", fmt.Errorf("the system random number generator failed: %w", err)
		}
		name := hex.EncodeToString(raw)
		if _, exists := routes[name]; !exists {
			return name, nil
		}
	}
	return "", errors.New("could not generate an unused route name")
}

// chooseRoute 对齐上游 `config::choose_route`。
func chooseRoute(routes client.Routes, route protocol.Route, name *string) (string, Change, error) {
	chosen := ""
	if name != nil {
		if err := route.Validate(*name); err != nil {
			return "", Change{}, err
		}
		chosen = *name
	} else {
		if err := route.Validate(protocol.RootRoute); err != nil {
			return "", Change{}, err
		}
		for existing, value := range routes {
			if value.Target == route.Target {
				chosen = existing
				break
			}
		}
		if chosen == "" {
			generated, err := randomRouteName(routes)
			if err != nil {
				return "", Change{}, err
			}
			chosen = generated
		}
	}
	existing, ok := routes[chosen]
	switch {
	case !ok:
		return chosen, Change{Kind: ChangeAdded}, nil
	case sameRoute(existing, route):
		return chosen, Change{Kind: ChangeUnchanged}, nil
	default:
		return chosen, Change{Kind: ChangeUpdated, Previous: existing}, nil
	}
}

// sameRoute 比较 target 与 proxy protocol。
func sameRoute(left, right protocol.Route) bool {
	if left.Target != right.Target {
		return false
	}
	if left.ProxyProtocol == nil || right.ProxyProtocol == nil {
		return left.ProxyProtocol == nil && right.ProxyProtocol == nil
	}
	return *left.ProxyProtocol == *right.ProxyProtocol
}

// parseProxyProtocolFlag 对齐上游 `parse_proxy_protocol`。
func parseProxyProtocolFlag(value string) (protocol.ProxyProtocol, error) {
	parsed, ok := protocol.ParseProxyProtocol(value)
	if !ok {
		return "", fmt.Errorf("invalid PROXY protocol version %q: use \"v1\" or \"v2\"", value)
	}
	return parsed, nil
}

// publicHostname 对齐上游 `config::public_hostname`。
func publicHostname(route, hostname string) string {
	if route == protocol.RootRoute {
		return hostname
	}
	return route + "." + hostname
}
