//go:build unix

package main

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// globalOptions 对齐上游 clap 的全局参数。
type globalOptions struct {
	profile string
	api     string
	caCert  string
	brand   protocol.Brand
}

// parseGlobal 提取全局参数（可出现在子命令前后），返回剩余参数。
// 对齐 clap 的 `global = true` + env 默认值。
func parseGlobal(arguments []string, getenv func(string) string) (globalOptions, []string, error) {
	brand, err := protocol.LoadBrand(func(key string) (string, bool) {
		value := getenv(key)
		return value, value != ""
	})
	if err != nil {
		return globalOptions{}, nil, err
	}
	options := globalOptions{
		profile: getenv(brand.Env("PROFILE")),
		api:     getenv(brand.Env("API")),
		caCert:  getenv(brand.Env("CA_CERT")),
		brand:   brand,
	}
	if options.profile == "" {
		options.profile = "default"
	}
	rest := make([]string, 0, len(arguments))
	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]
		name, value, hasValue := splitFlag(argument)
		switch name {
		case "--profile", "--api", "--ca-cert":
			if !hasValue {
				if index+1 >= len(arguments) {
					return options, nil, fmt.Errorf("a value is required for '%s'", name)
				}
				index++
				value = arguments[index]
			}
			switch name {
			case "--profile":
				options.profile = value
			case "--api":
				options.api = value
			case "--ca-cert":
				options.caCert = value
			}
		default:
			rest = append(rest, argument)
		}
	}
	return options, rest, nil
}

// splitFlag 拆分 `--name=value`；裸 flag 返回 hasValue=false。
func splitFlag(argument string) (name, value string, hasValue bool) {
	if !strings.HasPrefix(argument, "--") {
		return argument, "", false
	}
	if cut := strings.IndexByte(argument, '='); cut >= 0 {
		return argument[:cut], argument[cut+1:], true
	}
	return argument, "", false
}

// parseURL 对齐上游 `api.parse()`：必须是 http/https 且有 host。
func parseURL(text string) (*url.URL, error) {
	parsed, err := url.Parse(text)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("invalid --api URL %q", text)
	}
	return parsed, nil
}
