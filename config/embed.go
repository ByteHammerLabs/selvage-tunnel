// Package config exposes the product configuration compiled into the binary.
// The JSON file is shared by the Go and TypeScript implementations; it is not
// internal application configuration (see internal/config for that).
package config

import (
	"bytes"
	_ "embed"
)

// brandJSON is the embedded config/brand.json. pkg/protocol parses and
// validates it; BRAND_FILE can replace it at runtime.
//
//go:embed brand.json
var brandJSON []byte

// BrandJSON returns a defensive copy of the embedded brand configuration.
func BrandJSON() []byte { return bytes.Clone(brandJSON) }
