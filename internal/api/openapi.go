package api

import (
	_ "embed"
	"encoding/json"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// The embedded base document is verified byte-for-byte by contract_test.go.
//
//go:embed openapi.json
var openapiBaseJSON string

// openapiJSON is the default product response body.
var openapiJSON = openapiBody(protocol.DefaultBrand())

func openapiBody(brand protocol.Brand) string {
	var document map[string]any
	if err := json.Unmarshal([]byte(openapiBaseJSON), &document); err != nil {
		return openapiBaseJSON
	}
	info, ok := document["info"].(map[string]any)
	if !ok {
		return openapiBaseJSON
	}
	info["title"] = brand.OpenAPITitle
	encoded, err := json.Marshal(document)
	if err != nil {
		return openapiBaseJSON
	}
	return string(encoded)
}
