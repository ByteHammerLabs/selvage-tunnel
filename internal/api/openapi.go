package api

import (
	_ "embed"
	"encoding/json"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// openapiUpstreamJSON is the upstream fixture, kept byte-for-byte for the
// parity anchor in contract_test.go.
//
//go:embed openapi.json
var openapiUpstreamJSON string

// openapiJSON is the default product response body.
var openapiJSON = openapiBody(protocol.DefaultBrand())

func openapiBody(brand protocol.Brand) string {
	var document map[string]any
	if err := json.Unmarshal([]byte(openapiUpstreamJSON), &document); err != nil {
		return openapiUpstreamJSON
	}
	info, ok := document["info"].(map[string]any)
	if !ok {
		return openapiUpstreamJSON
	}
	info["title"] = brand.OpenAPITitle
	encoded, err := json.Marshal(document)
	if err != nil {
		return openapiUpstreamJSON
	}
	return string(encoded)
}
