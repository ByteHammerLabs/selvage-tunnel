package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

// TestOpenAPIUsesDefaultBrandWhenAppBrandIsZero guards the handler against
// serializing an empty title when App is constructed without an explicit Brand.
func TestOpenAPIUsesDefaultBrandWhenAppBrandIsZero(t *testing.T) {
	server := httptest.NewServer(&App{})
	defer server.Close()

	response, err := http.Get(server.URL + "/openapi.json")
	if err != nil {
		t.Fatalf("GET /openapi.json: %v", err)
	}
	defer response.Body.Close()

	var document struct {
		Info struct {
			Title string `json:"title"`
		} `json:"info"`
	}
	if err := json.NewDecoder(response.Body).Decode(&document); err != nil {
		t.Fatalf("decoding the OpenAPI document: %v", err)
	}
	if want := protocol.DefaultBrand().OpenAPITitle; document.Info.Title != want {
		t.Fatalf("openapi title = %q, want %q", document.Info.Title, want)
	}
}
