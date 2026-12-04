// Provides three DNS-01 challenge TXT record providers: Cloudflare, ChallTestSrv, and Exec.
//
// Boundary: only creates, deletes, and sweeps challenge records; it never issues certificates or holds state.
// It depends on internal/metrics (counters) and internal/clock (record age), and must not import internal/acme.
package dns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
)

type Kind string

const (
	// KindCloudflare uses the Cloudflare DNS API; the token must be able to change the zone.
	KindCloudflare Kind = "cloudflare"
	// KindChallTestSrv uses the pebble-challtestsrv management API for Pebble integration tests.
	KindChallTestSrv Kind = "challtestsrv"
	// KindExec runs `<hook> create|delete <name> <value>`; exit status 0 means success, and both sides must be idempotent.
	KindExec Kind = "exec"
)

// Provider is a DNS provider selected by Kind; only the matching fields are used.
type Provider struct {
	Kind   Kind
	HTTP   *http.Client
	API    string
	ZoneID string
	Token  string
	URL    string
	Hook   string
}

// NewCloudflare constructs the Cloudflare branch; a nil httpClient uses http.DefaultClient.
func NewCloudflare(httpClient *http.Client, api, zoneID, token string) Provider {
	return Provider{Kind: KindCloudflare, HTTP: client(httpClient), API: api, ZoneID: zoneID, Token: token}
}

// NewChallTestSrv constructs the ChallTestSrv branch; a nil httpClient uses http.DefaultClient.
func NewChallTestSrv(httpClient *http.Client, url string) Provider {
	return Provider{Kind: KindChallTestSrv, HTTP: client(httpClient), URL: url}
}

// NewExec constructs the Exec branch with the hook executable path.
func NewExec(hook string) Provider {
	return Provider{Kind: KindExec, Hook: hook}
}

func client(httpClient *http.Client) *http.Client {
	if httpClient != nil {
		return httpClient
	}
	return http.DefaultClient
}

// TxtRecord is a challenge TXT record: Name is the full name (`_acme-challenge.<host>`).
// ID is only available for Cloudflare (`Option<String>` becomes `*string`).
type TxtRecord struct {
	Name  string
	Value string
	ID    *string
}

// Listed is one TXT record from a Cloudflare listing.
type Listed struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Content   string `json:"content"`
	CreatedOn string `json:"created_on"`
}

// CreateTXT creates a TXT record with TTL 60.
// When an identical record already exists (left by an interrupted run), it is returned and later deleted like one we created.
func (provider *Provider) CreateTXT(ctx context.Context, name, value string) (TxtRecord, error) {
	switch provider.Kind {
	case KindCloudflare:
		return provider.createCloudflare(ctx, name, value)
	case KindChallTestSrv:
		return provider.createChallTestSrv(ctx, name, value)
	case KindExec:
		if err := runHook(ctx, provider.Hook, "create", name, value); err != nil {
			return TxtRecord{}, err
		}
		metrics.DNSRecord("created")
		return TxtRecord{Name: name, Value: value}, nil
	default:
		return TxtRecord{}, fmt.Errorf("unknown DNS provider kind %q", provider.Kind)
	}
}

// DeleteTXT never returns an error; failures only warn (sweep handles leftovers) and the result reports whether the record was deleted.
func (provider *Provider) DeleteTXT(ctx context.Context, record TxtRecord) bool {
	var deleted error
	switch provider.Kind {
	case KindCloudflare:
		id := record.ID
		if id == nil {
			found, err := provider.findTXT(ctx, record.Name, record.Value)
			if err != nil {
				slog.Default().Warn("failed to look up a challenge record", "error", err, "name", record.Name)
				found = nil
			}
			id = found
		}
		if id != nil {
			deleted = provider.deleteID(ctx, *id)
		}
	case KindChallTestSrv:
		deleted = provider.clearChallTestSrv(ctx, record.Name)
	case KindExec:
		deleted = runHook(ctx, provider.Hook, "delete", record.Name, record.Value)
	default:
		deleted = fmt.Errorf("unknown DNS provider kind %q", provider.Kind)
	}
	if deleted != nil {
		metrics.DNSRecord("delete_failed")
		slog.Default().Warn("failed to delete a challenge record", "error", deleted, "name", record.Name)
		return false
	}
	metrics.DNSRecord("deleted")
	return true
}

// asciiLower folds A-Z only; non-ASCII bytes are left alone.
func asciiLower(value string) string {
	lowered := []byte(value)
	for index, char := range lowered {
		if char >= 'A' && char <= 'Z' {
			lowered[index] = char + 'a' - 'A'
		}
	}
	return string(lowered)
}

// isASCIIAlnum reports whether value is an ASCII letter or digit.
func isASCIIAlnum(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
}

// errCreationFailed is the shared Cloudflare creation failure message.
var errCreationFailed = errors.New("DNS record creation failed")
