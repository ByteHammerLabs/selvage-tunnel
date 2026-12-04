package client

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/testconfig"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

func TestClientUsesBrandUserAgent(t *testing.T) {
	base, _ := url.Parse("http://127.0.0.1:1")
	upstream, err := protocol.LoadBrand(func(key string) (string, bool) {
		if key == "BRAND_PROFILE" {
			return testconfig.Get().Brand.Upstream.Profile, true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("LoadBrand(compatibility profile): %v", err)
	}
	apiClient := NewClient(ClientOptions{API: base, Brand: &upstream, Storage: NewStorage(t.TempDir())})
	if got := apiClient.API().UserAgent(); got != upstream.UserAgentFor(Version) {
		t.Fatalf("compatibility user agent = %q", got)
	}
	def := protocol.DefaultBrand()
	apiClient = NewClient(ClientOptions{API: base, Brand: &def, Storage: NewStorage(t.TempDir())})
	if got := apiClient.API().UserAgent(); got != def.UserAgentFor(Version) {
		t.Fatalf("default user agent = %q", got)
	}
	apiClient = NewClient(ClientOptions{API: base, Brand: &def, Storage: NewStorage(t.TempDir()), UserAgent: "custom/1"})
	if got := apiClient.API().UserAgent(); got != "custom/1" {
		t.Fatalf("override user agent = %q", got)
	}
}

func TestClientBrandStorageRoot(t *testing.T) {
	upstream, err := protocol.LoadBrand(func(key string) (string, bool) {
		if key == "BRAND_PROFILE" {
			return testconfig.Get().Brand.Upstream.Profile, true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("LoadBrand(compatibility profile): %v", err)
	}
	apiClient := NewClient(ClientOptions{API: &url.URL{Scheme: "http", Host: "example.test"}, Brand: &upstream})
	storageDir := testconfig.Get().Brand.Upstream.StorageDir
	if got := apiClient.Storage().Root(); got == "" || got[len(got)-len(storageDir):] != storageDir {
		t.Fatalf("storage root = %q", got)
	}
}

func TestClientWithoutAPIReportsTypedError(t *testing.T) {
	t.Setenv("BRAND_PROFILE", "")
	t.Setenv("BRAND_FILE", "")
	apiClient := NewClient(ClientOptions{Storage: NewStorage(t.TempDir())})
	_, err := apiClient.Create(context.Background(), "default", nil)
	var noAPI *NoAPIError
	if !errors.As(err, &noAPI) {
		t.Fatalf("Create error = %v, want *NoAPIError", err)
	}
}
