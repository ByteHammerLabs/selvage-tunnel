package client

import (
	"context"
	"net"
	"net/url"
	"testing"
)

func TestEnsureKeepsAValidCertificateWhileTheAPIIsUnreachable(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	base, _ := url.Parse("http://" + address)
	storage := NewStorage(t.TempDir())
	apiClient := NewClient(ClientOptions{API: base, Storage: storage})
	apiClient.api.SetRetryScale(1000)

	identity := &Identity{
		ID: "demo", Hostname: "demo.test", Token: "token", PrivateKey: "key",
		Certificate: "certificate", Chain: "", CertificateExpiry: "2099-01-01T00:00:00.000Z",
	}
	if err := storage.Save("default", identity); err != nil {
		t.Fatal(err)
	}
	ensured, err := apiClient.Ensure(context.Background(), "default")
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if ensured.Certificate != "certificate" {
		t.Fatalf("certificate = %q", ensured.Certificate)
	}

	identity.CertificateExpiry = "2020-01-01T00:00:00.000Z"
	if err := storage.Save("default", identity); err != nil {
		t.Fatal(err)
	}
	if _, err := apiClient.Ensure(context.Background(), "default"); err == nil {
		t.Fatal("Ensure succeeded with an expired certificate and unreachable API")
	}
}
