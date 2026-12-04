package acme

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeACME is a fake CA covering only the calls the acme client makes: directory /
// nonce / account / order / authorization / challenge / deactivate. It does not
// verify JWS; it returns fixed JSON by path and records requests.
type fakeACME struct {
	server        *httptest.Server
	mu            sync.Mutex
	identifiers   []string
	statuses      []string
	deactivated   []string
	challenges    []string
	challengeSeen chan string
}

func newFakeACME(t *testing.T, identifiers ...string) *fakeACME {
	t.Helper()
	fake := &fakeACME{
		identifiers:   append([]string{}, identifiers...),
		statuses:      make([]string, len(identifiers)),
		challengeSeen: make(chan string, 8),
	}
	for index := range fake.statuses {
		fake.statuses[index] = "pending"
	}
	fake.server = httptest.NewServer(http.HandlerFunc(fake.handle))
	t.Cleanup(fake.server.Close)
	return fake
}

func (fake *fakeACME) url(path string) string { return fake.server.URL + path }

func (fake *fakeACME) handle(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("replay-nonce", "test-nonce")
	switch {
	case request.URL.Path == "/directory":
		fake.writeJSON(writer, map[string]string{
			"newNonce":   fake.url("/new-nonce"),
			"newAccount": fake.url("/new-account"),
			"newOrder":   fake.url("/new-order"),
		})
	case request.URL.Path == "/new-nonce":
		writer.WriteHeader(http.StatusOK)
	case request.URL.Path == "/new-account":
		writer.Header().Set("location", fake.url("/account/1"))
		writer.WriteHeader(http.StatusCreated)
		_, _ = writer.Write([]byte("{}"))
	case request.URL.Path == "/new-order":
		writer.Header().Set("location", fake.url("/order/1"))
		fake.writeOrder(writer)
	case request.URL.Path == "/order/1":
		fake.writeOrder(writer)
	case strings.HasPrefix(request.URL.Path, "/authorize/"):
		fake.handleAuthorization(writer, request)
	case strings.HasPrefix(request.URL.Path, "/challenge/"):
		index := strings.TrimPrefix(request.URL.Path, "/challenge/")
		fake.mu.Lock()
		fake.challenges = append(fake.challenges, index)
		fake.mu.Unlock()
		select {
		case fake.challengeSeen <- index:
		default:
		}
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte("{}"))
	default:
		http.NotFound(writer, request)
	}
}

func (fake *fakeACME) writeOrder(writer http.ResponseWriter) {
	authorizations := make([]string, len(fake.identifiers))
	for index := range fake.identifiers {
		authorizations[index] = fake.url("/authorize/" + strconv.Itoa(index))
	}
	fake.writeJSON(writer, map[string]any{
		"status":         "pending",
		"authorizations": authorizations,
	})
}

func (fake *fakeACME) handleAuthorization(writer http.ResponseWriter, request *http.Request) {
	index, err := strconv.Atoi(strings.TrimPrefix(request.URL.Path, "/authorize/"))
	if err != nil || index < 0 || index >= len(fake.identifiers) {
		http.NotFound(writer, request)
		return
	}
	if request.Method == http.MethodPost {
		var envelope struct {
			Payload string `json:"payload"`
		}
		if json.NewDecoder(request.Body).Decode(&envelope) == nil {
			if payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload); err == nil && strings.Contains(string(payload), "deactivated") {
				fake.mu.Lock()
				fake.statuses[index] = "deactivated"
				fake.deactivated = append(fake.deactivated, fake.url("/authorize/"+strconv.Itoa(index)))
				fake.mu.Unlock()
				writer.WriteHeader(http.StatusOK)
				_, _ = writer.Write([]byte("{}"))
				return
			}
		}
	}
	fake.mu.Lock()
	status := fake.statuses[index]
	fake.mu.Unlock()
	fake.writeJSON(writer, map[string]any{
		"status":     status,
		"identifier": map[string]string{"value": fake.identifiers[index]},
		"challenges": []map[string]string{{
			"type":   "dns-01",
			"url":    fake.url("/challenge/" + strconv.Itoa(index)),
			"token":  "token-" + strconv.Itoa(index),
			"status": "pending",
		}},
	})
}

func (fake *fakeACME) writeJSON(writer http.ResponseWriter, value any) {
	writer.Header().Set("content-type", "application/json")
	_ = json.NewEncoder(writer).Encode(value)
}

// TestFakeACMEPlacesAnOrder self-tests the fake CA: placeOrder completes the order and both authorizations.
func TestFakeACMEPlacesAnOrder(t *testing.T) {
	fake := newFakeACME(t, "a.example.com", "b.example.com")
	jwk, err := GenerateAccountJWK()
	if err != nil {
		t.Fatalf("generate_account_jwk: %v", err)
	}
	key, err := accountKey(&jwk)
	if err != nil {
		t.Fatalf("account_key: %v", err)
	}
	origin, ok := parseOrigin(fake.server.URL)
	if !ok {
		t.Fatal("fake directory is not a valid origin")
	}
	session := &session{
		http:     fake.server.Client(),
		origin:   origin,
		key:      key,
		newNonce: fake.url("/new-nonce"),
	}
	orderURL, pending, err := placeOrder(context.Background(), session, fake.url("/new-order"), []string{"a.example.com"}, key.Thumbprint)
	if err != nil {
		t.Fatalf("placeOrder: %v", err)
	}
	if orderURL != fake.url("/order/1") {
		t.Fatalf("order URL = %q, want %q", orderURL, fake.url("/order/1"))
	}
	if len(pending) != 2 {
		t.Fatalf("pending = %d, want 2", len(pending))
	}
	for index, item := range pending {
		if item.Token != "token-"+strconv.Itoa(index) || item.Identifier != fake.identifiers[index] {
			t.Fatalf("pending[%d] = %+v", index, item)
		}
	}
}
