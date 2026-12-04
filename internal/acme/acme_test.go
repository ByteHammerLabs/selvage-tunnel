package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/dns"
)

// TestRequestsGoOnlyToTheDirectorysOrigin 移植上游 `acme.rs::requests_go_only_to_the_directorys_origin`。
func TestRequestsGoOnlyToTheDirectorysOrigin(t *testing.T) {
	jwk, err := GenerateAccountJWK()
	if err != nil {
		t.Fatalf("generate_account_jwk: %v", err)
	}
	key, err := accountKey(&jwk)
	if err != nil {
		t.Fatalf("account_key: %v", err)
	}
	directoryOrigin, ok := parseOrigin("https://acme.zerossl.com/v2/DV90")
	if !ok {
		t.Fatal("parseOrigin rejected the directory URL")
	}
	session := &session{
		origin:   directoryOrigin,
		key:      key,
		newNonce: "https://acme.zerossl.com/v2/DV90/newNonce",
	}
	for _, target := range []string{
		"https://acme.zerossl.com/v2/DV90/order/1",
		"https://acme.zerossl.com:443/v2/DV90/authz/2",
	} {
		if err := session.checkURL(target); err != nil {
			t.Fatalf("%s: %v", target, err)
		}
	}
	for _, target := range []string{
		"http://acme.zerossl.com/v2/DV90/order/1",
		"https://169.254.169.254/latest/meta-data",
		"http://[fdaa::1]:9000/internal/tunnel/x/routes",
		"https://acme.zerossl.com.evil.example/",
		"https://acme.zerossl.com:8443/",
		"file:///etc/passwd",
		"not a url",
	} {
		if err := session.checkURL(target); err == nil {
			t.Fatalf("%s was accepted", target)
		}
	}
}

// TestReadsGeneratedAccountKeys 移植上游 `acme.rs::reads_generated_account_keys`。
func TestReadsGeneratedAccountKeys(t *testing.T) {
	jwk, err := GenerateAccountJWK()
	if err != nil {
		t.Fatalf("generate_account_jwk: %v", err)
	}
	key, err := accountKey(&jwk)
	if err != nil {
		t.Fatalf("account_key: %v", err)
	}
	if len(key.Thumbprint) != 43 {
		t.Fatalf("thumbprint length = %d, want 43", len(key.Thumbprint))
	}
	rsa := `{"kty":"RSA"}`
	if _, err := accountKey(&rsa); err == nil {
		t.Fatal("account_key accepted an RSA JWK")
	}
	_, err = accountKey(nil)
	if err == nil {
		t.Fatal("account_key accepted a missing JWK")
	}
	if got := err.Error(); got != "ACME_ACCOUNT_KEY_JWK is not a P-256 private JWK" {
		t.Fatalf("error = %q, want %q", got, "ACME_ACCOUNT_KEY_JWK is not a P-256 private JWK")
	}
}

// TestFormatsChainsLikeTheWorker 移植上游 `acme.rs::formats_chains_like_the_worker`。
func TestFormatsChainsLikeTheWorker(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "a.test"},
		DNSNames:     []string{"a.test"},
		NotBefore:    time.Unix(0, 0).UTC(),
		NotAfter:     time.Unix(1893456000, 0).UTC(),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatalf("creating a certificate: %v", err)
	}
	certificatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	combined := certificatePEM + "\n" + certificatePEM
	issued, err := ChainFromPEM(combined)
	if err != nil {
		t.Fatalf("chain_from_pem: %v", err)
	}
	if !strings.HasPrefix(issued.Certificate, "-----BEGIN CERTIFICATE-----\n") {
		t.Fatalf("certificate does not start with a PEM header: %q", issued.Certificate)
	}
	if !strings.HasSuffix(issued.Certificate, "\n-----END CERTIFICATE-----") {
		t.Fatalf("certificate does not end with a PEM footer: %q", issued.Certificate)
	}
	if issued.Chain != issued.Certificate {
		t.Fatalf("chain = %q, want the leaf again", issued.Chain)
	}
	if !strings.HasSuffix(issued.Expiry, ".000Z") {
		t.Fatalf("expiry = %q, want an ISO timestamp", issued.Expiry)
	}
}

// TestCompactJSONMatchesSerdeEscaping 对齐上游 `acme.rs:117-132` 的 `Value::to_string()`：
// serde_json 不转义 `<`/`>`/`&`，也不转义 U+2028/U+2029。
func TestCompactJSONMatchesSerdeEscaping(t *testing.T) {
	input := []byte(`{"z":"<&>","a":"\u2028"}`)
	want := "{\"a\":\"\u2028\",\"z\":\"<&>\"}"
	if got := compactJSON(input); got != want {
		t.Fatalf("compactJSON = %q, want %q", got, want)
	}
}

// TestSignsES256AsRawRS 对齐上游 `acme.rs:694-706`：签名是 64 字节 raw r||s。
func TestSignsES256AsRawRS(t *testing.T) {
	jwk, err := GenerateAccountJWK()
	if err != nil {
		t.Fatalf("generate_account_jwk: %v", err)
	}
	key, err := accountKey(&jwk)
	if err != nil {
		t.Fatalf("account_key: %v", err)
	}
	input := "post-as-get"
	signature, err := key.sign(input)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if len(signature) != 64 {
		t.Fatalf("signature length = %d, want 64", len(signature))
	}
	digest := sha256.Sum256([]byte(input))
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	if !ecdsa.Verify(&key.Pair.PublicKey, digest[:], r, s) {
		t.Fatal("signature does not verify")
	}
}

// TestFirstCharsCountsCharacters 对齐上游 `acme.rs:659` 的 `chars().take(300)`。
func TestFirstCharsCountsCharacters(t *testing.T) {
	got := firstChars(strings.Repeat("边", 301), 300)
	if len([]rune(got)) != 300 || len(got) != 900 {
		t.Fatalf("firstChars length = %d runes / %d bytes, want 300 / 900", len([]rune(got)), len(got))
	}
	if got != strings.Repeat("边", 300) {
		t.Fatal("firstChars did not return the first 300 characters")
	}
}

func newFakeAcmeClient(t *testing.T, fake *fakeACME, provider *dns.Provider, authorizationPoll time.Duration) *Acme {
	t.Helper()
	jwk, err := GenerateAccountJWK()
	if err != nil {
		t.Fatalf("generate_account_jwk: %v", err)
	}
	kid := "test-kid"
	hmacKey := base64.RawURLEncoding.EncodeToString([]byte("secret"))
	return New(Config{
		Directory:             fake.url("/directory"),
		Email:                 "ops@example.test",
		EABKID:                &kid,
		EABHMACKey:            &hmacKey,
		AccountKeyJWK:         &jwk,
		DNSPropagationTimeout: 0,
		AuthorizationPoll:     authorizationPoll,
		OrderPoll:             time.Second,
	}, fake.server.Client(), provider)
}

// TestIssueReportsOnlyTheFirstChallenge 对齐上游 `acme.rs:274-280`：
// 两条 pending authorization 只把第一条交给回调。
func TestIssueReportsOnlyTheFirstChallenge(t *testing.T) {
	fake := newFakeACME(t, "a.example.com", "b.example.com")
	provider := dns.NewChallTestSrv(fake.server.Client(), fake.url("/dns"))
	client := newFakeAcmeClient(t, fake, &provider, time.Second)
	sentinel := errors.New("stop after the first challenge")
	calls := 0
	var received Challenge
	_, err := client.Issue(context.Background(), []string{"a.example.com", "b.example.com"}, "unused", func(challenge Challenge) error {
		calls++
		received = challenge
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Issue error = %v, want the callback sentinel", err)
	}
	if calls != 1 {
		t.Fatalf("challenge callbacks = %d, want 1", calls)
	}
	if received.Token != "token-0" {
		t.Fatalf("challenge token = %q, want token-0", received.Token)
	}
}

// TestStopDeactivatesAndDeletesBeforeStopped 对齐上游 `acme.rs:412-437`：
// Stop 后先反激活 unsettled authorization，再删除挑战记录，最后返回 ErrStopped。
func TestStopDeactivatesAndDeletesBeforeStopped(t *testing.T) {
	fake := newFakeACME(t, "a.example.com")
	var mu sync.Mutex
	var created, cleared []string
	dnsServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload map[string]string
		_ = json.NewDecoder(request.Body).Decode(&payload)
		mu.Lock()
		switch request.URL.Path {
		case "/set-txt":
			created = append(created, payload["host"])
		case "/clear-txt":
			cleared = append(cleared, payload["host"])
		}
		mu.Unlock()
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte("{}"))
	}))
	defer dnsServer.Close()
	provider := dns.NewChallTestSrv(dnsServer.Client(), dnsServer.URL)
	client := newFakeAcmeClient(t, fake, &provider, 10*time.Second)

	stopped := make(chan error, 1)
	go func() {
		_, err := client.Issue(context.Background(), []string{"a.example.com"}, "unused", nil)
		stopped <- err
	}()
	select {
	case <-fake.challengeSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("the challenge was not posted")
	}
	client.Stop()
	select {
	case err := <-stopped:
		if !errors.Is(err, ErrStopped) {
			t.Fatalf("Issue error = %v, want ErrStopped", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Issue did not return after Stop")
	}

	fake.mu.Lock()
	deactivated := append([]string{}, fake.deactivated...)
	fake.mu.Unlock()
	if len(deactivated) != 1 || deactivated[0] != fake.url("/authorize/0") {
		t.Fatalf("deactivated = %v, want [%s]", deactivated, fake.url("/authorize/0"))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(created) != 1 || !strings.HasPrefix(created[0], "_acme-challenge.a.example.com") {
		t.Fatalf("created = %v, want the challenge TXT record", created)
	}
	if len(cleared) != 1 || !strings.HasPrefix(cleared[0], "_acme-challenge.a.example.com") {
		t.Fatalf("cleared = %v, want the challenge TXT record", cleared)
	}
}
