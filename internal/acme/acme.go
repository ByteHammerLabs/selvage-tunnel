// A small ACME (RFC 8555) client for DNS-01 issuance with external account
// binding (EAB, required by ZeroSSL).
//
// Boundary: one Issue call is one attempt: a new order, its challenges, finalizing
// with the tunnel CSR, and the certificate chain; jobs retries the whole attempt.
// An attempt only repeats safe requests: fetching a nonce, rejected nonces, and
// POST-as-GET reads. It depends on internal/dns, internal/retry, and internal/crypto.
package acme

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/dns"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/retry"
)

const (
	// requestTries is the maximum number of attempts for requests that are safe to repeat.
	requestTries = 3
	// requestRetryPause is the pause before repeating such a request; it doubles each time.
	requestRetryPause = 500 * time.Millisecond
	// authorizationPolls caps how many times an answered authorization is read.
	authorizationPolls = 60
	// orders is the number of orders per attempt: when an unusable authorization
	// left by a previous attempt ruins one order, the attempt places another.
	orders = 2
	// directoryTimeout is the timeout for fetching the directory.
	directoryTimeout = 30 * time.Second
	// nonceTimeout is the timeout for fetching a nonce.
	nonceTimeout = 30 * time.Second
	// requestTimeout is the timeout for a signed POST.
	requestTimeout = 60 * time.Second
	// orderPollLimit caps order status polling.
	orderPollLimit = 30
	// badNonceTries is the retry limit for rejected nonces (four requests including the first).
	badNonceTries    = 3
	problemBodyChars = 300
	// urlChars is how many URL characters are included in check_url errors.
	urlChars = 200
	// unreadableChars is how many body characters are included in parse errors.
	unreadableChars = 100
)

// Problem is the RFC 8555 §6.7 error response.
// It lives in internal/retry, which acme depends on.
type Problem = retry.Problem

// Transient is a failure expected to disappear on its own
// (a missing nonce, or an authorization the CA has not finished validating).
type Transient = retry.Transient

// ErrStopped reports that the attempt ended because the server is shutting down (after cleanup); it is not a failure.
var ErrStopped error = stopped{}

type stopped struct{}

// Error returns the display text for a stopped attempt.
func (stopped) Error() string {
	return "certificate issuance stopped: the server is shutting down"
}

// Config holds the directory, email, EAB credentials, account key JWK, and three polling parameters.
type Config struct {
	Directory             string
	Email                 string
	EABKID                *string
	EABHMACKey            *string
	AccountKeyJWK         *string
	DNSPropagationTimeout time.Duration
	AuthorizationPoll     time.Duration
	OrderPoll             time.Duration
}

// Issued is the leaf certificate and the rest of the chain (PEM), plus the leaf expiry.
type Issued struct {
	Certificate string
	Chain       string
	Expiry      string
}

// Challenge is the first challenge (the API shows it while issuance waits for DNS).
// Key is the TXT record value.
type Challenge struct {
	Token string
	Key   string
}

// Acme holds the configuration, HTTP client, optional DNS provider, registered account URL, and stop signal.
type Acme struct {
	config     Config
	http       *http.Client
	provider   *dns.Provider
	mu         sync.Mutex
	account    string
	registered bool
	ctx        context.Context
	cancel     context.CancelFunc
}

func New(config Config, httpClient *http.Client, provider *dns.Provider) *Acme {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Acme{config: config, http: httpClient, provider: provider, ctx: ctx, cancel: cancel}
}

// Stop ends running attempts and attempts started later: each deactivates its answered
// authorizations, deletes its challenge records, and exits with ErrStopped, leaving nothing in the zone.
func (a *Acme) Stop() {
	a.cancel()
}

// DNS returns the provider injected at construction.
func (a *Acme) DNS() *dns.Provider {
	return a.provider
}

// directory is the ACME directory document.
type directory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
}

// order is an ACME order.
type order struct {
	Status         string   `json:"status"`
	Authorizations []string `json:"authorizations"`
	Finalize       *string  `json:"finalize"`
	Certificate    *string  `json:"certificate"`
}

// authorization is an ACME authorization.
type authorization struct {
	Status     string          `json:"status"`
	Identifier identifier      `json:"identifier"`
	Challenges []acmeChallenge `json:"challenges"`
}

// identifier is an ACME identifier.
type identifier struct {
	Value string `json:"value"`
}

// acmeChallenge is an ACME challenge (the JSON field `type` is Kind in Go).
type acmeChallenge struct {
	Kind   string          `json:"type"`
	URL    string          `json:"url"`
	Token  string          `json:"token"`
	Status string          `json:"status"`
	Error  json.RawMessage `json:"error"`
}

// dnsChallenge returns the first dns-01 challenge.
func (a *authorization) dnsChallenge() (acmeChallenge, bool) {
	for _, challenge := range a.Challenges {
		if challenge.Kind == "dns-01" {
			return challenge, true
		}
	}
	return acmeChallenge{}, false
}

// errorDetail joins the error documents of all challenges into one line.
func (a *authorization) errorDetail() string {
	parts := make([]string, 0, len(a.Challenges))
	for _, challenge := range a.Challenges {
		if len(challenge.Error) == 0 {
			continue
		}
		kind := problemField(challenge.Error, "type")
		detail := problemField(challenge.Error, "detail")
		switch {
		case kind != "" && detail != "":
			parts = append(parts, kind+": "+detail)
		case kind == "" && detail == "":
			parts = append(parts, compactJSON(challenge.Error))
		default:
			parts = append(parts, kind+detail)
		}
	}
	return strings.Join(parts, "; ")
}

// pending is an authorization to answer in this attempt.
type pending struct {
	URL          string
	Identifier   string
	ChallengeURL string
	Token        string
	// Value is the TXT record value.
	Value string
}

// response is a response header and body.
type response struct {
	header http.Header
	body   []byte
}

// attemptOutcome is the result of an attempt, with the records and unsettled authorizations needed for cleanup.
type attemptOutcome struct {
	issued    *Issued
	err       error
	records   []dns.TxtRecord
	unsettled []pending
}

// Issue performs one issuance attempt. identifiers are the certificate names, csrPEM is the tunnel CSR,
// and onChallenge is called once when the first challenge is ready (only the first is reported).
func (a *Acme) Issue(
	ctx context.Context,
	identifiers []string,
	csrPEM string,
	onChallenge func(Challenge) error,
) (*Issued, error) {
	if a.config.EABKID == nil || a.config.EABHMACKey == nil {
		return nil, errors.New("ACME_EAB_KID and ACME_EAB_HMAC_KEY are required")
	}
	if a.provider == nil {
		return nil, errors.New("CLOUDFLARE_ZONE_ID and CLOUDFLARE_API_TOKEN are required")
	}
	if a.ctx.Err() != nil {
		return nil, ErrStopped
	}
	key, err := accountKey(a.config.AccountKeyJWK)
	if err != nil {
		return nil, err
	}
	origin, ok := parseOrigin(a.config.Directory)
	if !ok {
		return nil, errors.New("ACME_URL is not a URL")
	}
	directoryDocument, err := a.fetchDirectory(ctx)
	if err != nil {
		return nil, err
	}
	session := &session{
		http:     a.http,
		origin:   origin,
		key:      key,
		newNonce: directoryDocument.NewNonce,
	}
	if account := a.registeredAccount(); account != "" {
		session.kid = account
		session.hasKid = true
	}
	if !session.hasKid {
		binding, err := externalAccountBinding(key, *a.config.EABKID, *a.config.EABHMACKey, directoryDocument.NewAccount)
		if err != nil {
			return nil, err
		}
		payload, err := json.Marshal(accountRequest{
			Contact:                []string{"mailto:" + a.config.Email},
			ExternalAccountBinding: binding,
			TermsOfServiceAgreed:   true,
		})
		if err != nil {
			return nil, err
		}
		response, err := session.post(ctx, directoryDocument.NewAccount, payload)
		if err != nil {
			return nil, err
		}
		location, ok := headerValue(response.header, "location")
		if !ok {
			return nil, errors.New("ACME account has no location URL")
		}
		a.register(location)
		session.kid = location
		session.hasKid = true
	}

	orderURL, pendingList, err := placeOrder(ctx, session, directoryDocument.NewOrder, identifiers, key.Thumbprint)
	if err != nil {
		return nil, err
	}
	if len(pendingList) > 0 && onChallenge != nil {
		if err := onChallenge(Challenge{Token: pendingList[0].Token, Key: pendingList[0].Value}); err != nil {
			return nil, err
		}
	}

	// A hostname and its wildcard share a record name, and may share a token (the same value).
	wanted := make([]txtPair, 0, len(pendingList))
	for _, item := range pendingList {
		name := "_acme-challenge." + trimWildcardPrefix(item.Identifier)
		duplicate := false
		for _, existing := range wanted {
			if existing.name == name && existing.value == item.Value {
				duplicate = true
				break
			}
		}
		if !duplicate {
			wanted = append(wanted, txtPair{name: name, value: item.Value})
		}
	}

	// Answered (or possibly answered) challenges whose authorization has not reached a terminal
	// state: the CA may still be checking their records, so keep them published until each authorization is valid, invalid, or deactivated.
	var records []dns.TxtRecord
	var unsettled []pending
	attempt := func(attemptCtx context.Context) (*Issued, error) {
		for _, pair := range wanted {
			record, err := a.provider.CreateTXT(attemptCtx, pair.name, pair.value)
			if err != nil {
				return nil, fmt.Errorf("creating the DNS challenge record: %w", err)
			}
			records = append(records, record)
		}
		dns.WaitForPropagation(attemptCtx, a.http, records, a.config.DNSPropagationTimeout)
		for _, item := range pendingList {
			unsettled = append(unsettled, item)
			if _, err := session.post(attemptCtx, item.ChallengeURL, []byte("{}")); err != nil {
				return nil, err
			}
		}
		polls := 0
		for {
			index := 0
			for index < len(unsettled) {
				current := unsettled[index]
				response, err := session.get(attemptCtx, current.URL)
				if err != nil {
					return nil, err
				}
				var answer authorization
				if err := parseJSON(response.body, "authorization", &answer); err != nil {
					return nil, err
				}
				switch answer.Status {
				case "valid":
					unsettled = append(unsettled[:index], unsettled[index+1:]...)
				case "pending":
					index++
				default:
					detail := answer.errorDetail()
					unsettled = append(unsettled[:index], unsettled[index+1:]...)
					slog.Default().Warn("ACME authorization failed",
						"identifier", current.Identifier,
						"authorization", current.URL,
						"status", answer.Status,
						"error", detail)
					// The remaining pending authorizations are deactivated below; the next attempt starts over.
					if detail == "" {
						return nil, fmt.Errorf("ACME authorization for %s ended in %s", current.Identifier, answer.Status)
					}
					return nil, fmt.Errorf("ACME authorization for %s ended in %s: %s", current.Identifier, answer.Status, detail)
				}
			}
			if len(unsettled) == 0 {
				break
			}
			polls++
			if polls > authorizationPolls {
				for _, current := range unsettled {
					slog.Default().Warn("ACME authorization still pending; deactivating it so the next attempt gets a new one",
						"identifier", current.Identifier,
						"authorization", current.URL)
				}
				return nil, &retry.Transient{Message: "ACME authorization ended in pending"}
			}
			if err := sleep(attemptCtx, a.config.AuthorizationPoll); err != nil {
				return nil, err
			}
		}

		response, err := session.get(attemptCtx, orderURL)
		if err != nil {
			return nil, err
		}
		var placed order
		if err := parseJSON(response.body, "order", &placed); err != nil {
			return nil, err
		}
		for poll := 0; poll < orderPollLimit; poll++ {
			if placed.Status != "pending" {
				break
			}
			if err := sleep(attemptCtx, a.config.OrderPoll); err != nil {
				return nil, err
			}
			response, err := session.get(attemptCtx, orderURL)
			if err != nil {
				return nil, err
			}
			if err := parseJSON(response.body, "order", &placed); err != nil {
				return nil, err
			}
		}
		csr, ok := PEMDER(csrPEM)
		if !ok {
			return nil, errors.New("CSR is not PEM")
		}
		// An order already finalized by a previous attempt is not finalized again.
		if placed.Status == "ready" {
			if placed.Finalize == nil {
				return nil, errors.New("ACME order has no finalize URL")
			}
			finalizePayload, err := json.Marshal(finalizeRequest{CSR: crypto.Base64URL(csr)})
			if err != nil {
				return nil, err
			}
			if _, err := session.post(attemptCtx, *placed.Finalize, finalizePayload); err != nil {
				return nil, err
			}
			response, err := session.get(attemptCtx, orderURL)
			if err != nil {
				return nil, err
			}
			if err := parseJSON(response.body, "order", &placed); err != nil {
				return nil, err
			}
		}
		for poll := 0; poll < orderPollLimit; poll++ {
			if placed.Status != "processing" {
				break
			}
			if err := sleep(attemptCtx, a.config.OrderPoll); err != nil {
				return nil, err
			}
			response, err := session.get(attemptCtx, orderURL)
			if err != nil {
				return nil, err
			}
			if err := parseJSON(response.body, "order", &placed); err != nil {
				return nil, err
			}
		}
		var certificateURL string
		switch {
		case placed.Status == "valid" && placed.Certificate != nil:
			certificateURL = *placed.Certificate
		case placed.Status == "pending" || placed.Status == "processing":
			return nil, &retry.Transient{Message: "ACME order ended in " + placed.Status}
		default:
			return nil, fmt.Errorf("ACME order ended in %s", placed.Status)
		}
		response, err = session.get(attemptCtx, certificateURL)
		if err != nil {
			return nil, err
		}
		body := string(response.body)
		if !utf8.ValidString(body) {
			return nil, errors.New("ACME certificate response is not UTF-8")
		}
		issued, err := ChainFromPEM(body)
		if err != nil {
			return nil, err
		}
		if !certifiesKey(body, csr) {
			return nil, errors.New("ACME returned a certificate for another key")
		}
		return issued, nil
	}

	outcomeChannel := make(chan *attemptOutcome, 1)
	attemptCtx, cancelAttempt := context.WithCancel(ctx)
	defer cancelAttempt()
	go func() {
		issued, err := attempt(attemptCtx)
		outcomeChannel <- &attemptOutcome{issued: issued, err: err, records: records, unsettled: unsettled}
	}()

	var outcome *attemptOutcome
	select {
	case outcome = <-outcomeChannel:
	case <-a.ctx.Done():
		cancelAttempt()
		outcome = <-outcomeChannel
		outcome.issued = nil
		outcome.err = ErrStopped
	}

	// Pending authorizations are handed back to the next order unchanged, and their challenges
	// can stay in `processing` forever (ZeroSSL does this), so deactivate them first (RFC 8555 §7.5.2)
	// to get a fresh one; challenge records are deleted only when the CA can no longer check them.
	cleanupCtx := context.WithoutCancel(ctx)
	settled := true
	for _, item := range outcome.unsettled {
		if err := deactivate(cleanupCtx, session, item.URL); err != nil {
			slog.Default().Warn("deactivating an ACME authorization failed; keeping its challenge records",
				"error", err,
				"identifier", item.Identifier,
				"authorization", item.URL)
			settled = false
		}
	}
	// Otherwise the records are left to the DNS sweeper, when the CA can no longer check them.
	if settled {
		for _, record := range outcome.records {
			a.provider.DeleteTXT(cleanupCtx, record)
		}
	}
	if outcome.err == nil && outcome.issued != nil {
		slog.Default().Info("certificate issued", "identifiers", identifiers)
	}
	return outcome.issued, outcome.err
}

// txtPair is a (record name, record value) pair.
type txtPair struct {
	name  string
	value string
}

// accountRequest is the account registration payload; keys are in sorted order.
type accountRequest struct {
	Contact                []string        `json:"contact"`
	ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
	TermsOfServiceAgreed   bool            `json:"termsOfServiceAgreed"`
}

// identifierJSON is the identifier object in an order payload.
type identifierJSON struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// orderRequest is the order payload.
type orderRequest struct {
	Identifiers []identifierJSON `json:"identifiers"`
}

// finalizeRequest is the finalize payload.
type finalizeRequest struct {
	CSR string `json:"csr"`
}

// fetchDirectory fetches the directory with a 30s timeout and errors on a non-2xx status or unreadable JSON.
func (a *Acme) fetchDirectory(ctx context.Context) (directory, error) {
	requestCtx, cancel := context.WithTimeout(ctx, directoryTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, a.config.Directory, nil)
	if err != nil {
		return directory{}, fmt.Errorf("fetching the ACME directory: %w", err)
	}
	response, err := a.http.Do(request)
	if err != nil {
		return directory{}, fmt.Errorf("fetching the ACME directory: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode >= http.StatusBadRequest {
		return directory{}, &retry.HTTPError{Status: uint16(response.StatusCode)}
	}
	var document directory
	if err := json.NewDecoder(response.Body).Decode(&document); err != nil {
		return directory{}, fmt.Errorf("reading the ACME directory: %w", err)
	}
	return document, nil
}

// registeredAccount returns the registered account URL (JWS `kid`), or the empty string when not registered.
func (a *Acme) registeredAccount() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.registered {
		return ""
	}
	return a.account
}

func (a *Acme) register(location string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.account = location
	a.registered = true
}

// placeOrder places an order, reads its authorizations, and returns the order URL and pending items to answer.
// The CA may hand back authorizations from an old order for the same identifiers: valid ones are skipped,
// and an order with an item that cannot succeed is abandoned (the stuck authorization is deactivated first, to avoid reuse).
func placeOrder(
	ctx context.Context,
	session *session,
	newOrder string,
	identifiers []string,
	thumbprint string,
) (string, []pending, error) {
	identifiersPayload := make([]identifierJSON, 0, len(identifiers))
	for _, value := range identifiers {
		identifiersPayload = append(identifiersPayload, identifierJSON{Type: "dns", Value: value})
	}
	payload, err := json.Marshal(orderRequest{Identifiers: identifiersPayload})
	if err != nil {
		return "", nil, err
	}
	for attempt := 0; attempt < orders; attempt++ {
		response, err := session.post(ctx, newOrder, payload)
		if err != nil {
			return "", nil, err
		}
		orderURL, ok := headerValue(response.header, "location")
		if !ok {
			return "", nil, errors.New("ACME order has no location URL")
		}
		var placed order
		if err := parseJSON(response.body, "order", &placed); err != nil {
			return "", nil, err
		}
		pendingList := make([]pending, 0, len(placed.Authorizations))
		stale := make([]string, 0, len(placed.Authorizations))
		usable := true
		for _, url := range placed.Authorizations {
			response, err := session.get(ctx, url)
			if err != nil {
				return "", nil, err
			}
			var answer authorization
			if err := parseJSON(response.body, "authorization", &answer); err != nil {
				return "", nil, err
			}
			identifier := answer.Identifier.Value
			switch answer.Status {
			case "valid":
				continue
			case "pending":
			default:
				// invalid / deactivated / expired / revoked: this order can never become ready.
				slog.Default().Warn("ACME order has a failed authorization; placing a new order",
					"identifier", identifier,
					"authorization", url,
					"status", answer.Status,
					"error", answer.errorDetail())
				usable = false
				continue
			}
			challenge, ok := answer.dnsChallenge()
			if !ok {
				return "", nil, errors.New("ACME server did not offer dns-01")
			}
			// Every attempt settles the challenges it answered or deactivates the corresponding authorization, so a
			// challenge still being validated was left by an interrupted attempt (or an older server); that validation
			// may never finish, and the CA keeps returning it until it is deactivated.
			if challenge.Status != "" && challenge.Status != "pending" {
				slog.Default().Warn("ACME authorization was left with a challenge in progress; deactivating it",
					"identifier", identifier,
					"authorization", url,
					"challenge", challenge.Status,
					"error", answer.errorDetail())
				stale = append(stale, url)
				usable = false
				continue
			}
			keyAuthorization := challenge.Token + "." + thumbprint
			sum := sha256.Sum256([]byte(keyAuthorization))
			pendingList = append(pendingList, pending{
				URL:          url,
				Identifier:   identifier,
				ChallengeURL: challenge.URL,
				Token:        challenge.Token,
				Value:        crypto.Base64URL(sum[:]),
			})
		}
		if usable {
			return orderURL, pendingList, nil
		}
		// Its unanswered authorizations are fine for the next order.
		for _, url := range stale {
			if err := deactivate(ctx, session, url); err != nil {
				return "", nil, err
			}
		}
	}
	return "", nil, &retry.Transient{Message: "ACME server kept handing out authorizations that cannot succeed"}
}

// deactivate deactivates an authorization (RFC 8555 §7.5.2), making the CA stop validating it
// and issue a new one. Nothing needs to be done if it reached a terminal state meanwhile.
func deactivate(ctx context.Context, session *session, target string) error {
	_, err := session.post(ctx, target, []byte(`{"status":"deactivated"}`))
	if err == nil {
		slog.Default().Info("deactivated an ACME authorization", "authorization", target)
		return nil
	}
	response, getErr := session.get(ctx, target)
	if getErr != nil {
		return getErr
	}
	var answer authorization
	if parseErr := parseJSON(response.body, "authorization", &answer); parseErr != nil {
		return parseErr
	}
	if answer.Status == "pending" {
		return fmt.Errorf("deactivating an ACME authorization: %w", err)
	}
	return nil
}

// session is the context for signed requests within one issuance attempt.
type session struct {
	http *http.Client
	// origin is the directory's scheme, host, and port: requests go only here, whatever URL the CA returns.
	origin   origin
	key      *key
	newNonce string
	nonce    string
	hasNonce bool
	kid      string
	hasKid   bool
}

// freshNonce returns the nonce left by the last response, or fetches a new one.
// ZeroSSL's proxy sometimes answers without a nonce (and with an error status), so retry
// shortly: HEAD first, then GET (RFC 8555 §7.2).
func (s *session) freshNonce(ctx context.Context) (string, error) {
	if s.hasNonce {
		nonce := s.nonce
		s.nonce = ""
		s.hasNonce = false
		return nonce, nil
	}
	if err := s.checkURL(s.newNonce); err != nil {
		return "", err
	}
	pause := requestRetryPause
	last := ""
	for attempt := 1; attempt <= requestTries; attempt++ {
		method := http.MethodHead
		if attempt > 1 {
			method = http.MethodGet
		}
		nonce, status, err := s.nonceRequest(ctx, method)
		if err == nil && nonce != "" {
			return nonce, nil
		}
		if err != nil {
			last = ": " + err.Error()
		} else {
			last = fmt.Sprintf(" (HTTP %d)", status)
		}
		if attempt < requestTries {
			if sleepErr := sleep(ctx, pause); sleepErr != nil {
				return "", sleepErr
			}
			pause *= 2
		}
	}
	return "", &retry.Transient{Message: "ACME server returned no nonce" + last}
}

// nonceRequest performs one nonce request and returns the replay-nonce and status code.
func (s *session) nonceRequest(ctx context.Context, method string) (string, int, error) {
	requestCtx, cancel := context.WithTimeout(ctx, nonceTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, method, s.newNonce, nil)
	if err != nil {
		return "", 0, err
	}
	response, err := s.http.Do(request)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, response.Body)
	nonce, _ := headerValue(response.Header, "replay-nonce")
	return nonce, response.StatusCode, nil
}

// get is a POST-as-GET read; transient failures (proxy 502s, reset connections) are retried,
// because reading twice is harmless.
func (s *session) get(ctx context.Context, target string) (*response, error) {
	pause := requestRetryPause
	attempt := 1
	for {
		result, err := s.post(ctx, target, nil)
		if err == nil {
			return result, nil
		}
		if attempt < requestTries && retry.Classify(err).Kind == retry.KindTransient {
			if sleepErr := sleep(ctx, pause); sleepErr != nil {
				return nil, sleepErr
			}
			pause *= 2
			attempt++
			continue
		}
		return nil, err
	}
}

// post performs a signed POST; a nil payload makes it a POST-as-GET.
// A rejected nonce is retried with the fresh nonce in the rejection response (servers may do this at any time).
func (s *session) post(ctx context.Context, target string, payload []byte) (*response, error) {
	attempt := 0
	if err := s.checkURL(target); err != nil {
		return nil, err
	}
	for {
		attempt++
		nonce, err := s.freshNonce(ctx)
		if err != nil {
			return nil, err
		}
		body, err := s.sign(target, nonce, payload)
		if err != nil {
			return nil, err
		}
		requestCtx, cancel := context.WithTimeout(ctx, requestTimeout)
		request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, target, bytes.NewReader([]byte(body)))
		if err != nil {
			cancel()
			return nil, fmt.Errorf("ACME request to %s failed: %w", target, err)
		}
		request.Header.Set("Content-Type", "application/jose+json")
		reply, err := s.http.Do(request)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("ACME request to %s failed: %w", target, err)
		}
		status := reply.StatusCode
		headers := reply.Header.Clone()
		s.setNonce(headers)
		data, readErr := io.ReadAll(reply.Body)
		_ = reply.Body.Close()
		cancel()
		if readErr != nil {
			return nil, fmt.Errorf("ACME request to %s failed: %w", target, readErr)
		}
		if status < http.StatusBadRequest {
			return &response{header: headers, body: data}, nil
		}
		kind := problemField(data, "type")
		if strings.HasSuffix(kind, ":badNonce") && attempt <= badNonceTries {
			continue
		}
		detail := problemField(data, "detail")
		text := string(data)
		message := ""
		if detail == "" {
			message = fmt.Sprintf("ACME request to %s failed", target)
		} else {
			message = kind + ": " + detail
		}
		message = fmt.Sprintf("%s | HTTP %d | %s", message, status, firstChars(text, problemBodyChars))
		return nil, &retry.Problem{
			Status:     uint16(status),
			Kind:       kind,
			RetryAfter: retryAfter(headers),
			Message:    message,
		}
	}
}

// setNonce stores the replay-nonce from the response headers (clearing it when absent).
func (s *session) setNonce(headers http.Header) {
	nonce, ok := headerValue(headers, "replay-nonce")
	s.nonce = nonce
	s.hasNonce = ok
}

// checkURL rejects URLs outside the directory origin (an HTTPS directory only allows HTTPS).
func (s *session) checkURL(target string) error {
	if parsed, ok := parseOrigin(target); ok && parsed == s.origin {
		return nil
	}
	return fmt.Errorf("the ACME server named a URL outside its directory's origin: %s", firstChars(target, urlChars))
}

// sign builds an ES256 JWS: `kid` in the protected header when known, otherwise `jwk`;
// a nil payload becomes the empty string (POST-as-GET), and the signature input is `{protected}.{payload}`.
func (s *session) sign(target, nonce string, payload []byte) (string, error) {
	var protected []byte
	var err error
	if s.hasKid {
		protected, err = json.Marshal(protectedWithKID{Alg: "ES256", KID: s.kid, Nonce: nonce, URL: target})
	} else {
		protected, err = json.Marshal(protectedWithJWK{Alg: "ES256", JWK: s.key.JWK, Nonce: nonce, URL: target})
	}
	if err != nil {
		return "", err
	}
	protectedText := crypto.Base64URL(protected)
	payloadText := ""
	if payload != nil {
		payloadText = crypto.Base64URL(payload)
	}
	signature, err := s.key.sign(protectedText + "." + payloadText)
	if err != nil {
		return "", errors.New("signing an ACME request failed")
	}
	envelope, err := json.Marshal(jws{
		Payload:   payloadText,
		Protected: protectedText,
		Signature: crypto.Base64URL(signature),
	})
	if err != nil {
		return "", err
	}
	return string(envelope), nil
}

// parseJSON treats a 2xx response with unreadable JSON as transient, since a struggling proxy may sit in front of the CA.
func parseJSON(body []byte, what string, target any) error {
	if err := json.Unmarshal(body, target); err != nil {
		return &retry.Transient{
			Message: fmt.Sprintf("ACME %s response could not be read (%s): %s",
				what, err, firstChars(string(body), unreadableChars)),
		}
	}
	return nil
}

// problemField returns a string field of a problem document, or the empty string when the
// document is unreadable or the field is not a string.
func problemField(body []byte, field string) string {
	var document map[string]json.RawMessage
	if err := json.Unmarshal(body, &document); err != nil {
		return ""
	}
	raw, ok := document[field]
	if !ok {
		return ""
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	return value
}

// The wire form does not escape `<`/`>`/`&` or U+2028/U+2029; encoding/json escapes both.
func compactJSON(body []byte) string {
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		return string(body)
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return string(body)
	}
	compact := strings.TrimSuffix(buffer.String(), "\n")
	compact = strings.ReplaceAll(compact, `\u2028`, "\u2028")
	return strings.ReplaceAll(compact, `\u2029`, "\u2029")
}

// headerValue returns a response header value when it can be represented as a string.
func headerValue(headers http.Header, name string) (string, bool) {
	value := headers.Get(name)
	if value == "" {
		return "", false
	}
	return value, true
}

// retryAfter parses the Retry-After header as trimmed seconds; no value means none.
func retryAfter(headers http.Header) *time.Duration {
	value, ok := headerValue(headers, "retry-after")
	if !ok {
		return nil
	}
	seconds, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
	if err != nil {
		return nil
	}
	after := time.Duration(seconds) * time.Second
	return &after
}

func firstChars(text string, limit int) string {
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	return string(runes[:limit])
}

// trimWildcardPrefix removes repeated `*.` prefixes, not just one.
func trimWildcardPrefix(value string) string {
	for strings.HasPrefix(value, "*.") {
		value = value[2:]
	}
	return value
}

// origin compares a URL by scheme, host, and effective port.
type origin struct {
	scheme string
	host   string
	port   string
}

// parseOrigin parses a comparable origin; it fails without a scheme or host
// (so `not a url` and `file:///...` can never equal the directory origin).
func parseOrigin(raw string) (origin, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return origin{}, false
	}
	scheme := strings.ToLower(parsed.Scheme)
	port := parsed.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return origin{scheme: scheme, host: strings.ToLower(parsed.Hostname()), port: port}, true
}

// sleep is a pause that can be interrupted by ctx.
func sleep(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
