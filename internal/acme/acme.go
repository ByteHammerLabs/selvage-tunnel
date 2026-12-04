// 一个用于 DNS-01 签发、带外部账户绑定（EAB，ZeroSSL 要求）的小型 ACME（RFC 8555）客户端。
//
// 边界：一次 Issue 就是一次尝试——新订单、它的挑战、用隧道 CSR 做 finalize、证书链；
// 整次尝试的重试由 jobs 负责（见 retry.rs）。一次尝试只重复那些可安全重复的请求：
// 取 nonce、被拒的 nonce、以及 POST-as-GET 读取。
//
// 依赖 internal/dns（provider 与传播等待）、internal/retry（失败分类）、internal/crypto（base64url）、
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
	// requestTries 对齐上游 `REQUEST_TRIES`：一次尝试里可安全重复的请求最多试这么多次。
	requestTries = 3
	// requestRetryPause 对齐上游 `REQUEST_RETRY_PAUSE`：重复这类请求前的停顿，每次翻倍。
	requestRetryPause = 500 * time.Millisecond
	// authorizationPolls 对齐上游 `AUTHORIZATION_POLLS`：answered authorization 的读取次数上限。
	authorizationPolls = 60
	// orders 对齐上游 `ORDERS`：一次尝试的订单数——被上一次尝试留下的不可用 authorization 毁掉
	// 一个订单后，再来一个新订单。
	orders = 2
	// directoryTimeout 对齐上游取目录的 `.timeout(Duration::from_secs(30))`。
	directoryTimeout = 30 * time.Second
	// nonceTimeout 对齐上游取 nonce 的 `.timeout(Duration::from_secs(30))`。
	nonceTimeout = 30 * time.Second
	// requestTimeout 对齐上游签名 POST 的 `.timeout(Duration::from_secs(60))`。
	requestTimeout = 60 * time.Second
	// orderPollLimit 对齐上游订单状态轮询的内联字面量 `0..30`。
	orderPollLimit = 30
	// badNonceTries 对齐上游 `attempt <= 3`：被拒 nonce 的重试上限（含首次共 4 次请求）。
	badNonceTries    = 3
	problemBodyChars = 300
	// urlChars 对齐上游 `check_url` 报错里 URL 的 `chars().take(200)`。
	urlChars = 200
	// unreadableChars 对齐上游 `parse` 报错里 body 的 `chars().take(100)`。
	unreadableChars = 100
)

// Problem 对齐上游 `pub struct Problem`（RFC 8555 §6.7 的错误响应）。
// 字段与文案逐条照搬；D35 记录它落在 internal/retry（acme → retry 单向依赖）。
type Problem = retry.Problem

// Transient 对齐上游 `pub struct Transient`：预期会自行消失的失败
// （缺 nonce、CA 还没验证完的 authorization）。
type Transient = retry.Transient

// ErrStopped 对齐上游 `Stopped`：这次尝试因服务器停机而结束（已清理），不是失败。
var ErrStopped error = stopped{}

type stopped struct{}

// Error 返回上游 `Stopped` 的 Display 文案，逐字一致。
func (stopped) Error() string {
	return "certificate issuance stopped: the server is shutting down"
}

// Config 对齐上游 `pub struct AcmeConfig`：目录、邮箱、EAB 凭据、账户私钥 JWK 与三个轮询参数。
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

// Issued 对齐上游 `pub struct Issued`：叶子证书与链上其余证书（PEM），以及叶子的过期时间。
type Issued struct {
	Certificate string
	Chain       string
	Expiry      string
}

// Challenge 对齐上游 `pub struct Challenge`：首个挑战（签发等 DNS 时 API 展示它）。
// Key 是 TXT 记录值（上游把 `Pending.value` 叫 key）。
type Challenge struct {
	Token string
	Key   string
}

// Acme 对齐上游 `pub struct Acme`：配置、HTTP 客户端、可选的 DNS provider、已注册的账户 URL 与停机信号。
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

// Stop 对齐上游 `Acme::stop`：结束在跑的尝试与之后开始的尝试（各自先反激活已应答的 authorization、
// 删除挑战记录，再以 ErrStopped 退出），使停机后 zone 里什么都不留。
func (a *Acme) Stop() {
	a.cancel()
}

// DNS 对齐上游 `Acme::dns`：返回构造时注入的 provider。
func (a *Acme) DNS() *dns.Provider {
	return a.provider
}

// Directory 对齐上游 `struct Directory`（`serde(rename_all = "camelCase")`）。
type directory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
}

// Order 对齐上游 `struct Order`。
type order struct {
	Status         string   `json:"status"`
	Authorizations []string `json:"authorizations"`
	Finalize       *string  `json:"finalize"`
	Certificate    *string  `json:"certificate"`
}

// Authorization 对齐上游 `struct Authorization`。
type authorization struct {
	Status     string          `json:"status"`
	Identifier identifier      `json:"identifier"`
	Challenges []acmeChallenge `json:"challenges"`
}

// Identifier 对齐上游 `struct Identifier`。
type identifier struct {
	Value string `json:"value"`
}

// AcmeChallenge 对齐上游 `struct AcmeChallenge`（`type` 在 Go 侧叫 Kind）。
type acmeChallenge struct {
	Kind   string          `json:"type"`
	URL    string          `json:"url"`
	Token  string          `json:"token"`
	Status string          `json:"status"`
	Error  json.RawMessage `json:"error"`
}

// dnsChallenge 对齐上游 `Authorization::dns_challenge`：取第一个 `dns-01` 挑战。
func (a *authorization) dnsChallenge() (acmeChallenge, bool) {
	for _, challenge := range a.Challenges {
		if challenge.Kind == "dns-01" {
			return challenge, true
		}
	}
	return acmeChallenge{}, false
}

// errorDetail 对齐上游 `Authorization::error_detail`：把各挑战的错误文档拼成一行。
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

// pending 对齐上游 `struct Pending`：本次尝试要应答的一个待处理 authorization。
type pending struct {
	URL          string
	Identifier   string
	ChallengeURL string
	Token        string
	// Value 是 TXT 记录值（上游字段名 `value`）。
	Value string
}

// response 对齐上游 `struct Response`：响应头与响应体。
type response struct {
	header http.Header
	body   []byte
}

// attemptOutcome 是一次尝试的结果，连同清理所需的记录与未结算 authorization。
type attemptOutcome struct {
	issued    *Issued
	err       error
	records   []dns.TxtRecord
	unsettled []pending
}

// Issue 对齐上游 `Acme::issue`：一次签发尝试。identifiers 是证书名，csrPEM 是隧道 CSR，
// onChallenge 在首个挑战就绪时被调用一次（上游只报第一个）。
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

	// 主机名与它的 wildcard 共享一个记录名，也可能共享一个 token（即同一个值）。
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

	// 已应答（或可能已应答）挑战、且尚未进入终态的 authorization：CA 可能还在检查它们的记录，
	// 所以这些记录要一直发布到每个 authorization 变成 valid / invalid / deactivated。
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
					// 其余 pending authorization 会在下面被反激活；下一次尝试从头开始。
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
		// 上一次尝试已经 finalize 过的订单不再 finalize 一次。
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

	// 留在 pending 的 authorization 会原样交给下一个订单，它的挑战可能永久卡在 `processing`
	// （ZeroSSL 如此），所以先反激活（RFC 8555 §7.5.2），下一次尝试就能拿到新的一个；
	// 只有当 CA 已不可能再检查时，它的记录才会被删除。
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
	// 否则记录留给清扫（`jobs::run_dns_sweeper`）删除，那时 CA 早已不可能再检查它们。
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

// txtPair 是一个（记录名, 记录值）对。
type txtPair struct {
	name  string
	value string
}

// accountRequest 对齐上游注册账户的 `json!` 载荷；键序即 serde_json 的字典序。
type accountRequest struct {
	Contact                []string        `json:"contact"`
	ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
	TermsOfServiceAgreed   bool            `json:"termsOfServiceAgreed"`
}

// identifierJSON 对齐上游下单载荷里的 `json!({ "type": "dns", "value": … })`。
type identifierJSON struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// orderRequest 对齐上游下单载荷 `json!({ "identifiers": … })`。
type orderRequest struct {
	Identifiers []identifierJSON `json:"identifiers"`
}

// finalizeRequest 对齐上游 finalize 载荷 `json!({ "csr": … })`。
type finalizeRequest struct {
	CSR string `json:"csr"`
}

// fetchDirectory 对齐上游取目录的三步：30s 超时、非 2xx 报错、JSON 不可读报错。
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

// registeredAccount 返回已注册的账户 URL（JWS `kid`），未注册时为空串。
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

// placeOrder 对齐上游 `place_order`：下单并读取它的 authorization，返回订单 URL 与要应答的 pending 项。
// CA 会把同一组 identifier 的旧订单 authorization 再交回来：valid 的跳过，含不可成功项的订单
// 被放弃（先反激活卡住的那个，避免被复用），换一个新订单。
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
				// invalid / deactivated / expired / revoked：这个订单不可能变 ready。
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
			// 每次尝试都会结算它应答的挑战、或反激活对应的 authorization，所以正在被验证的挑战
			// 是某次被中断的尝试（或旧版本服务器）留下的；这种验证可能永不结束，而 CA 会一直
			// 把它发出来，直到它被反激活。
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
		// 它未被应答的 authorization 对下一个订单来说没问题。
		for _, url := range stale {
			if err := deactivate(ctx, session, url); err != nil {
				return "", nil, err
			}
		}
	}
	return "", nil, &retry.Transient{Message: "ACME server kept handing out authorizations that cannot succeed"}
}

// deactivate 对齐上游 `deactivate`：反激活一个 authorization（RFC 8555 §7.5.2），
// 让 CA 停止验证它并发出新的一个。期间已进入终态的那个什么都不需要做。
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

// session 对齐上游 `struct Session`：一次签发尝试里的签名请求上下文。
type session struct {
	http *http.Client
	// origin 是目录的 scheme、host 与 port：无论 CA 的应答给出什么 URL，请求只去这里。
	origin   origin
	key      *key
	newNonce string
	nonce    string
	hasNonce bool
	kid      string
	hasKid   bool
}

// freshNonce 对齐上游 `Session::fresh_nonce`：取上次响应留下的 nonce，否则去取新的。
// ZeroSSL 的代理有时不带 nonce 就应答（还带错误状态），所以这里稍后再试，
// 第一次 HEAD、之后 GET（RFC 8555 §7.2）。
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

// nonceRequest 发一次取 nonce 的请求，返回 replay-nonce 与状态码。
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

// get 对齐上游 `Session::get`：一次 POST-as-GET 读取，瞬时失败时重试几次
// （CA 代理的 502、被重置的连接），读两次是无害的。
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

// post 对齐上游 `Session::post`：一次签名 POST，payload 为 nil 时是 POST-as-GET。
// 被拒的 nonce 用拒绝响应里带的新 nonce 重试（服务器随时可能这么做）。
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

// setNonce 保存响应头里的 replay-nonce（缺失时清空，与上游 `Option` 赋值一致）。
func (s *session) setNonce(headers http.Header) {
	nonce, ok := headerValue(headers, "replay-nonce")
	s.nonce = nonce
	s.hasNonce = ok
}

// checkURL 对齐上游 `Session::check_url`：拒绝不在目录 origin 上的 URL（HTTPS 目录只允许 HTTPS）。
func (s *session) checkURL(target string) error {
	if parsed, ok := parseOrigin(target); ok && parsed == s.origin {
		return nil
	}
	return fmt.Errorf("the ACME server named a URL outside its directory's origin: %s", firstChars(target, urlChars))
}

// sign 对齐上游 `Session::sign`：ES256 JWS，protected 里有 kid 用 kid、否则用 jwk；
// payload 为 nil 时用**空串**（POST-as-GET），签名输入是 `{protected}.{payload}`。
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

// parseJSON 对齐上游 `parse`：2xx 但 JSON 不可读，说明 CA 前面有个挣扎的代理，属瞬时失败。
func parseJSON(body []byte, what string, target any) error {
	if err := json.Unmarshal(body, target); err != nil {
		return &retry.Transient{
			Message: fmt.Sprintf("ACME %s response could not be read (%s): %s",
				what, err, firstChars(string(body), unreadableChars)),
		}
	}
	return nil
}

// problemField 取 problem 文档里某个字符串字段；文档不可读或字段不是字符串时为空串
// （对齐上游 `problem[field].as_str().unwrap_or_default()`）。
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

// serde_json 不转义 `<`/`>`/`&`，也不转义 U+2028/U+2029；encoding/json 两者都会转义。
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

// headerValue 对齐上游 `header`：取响应头，能转成字符串才返回。
func headerValue(headers http.Header, name string) (string, bool) {
	value := headers.Get(name)
	if value == "" {
		return "", false
	}
	return value, true
}

// retryAfter 对齐上游 `Problem` 的 `Retry-After`：trim 后按 u64 秒解析，失败即无。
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

// trimWildcardPrefix 对齐上游 `trim_start_matches("*.")`：反复去掉前缀，而不是只去一次。
func trimWildcardPrefix(value string) string {
	for strings.HasPrefix(value, "*.") {
		value = value[2:]
	}
	return value
}

// origin 对齐上游 `url::Origin` 的比较维度：scheme、host 与生效 port。
type origin struct {
	scheme string
	host   string
	port   string
}

// parseOrigin 解析出一个可比较的 origin；无 scheme 或无 host 时失败
// （`not a url`、`file:///…` 因此永远不可能等于目录的 origin）。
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

// sleep 是可被 ctx 打断的停顿，对齐上游 `tokio::time::sleep` 在 future 被丢弃时的语义。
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
