package dns

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const dohTimeout = 5 * time.Second

// propagationPoll is the polling interval, 500ms.
const propagationPoll = 500 * time.Millisecond

// dnsJSON is a DoH JSON response (`Status` / `Answer` are capitalized JSON keys).
type dnsJSON struct {
	Status uint32      `json:"Status"`
	Answer []dnsAnswer `json:"Answer"`
}

// dnsAnswer is one DoH answer: the TXT type is 16.
type dnsAnswer struct {
	Kind uint32 `json:"type"`
	Data string `json:"data"`
}

// WaitForPropagation waits until public resolvers (Cloudflare and Google DoH) see every
// challenge value; on timeout it warns and continues issuance instead of failing.
func WaitForPropagation(ctx context.Context, httpClient *http.Client, records []TxtRecord, timeout time.Duration) {
	if timeout <= 0 || len(records) == 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for {
		visible := true
		for _, record := range records {
			if !resolversSee(ctx, client(httpClient), record) {
				visible = false
				break
			}
		}
		if visible {
			return
		}
		if !time.Now().Before(deadline) {
			slog.Default().Warn("DNS challenge records were not visible before the propagation timeout")
			return
		}
		if err := sleep(ctx, propagationPoll); err != nil {
			return
		}
	}
}

// resolversSee reports whether either DoH resolver returns the TXT value.
func resolversSee(ctx context.Context, httpClient *http.Client, record TxtRecord) bool {
	resolvers := [2]string{
		"https://cloudflare-dns.com/dns-query",
		"https://dns.google/resolve",
	}
	for _, resolver := range resolvers {
		parsed, err := url.Parse(resolver)
		if err != nil {
			continue
		}
		query := parsed.Query()
		query.Set("name", record.Name)
		query.Set("type", "TXT")
		parsed.RawQuery = query.Encode()
		requestCtx, cancel := context.WithTimeout(ctx, dohTimeout)
		request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, parsed.String(), nil)
		if err != nil {
			cancel()
			continue
		}
		request.Header.Set("accept", "application/dns-json")
		response, err := httpClient.Do(request)
		if err != nil {
			cancel()
			continue
		}
		var body dnsJSON
		decodeErr := json.NewDecoder(response.Body).Decode(&body)
		_ = response.Body.Close()
		cancel()
		if decodeErr != nil {
			continue
		}
		if body.Status != 0 {
			continue
		}
		for _, answer := range body.Answer {
			if answer.Kind == 16 && strings.Trim(answer.Data, `"`) == record.Value {
				return true
			}
		}
	}
	return false
}
