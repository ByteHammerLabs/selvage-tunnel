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

// propagationPoll 对齐上游轮询间隔 500ms。
const propagationPoll = 500 * time.Millisecond

// dnsJSON 对齐上游 `struct DnsJson`（`Status` / `Answer` 为大写 json 键）。
type dnsJSON struct {
	Status uint32      `json:"Status"`
	Answer []dnsAnswer `json:"Answer"`
}

// dnsAnswer 对齐上游 `struct DnsAnswer`：TXT 的 type 是 16。
type dnsAnswer struct {
	Kind uint32 `json:"type"`
	Data string `json:"data"`
}

// WaitForPropagation 对齐上游 `wait_for_propagation`：等公开解析器（Cloudflare 与 Google 的 DoH）
// 都能看到每条挑战值，超时后打一条 warn 就继续签发（与 Worker 行为一致，不报错）。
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

// resolversSee 对齐上游 `resolvers_see`：两个 DoH 解析器任一返回该 TXT 值即为可见。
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
