package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
)

const cloudflareTimeout = 30 * time.Second

// deleteTries 对齐上游 `DELETE_TRIES`：删除一条记录最多试这么多次（限流、5xx），间隔一秒起翻倍。
const deleteTries = 4

// sweepPage 对齐上游 `SWEEP_PAGE`：清扫时每页列出的记录条数。
const sweepPage = 500

// cloudflareIdenticalRecord 对齐上游 `CLOUDFLARE_IDENTICAL_RECORD`：
// 同名同内容记录已存在时 Cloudflare 的错误码。
const cloudflareIdenticalRecord = 81058

// cloudflareResponse 对齐上游 `struct CloudflareResponse<A>`。
type cloudflareResponse[T any] struct {
	Success bool              `json:"success"`
	Result  *T                `json:"result"`
	Errors  []cloudflareError `json:"errors"`
}

// cloudflareError 对齐上游 `struct CloudflareError`。
type cloudflareError struct {
	Code    uint64 `json:"code"`
	Message string `json:"message"`
}

// created 对齐上游 `struct Created`。
type created struct {
	ID string `json:"id"`
}

// resultInfo 对齐上游 `struct ResultInfo`。
type resultInfo struct {
	TotalPages uint32 `json:"total_pages"`
}

// listResponse 对齐上游 `struct ListResponse`。
type listResponse struct {
	Result     []Listed   `json:"result"`
	ResultInfo resultInfo `json:"result_info"`
}

// createRequest 是上游 `json!({ "type": "TXT", "name": …, "content": …, "ttl": 60 })` 的键序。
type createRequest struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
}

// recordsPath 是 `{api}/zones/{zone_id}/dns_records`。
func (provider *Provider) recordsPath() string {
	return fmt.Sprintf("%s/zones/%s/dns_records", provider.API, provider.ZoneID)
}

// recordsURL 在 recordsPath 上按上游 query_pairs_mut 的键序追加查询参数。
func (provider *Provider) recordsURL(pairs ...[2]string) (*url.URL, error) {
	parsed, err := url.Parse(provider.recordsPath())
	if err != nil {
		return nil, err
	}
	query := parsed.Query()
	for _, pair := range pairs {
		query.Set(pair[0], pair[1])
	}
	parsed.RawQuery = query.Encode()
	return parsed, nil
}

// do 发一次带 bearer 的请求，返回响应（调用方负责关闭 body）。
func (provider *Provider) do(ctx context.Context, method, target string, payload []byte) (*http.Response, error) {
	requestCtx, cancel := context.WithTimeout(ctx, cloudflareTimeout)
	var body *bytes.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	var request *http.Request
	var err error
	if body == nil {
		request, err = http.NewRequestWithContext(requestCtx, method, target, nil)
	} else {
		request, err = http.NewRequestWithContext(requestCtx, method, target, body)
	}
	if err != nil {
		cancel()
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+provider.Token)
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := provider.HTTP.Do(request)
	if err != nil {
		cancel()
		return nil, err
	}
	// 超时上下文要活到响应体读完：ChallengeRecords 分页时响应体可能还没进入缓冲区，
	// 提前 cancel 会让调用方的 Decode 得到 context canceled。
	response.Body = &cancelOnClose{ReadCloser: response.Body, cancel: cancel}
	return response, nil
}

// cancelOnClose 在关闭响应体时释放请求的超时上下文。
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

// Close 关闭底层响应体并取消请求上下文。
func (body *cancelOnClose) Close() error {
	err := body.ReadCloser.Close()
	body.cancel()
	return err
}

func success(status int) bool {
	return status >= http.StatusOK && status < http.StatusMultipleChoices
}

// createCloudflare 对齐上游 `create_txt` 的 Cloudflare 分支。
func (provider *Provider) createCloudflare(ctx context.Context, name, value string) (TxtRecord, error) {
	payload, err := json.Marshal(createRequest{Type: "TXT", Name: name, Content: value, TTL: 60})
	if err != nil {
		return TxtRecord{}, err
	}
	response, err := provider.do(ctx, http.MethodPost, provider.recordsPath(), payload)
	if err != nil {
		return TxtRecord{}, err
	}
	defer func() { _ = response.Body.Close() }()
	status := response.StatusCode
	var body cloudflareResponse[created]
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		return TxtRecord{}, errCreationFailed
	}
	switch {
	case body.Result != nil && success(status) && body.Success:
		metrics.DNSRecord("created")
		id := body.Result.ID
		return TxtRecord{Name: name, Value: value, ID: &id}, nil
	case identicalRecord(body.Errors):
		id, err := provider.findTXT(ctx, name, value)
		if err != nil {
			slog.Default().Warn("failed to look up an existing challenge record", "error", err, "name", name)
			id = nil
		}
		return TxtRecord{Name: name, Value: value, ID: id}, nil
	default:
		messages := make([]string, 0, len(body.Errors))
		for _, item := range body.Errors {
			if item.Message != "" {
				messages = append(messages, item.Message)
			}
		}
		if len(messages) == 0 {
			return TxtRecord{}, errCreationFailed
		}
		return TxtRecord{}, fmt.Errorf("%s", strings.Join(messages, ", "))
	}
}

// identicalRecord 对齐上游「错误码 81058 或 message 含 identical record already exists」的判定。
func identicalRecord(errors []cloudflareError) bool {
	for _, item := range errors {
		if item.Code == cloudflareIdenticalRecord || strings.Contains(item.Message, "identical record already exists") {
			return true
		}
	}
	return false
}

// createChallTestSrv 对齐上游 `create_txt` 的 ChallTestSrv 分支：host 尾部补一个 `.`。
func (provider *Provider) createChallTestSrv(ctx context.Context, name, value string) (TxtRecord, error) {
	payload, err := json.Marshal(map[string]string{"host": name + ".", "value": value})
	if err != nil {
		return TxtRecord{}, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, cloudflareTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, provider.URL+"/set-txt", bytes.NewReader(payload))
	if err != nil {
		return TxtRecord{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := provider.HTTP.Do(request)
	if err != nil {
		return TxtRecord{}, err
	}
	defer func() { _ = response.Body.Close() }()
	if !success(response.StatusCode) {
		return TxtRecord{}, fmt.Errorf("DNS record creation failed: HTTP %d", response.StatusCode)
	}
	return TxtRecord{Name: name, Value: value}, nil
}

// clearChallTestSrv 对齐上游 `delete_txt` 的 ChallTestSrv 分支。
func (provider *Provider) clearChallTestSrv(ctx context.Context, name string) error {
	payload, err := json.Marshal(map[string]string{"host": name + "."})
	if err != nil {
		return err
	}
	requestCtx, cancel := context.WithTimeout(ctx, cloudflareTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, provider.URL+"/clear-txt", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := provider.HTTP.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if !success(response.StatusCode) {
		return fmt.Errorf("HTTP %d", response.StatusCode)
	}
	return nil
}

// findTXT 对齐上游 `find_txt`：只有 Cloudflare 有 id；content 去掉两侧 `"` 后与 value 比对。
func (provider *Provider) findTXT(ctx context.Context, name, value string) (*string, error) {
	if provider.Kind != KindCloudflare {
		return nil, nil
	}
	target, err := provider.recordsURL([2]string{"type", "TXT"}, [2]string{"name", name})
	if err != nil {
		return nil, err
	}
	response, err := provider.do(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if !success(response.StatusCode) {
		return nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	var body cloudflareResponse[[]Listed]
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		return nil, err
	}
	if body.Result != nil {
		for _, record := range *body.Result {
			if strings.Trim(record.Content, `"`) == value {
				id := record.ID
				return &id, nil
			}
		}
	}
	return nil, nil
}

// deleteID 对齐上游 `delete_id`：2xx 或 404 都算删掉；429 / 5xx 才重试并尊重 Retry-After（上限 30s）。
func (provider *Provider) deleteID(ctx context.Context, id string) error {
	if provider.Kind != KindCloudflare {
		return nil
	}
	pause := time.Second
	last := ""
	for attempt := 1; attempt <= deleteTries; attempt++ {
		response, err := provider.do(ctx, http.MethodDelete, provider.recordsPath()+"/"+id, nil)
		if err != nil {
			last = err.Error()
		} else {
			status := response.StatusCode
			retryAfter := response.Header.Get("Retry-After")
			_ = response.Body.Close()
			if success(status) || status == http.StatusNotFound {
				return nil
			}
			last = fmt.Sprintf("HTTP %d", status)
			if status != http.StatusTooManyRequests && status < http.StatusInternalServerError {
				break
			}
			if wait, ok := parseRetryAfterSeconds(retryAfter); ok {
				if wait > 30 {
					wait = 30
				}
				if waited := time.Duration(wait) * time.Second; waited > pause {
					pause = waited
				}
			}
		}
		if attempt < deleteTries {
			if err := sleep(ctx, pause); err != nil {
				return fmt.Errorf("deleting DNS record %s failed: %s", id, last)
			}
			pause *= 2
		}
	}
	return fmt.Errorf("deleting DNS record %s failed: %s", id, last)
}

// parseRetryAfterSeconds 对齐上游 `.trim().parse::<u64>()`：只认整数秒。
func parseRetryAfterSeconds(value string) (int, bool) {
	seconds, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || seconds < 0 {
		return 0, false
	}
	return seconds, true
}

// ChallengeRecords 对齐上游 `challenge_records`：列 zone 里全部 `_acme-challenge.*` TXT 记录。
// 第二个返回值报告该 provider 是否能列（上游 `Option<Vec<Listed>>` 的 `None`）。
func (provider *Provider) ChallengeRecords(ctx context.Context) ([]Listed, bool, error) {
	if provider.Kind != KindCloudflare {
		return nil, false, nil
	}
	var records []Listed
	page := uint32(1)
	for {
		target, err := provider.recordsURL(
			[2]string{"type", "TXT"},
			[2]string{"name.startswith", "_acme-challenge."},
			[2]string{"per_page", strconv.Itoa(sweepPage)},
			[2]string{"page", strconv.Itoa(int(page))},
		)
		if err != nil {
			return nil, true, err
		}
		response, err := provider.do(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return nil, true, err
		}
		var body listResponse
		if !success(response.StatusCode) {
			_ = response.Body.Close()
			return nil, true, fmt.Errorf("HTTP %d", response.StatusCode)
		}
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			_ = response.Body.Close()
			return nil, true, err
		}
		_ = response.Body.Close()
		count := len(body.Result)
		records = append(records, body.Result...)
		totalPages := body.ResultInfo.TotalPages
		if totalPages < 1 {
			totalPages = 1
		}
		if count == 0 || page >= totalPages || page >= 1_000 {
			return records, true, nil
		}
		page++
	}
}

// Sweep 对齐上游 `sweep`：删 `domain` 下早于 `before`（Unix ms）、不在 `inFlight` 里的挑战记录，
// 最多 `limit` 条，每删一条停 `pause`。返回删除条数。
func (provider *Provider) Sweep(ctx context.Context, domain string, before uint64, inFlight map[string]struct{}, limit int, pause time.Duration) (int, error) {
	records, listed, err := provider.ChallengeRecords(ctx)
	if err != nil {
		return 0, err
	}
	if !listed {
		return 0, nil
	}
	suffix := "." + domain
	swept := 0
	for _, record := range records {
		if swept >= limit {
			break
		}
		name := asciiLower(record.Name)
		value := strings.Trim(record.Content, `"`)
		ours := strings.HasPrefix(name, "_acme-challenge.") &&
			(strings.HasSuffix(name, suffix) || name == "_acme-challenge."+domain) &&
			len(value) == 43 &&
			onlyChallengeBytes(value)
		createdAt, parsed := clock.ParseISO(record.CreatedOn)
		old := parsed && createdAt < before
		if !ours || !old {
			continue
		}
		if _, busy := inFlight[name]; busy {
			continue
		}
		if err := provider.deleteID(ctx, record.ID); err != nil {
			slog.Default().Warn("failed to sweep a challenge record", "error", err, "name", name)
			// 多半是被限流：停下，等下一轮清扫。
			break
		}
		swept++
		metrics.DNSRecord("swept")
		if err := sleep(ctx, pause); err != nil {
			return swept, nil
		}
	}
	return swept, nil
}

// onlyChallengeBytes 对齐上游「逐字节属于 [A-Za-z0-9_-]」的判定。
func onlyChallengeBytes(value string) bool {
	for index := 0; index < len(value); index++ {
		item := value[index]
		if !isASCIIAlnum(item) && item != '-' && item != '_' {
			return false
		}
	}
	return true
}

// sleep 睡 `duration`，ctx 结束时提前返回其错误。
func sleep(ctx context.Context, duration time.Duration) error {
	if duration <= 0 {
		return nil
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
