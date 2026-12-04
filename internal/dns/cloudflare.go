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

// deleteTries is the maximum number of attempts for deleting a record (rate limits, 5xx); the pause starts at one second and doubles.
const deleteTries = 4

// sweepPage is the number of records listed per page during a sweep.
const sweepPage = 500

// cloudflareIdenticalRecord is Cloudflare's error code for an identical record
// that already exists with the same name and content.
const cloudflareIdenticalRecord = 81058

// cloudflareResponse is the Cloudflare API response envelope.
type cloudflareResponse[T any] struct {
	Success bool              `json:"success"`
	Result  *T                `json:"result"`
	Errors  []cloudflareError `json:"errors"`
}

// cloudflareError is one Cloudflare API error.
type cloudflareError struct {
	Code    uint64 `json:"code"`
	Message string `json:"message"`
}

// created is the result of creating a record.
type created struct {
	ID string `json:"id"`
}

// resultInfo is the pagination info of a list response.
type resultInfo struct {
	TotalPages uint32 `json:"total_pages"`
}

// listResponse is a Cloudflare list response.
type listResponse struct {
	Result     []Listed   `json:"result"`
	ResultInfo resultInfo `json:"result_info"`
}

// createRequest is the create payload: type, name, content, and TTL 60.
type createRequest struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
}

// recordsPath is `{api}/zones/{zone_id}/dns_records`.
func (provider *Provider) recordsPath() string {
	return fmt.Sprintf("%s/zones/%s/dns_records", provider.API, provider.ZoneID)
}

// recordsURL appends query parameters to recordsPath in the given order.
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

// do sends one bearer-authenticated request; the caller must close the body.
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
	// The timeout context must live until the body is read: ChallengeRecords pages over
	// the body, and cancelling early would make the caller's Decode fail with context canceled.
	response.Body = &cancelOnClose{ReadCloser: response.Body, cancel: cancel}
	return response, nil
}

// cancelOnClose releases the request timeout context when the body is closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

// Close closes the underlying body and cancels the request context.
func (body *cancelOnClose) Close() error {
	err := body.ReadCloser.Close()
	body.cancel()
	return err
}

func success(status int) bool {
	return status >= http.StatusOK && status < http.StatusMultipleChoices
}

// createCloudflare is the Cloudflare branch of create_txt.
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

// identicalRecord reports the "error code 81058 or message contains identical record already exists" case.
func identicalRecord(errors []cloudflareError) bool {
	for _, item := range errors {
		if item.Code == cloudflareIdenticalRecord || strings.Contains(item.Message, "identical record already exists") {
			return true
		}
	}
	return false
}

// createChallTestSrv is the ChallTestSrv branch of create_txt: it appends a trailing `.` to the host.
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

// clearChallTestSrv is the ChallTestSrv branch of delete_txt.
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

// findTXT only has an ID for Cloudflare; content is compared with value after trimming surrounding `"`.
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

// deleteID treats 2xx and 404 as deleted; only 429 and 5xx are retried, honoring Retry-After (capped at 30s).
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

// parseRetryAfterSeconds accepts whole seconds only.
func parseRetryAfterSeconds(value string) (int, bool) {
	seconds, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || seconds < 0 {
		return 0, false
	}
	return seconds, true
}

// ChallengeRecords lists every `_acme-challenge.*` TXT record in the zone.
// The second result reports whether the provider can list records.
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

// Sweep deletes challenge records under `domain` older than `before` (Unix ms) that are not in flight,
// up to `limit`, pausing `pause` between deletions. It returns the number deleted.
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
			// Most likely rate limited: stop and wait for the next sweep.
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

// onlyChallengeBytes reports whether every byte is [A-Za-z0-9_-].
func onlyChallengeBytes(value string) bool {
	for index := 0; index < len(value); index++ {
		item := value[index]
		if !isASCIIAlnum(item) && item != '-' && item != '_' {
			return false
		}
	}
	return true
}

// sleep waits for duration, returning early with the context error.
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
