package dns

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// hookProvider 对齐上游测试助手 `hook(dir, script)`：写一个 `#!/bin/sh` 脚本并置 0755。
func hookProvider(t *testing.T, dir, script string) Provider {
	t.Helper()
	path := filepath.Join(dir, "hook")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatalf("writing hook: %v", err)
	}
	return NewExec(path)
}

// TestExecHookGetsActionNameAndValue 移植上游 `dns.rs::exec_hook_gets_action_name_and_value`。
func TestExecHookGetsActionNameAndValue(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	provider := hookProvider(t, dir, fmt.Sprintf("echo \"$@\" >> '%s'", log))
	record, err := provider.CreateTXT(context.Background(), "_acme-challenge.abc.example.com", "a value")
	if err != nil {
		t.Fatalf("create_txt: %v", err)
	}
	if !provider.DeleteTXT(context.Background(), record) {
		t.Fatal("delete_txt reported the record still present")
	}
	written, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("reading hook log: %v", err)
	}
	want := "create _acme-challenge.abc.example.com a value\n" +
		"delete _acme-challenge.abc.example.com a value\n"
	if string(written) != want {
		t.Fatalf("hook log = %q, want %q", written, want)
	}
}

// TestExecHookFailureHasStatusAndStderr 移植上游 `dns.rs::exec_hook_failure_has_status_and_stderr`。
func TestExecHookFailureHasStatusAndStderr(t *testing.T) {
	dir := t.TempDir()
	provider := hookProvider(t, dir, "echo starting\necho 'no such zone' >&2\nexit 3")
	_, err := provider.CreateTXT(context.Background(), "_acme-challenge.abc.example.com", "value")
	if err == nil {
		t.Fatal("create_txt succeeded on a failing hook")
	}
	text := err.Error()
	if !strings.Contains(text, "exit status: 3") {
		t.Fatalf("error %q does not contain %q", text, "exit status: 3")
	}
	if !strings.HasSuffix(text, "no such zone") {
		t.Fatalf("error %q does not end with %q", text, "no such zone")
	}
	record := TxtRecord{Name: "_acme-challenge.abc.example.com", Value: "value"}
	if provider.DeleteTXT(context.Background(), record) {
		t.Fatal("delete_txt reported the record gone after a failing hook")
	}
}

func TestStderrTailKeepsTrailingBytes(t *testing.T) {
	text := strings.Repeat("边", 300)
	tail := stderrTail(text)
	if len(tail) != 498 {
		t.Fatalf("tail length = %d, want 498 (500 字节向后对齐到 3 的倍数)", len(tail))
	}
	if tail != strings.Repeat("边", 166) {
		t.Fatalf("tail = %q, want 166 个「边」", tail)
	}
}

func TestExitStatusTextUsesColon(t *testing.T) {
	dir := t.TempDir()
	provider := hookProvider(t, dir, "exit 3")
	_, err := provider.CreateTXT(context.Background(), "_acme-challenge.abc.example.com", "value")
	if err == nil {
		t.Fatal("create_txt succeeded on a failing hook")
	}
	if want := "DNS hook create failed: exit status: 3"; err.Error() != want {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}
}

// roundTripFunc 让测试用自定义 Transport 拦截 DoH 请求。
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

// dohClient 返回一个把任意 DoH 请求都答成「可见」的客户端。
func dohClient() *http.Client {
	return &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := `{"Status":0,"Answer":[{"type":16,"data":"\"value\""}]}`
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    request,
		}, nil
	})}
}

// TestWaitForPropagationReturnsWhenRecordsAreVisible 锁定传播等待：任一解析器看到即返回。
func TestWaitForPropagationReturnsWhenRecordsAreVisible(t *testing.T) {
	record := TxtRecord{Name: "_acme-challenge.abc.example.com", Value: "value"}
	started := time.Now()
	WaitForPropagation(context.Background(), dohClient(), []TxtRecord{record}, 2*time.Second)
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("WaitForPropagation took %s with a visible record", elapsed)
	}
}

// TestSweepComparesLowercasedNameToInFlight 对齐上游 `dns.rs:405,415`：
// 记录名先转小写再与 inFlight 精确比较，inFlight 本身不再规范化。
func TestSweepComparesLowercasedNameToInFlight(t *testing.T) {
	deleted := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.Method {
		case http.MethodGet:
			_, _ = fmt.Fprintf(writer, `{"result":[{"id":"1","name":"_ACME-CHALLENGE.ABC.EXAMPLE.COM","content":"%s","created_on":"2020-01-01T00:00:00.000Z"}],"result_info":{"total_pages":1}}`, strings.Repeat("a", 43))
		case http.MethodDelete:
			deleted++
			_, _ = fmt.Fprint(writer, `{"success":true}`)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	provider := NewCloudflare(server.Client(), server.URL, "zone", "token")

	lowercase := map[string]struct{}{"_acme-challenge.abc.example.com": {}}
	swept, err := provider.Sweep(context.Background(), "example.com", uint64(time.Now().UnixMilli()), lowercase, 10, 0)
	if err != nil || swept != 0 || deleted != 0 {
		t.Fatalf("lowercase inFlight: swept=%d deleted=%d err=%v, want 0/0/nil", swept, deleted, err)
	}

	uppercase := map[string]struct{}{"_ACME-CHALLENGE.ABC.EXAMPLE.COM": {}}
	swept, err = provider.Sweep(context.Background(), "example.com", uint64(time.Now().UnixMilli()), uppercase, 10, 0)
	if err != nil || swept != 1 || deleted != 1 {
		t.Fatalf("uppercase inFlight: swept=%d deleted=%d err=%v, want 1/1/nil", swept, deleted, err)
	}
}
