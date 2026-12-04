// 提供 DNS-01 挑战 TXT 记录的三个 provider 分支：Cloudflare / ChallTestSrv / Exec。
//
// 边界：只创建 / 删除 / 清扫挑战记录，不签发、不持状态；依赖 internal/metrics（打点）与
// internal/clock（记录年龄），**不 import internal/acme**（依赖方向是 acme → dns，单向）。
package dns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/metrics"
)

type Kind string

const (
	// KindCloudflare 用 Cloudflare DNS API，token 需能改该 zone（DnsProvider::Cloudflare）。
	KindCloudflare Kind = "cloudflare"
	// KindChallTestSrv 用 pebble-challtestsrv 的管理 API，供 Pebble 集成测试（DnsProvider::ChallTestSrv）。
	KindChallTestSrv Kind = "challtestsrv"
	// KindExec 运行 `<hook> create|delete <name> <value>`，退出 0 即成功，两边都必须幂等（DnsProvider::Exec）。
	KindExec Kind = "exec"
)

// Provider 对齐上游 `enum DnsProvider`；按 Kind 取用对应字段。
type Provider struct {
	Kind   Kind
	HTTP   *http.Client
	API    string
	ZoneID string
	Token  string
	URL    string
	Hook   string
}

// NewCloudflare 构造 Cloudflare 分支；httpClient 为 nil 时用 http.DefaultClient。
func NewCloudflare(httpClient *http.Client, api, zoneID, token string) Provider {
	return Provider{Kind: KindCloudflare, HTTP: client(httpClient), API: api, ZoneID: zoneID, Token: token}
}

// NewChallTestSrv 构造 ChallTestSrv 分支；httpClient 为 nil 时用 http.DefaultClient。
func NewChallTestSrv(httpClient *http.Client, url string) Provider {
	return Provider{Kind: KindChallTestSrv, HTTP: client(httpClient), URL: url}
}

// NewExec 构造 Exec 分支，hook 为可执行文件路径。
func NewExec(hook string) Provider {
	return Provider{Kind: KindExec, Hook: hook}
}

func client(httpClient *http.Client) *http.Client {
	if httpClient != nil {
		return httpClient
	}
	return http.DefaultClient
}

// TxtRecord 对齐上游 `struct TxtRecord`：name 是全名（`_acme-challenge.<host>`）。
// ID 仅 Cloudflare 有（`Option<String>` → `*string`）。
type TxtRecord struct {
	Name  string
	Value string
	ID    *string
}

// Listed 对齐上游 `struct Listed`：Cloudflare 列表里的一条 TXT 记录。
type Listed struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Content   string `json:"content"`
	CreatedOn string `json:"created_on"`
}

// CreateTXT 对齐上游 `create_txt`：创建 TTL 60 的 TXT 记录。
// 同值记录已存在（上次中断留下）时按已有记录返回，之后与自建的一样删除。
func (provider *Provider) CreateTXT(ctx context.Context, name, value string) (TxtRecord, error) {
	switch provider.Kind {
	case KindCloudflare:
		return provider.createCloudflare(ctx, name, value)
	case KindChallTestSrv:
		return provider.createChallTestSrv(ctx, name, value)
	case KindExec:
		if err := runHook(ctx, provider.Hook, "create", name, value); err != nil {
			return TxtRecord{}, err
		}
		metrics.DNSRecord("created")
		return TxtRecord{Name: name, Value: value}, nil
	default:
		return TxtRecord{}, fmt.Errorf("unknown DNS provider kind %q", provider.Kind)
	}
}

// DeleteTXT 对齐上游 `delete_txt`：永不返回 error，失败只 warn（残留交给 sweep），返回记录是否已删掉。
func (provider *Provider) DeleteTXT(ctx context.Context, record TxtRecord) bool {
	var deleted error
	switch provider.Kind {
	case KindCloudflare:
		id := record.ID
		if id == nil {
			found, err := provider.findTXT(ctx, record.Name, record.Value)
			if err != nil {
				slog.Default().Warn("failed to look up a challenge record", "error", err, "name", record.Name)
				found = nil
			}
			id = found
		}
		if id != nil {
			deleted = provider.deleteID(ctx, *id)
		}
	case KindChallTestSrv:
		deleted = provider.clearChallTestSrv(ctx, record.Name)
	case KindExec:
		deleted = runHook(ctx, provider.Hook, "delete", record.Name, record.Value)
	default:
		deleted = fmt.Errorf("unknown DNS provider kind %q", provider.Kind)
	}
	if deleted != nil {
		metrics.DNSRecord("delete_failed")
		slog.Default().Warn("failed to delete a challenge record", "error", deleted, "name", record.Name)
		return false
	}
	metrics.DNSRecord("deleted")
	return true
}

// asciiLower 对齐 Rust `str::to_ascii_lowercase`：只折叠 A-Z，不动非 ASCII。
func asciiLower(value string) string {
	lowered := []byte(value)
	for index, char := range lowered {
		if char >= 'A' && char <= 'Z' {
			lowered[index] = char + 'a' - 'A'
		}
	}
	return string(lowered)
}

// isASCIIAlnum 对齐 Rust `u8::is_ascii_alphanumeric`。
func isASCIIAlnum(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
}

// errCreationFailed 是上游 `"DNS record creation failed"` 的逐字文案（Cloudflare 分支两处共用）。
var errCreationFailed = errors.New("DNS record creation failed")
