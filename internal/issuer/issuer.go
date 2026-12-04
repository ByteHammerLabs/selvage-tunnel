// 谁签发证书——ACME CA（生产 ZeroSSL、测试 Pebble），或本地测试 CA（开发与端到端测试直接签发）。
package issuer

import (
	"context"
	"fmt"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/acme"
)

// Kind 是 issuer 分支标识，对齐上游 `enum Issuer { Acme(Acme), Local(LocalCa) }` 的两个变体。
type Kind string

const (
	// KindAcme 走 ACME CA（上游 `Issuer::Acme`）。
	KindAcme Kind = "acme"
	// KindLocal 用库内密钥直接签发（上游 `Issuer::Local`）。
	KindLocal Kind = "local"
)

// Issuer 对齐上游 `enum Issuer`：按 Kind 取用对应字段，两个字段互斥（只填一个）。
type Issuer struct {
	Kind  Kind
	Acme  *acme.Acme
	Local *LocalCA
}

// NewAcme 对齐上游 `Issuer::Acme(acme)` 构造：Acme 分支持有 ACME 客户端。
func NewAcme(client *acme.Acme) *Issuer {
	return &Issuer{Kind: KindAcme, Acme: client}
}

// NewLocal 对齐上游 `Issuer::Local(ca)` 构造：Local 分支持有本地测试 CA。
func NewLocal(ca *LocalCA) *Issuer {
	return &Issuer{Kind: KindLocal, Local: ca}
}

// Issue 对齐上游 `Issuer::issue` 的单点分发：Acme → `Acme::issue`（透传 onChallenge）；
// Local → `ca.sign`（本地 CA 没有 DNS 挑战，onChallenge 不被调用）。
func (i *Issuer) Issue(
	ctx context.Context,
	identifiers []string,
	csr string,
	onChallenge func(acme.Challenge) error,
) (*acme.Issued, error) {
	switch i.Kind {
	case KindAcme:
		if i.Acme == nil {
			return nil, fmt.Errorf("issuer kind %q has no ACME client", i.Kind)
		}
		return i.Acme.Issue(ctx, identifiers, csr, onChallenge)
	case KindLocal:
		if i.Local == nil {
			return nil, fmt.Errorf("issuer kind %q has no local CA", i.Kind)
		}
		return i.Local.sign(identifiers, csr)
	default:
		return nil, fmt.Errorf("unknown issuer kind %q", i.Kind)
	}
}

// Stop 对齐上游 `Issuer::stop`：只有 Acme 分支有停机信号（结束在跑的尝试、各自清理后退出）；
// Local 分支是空操作。
func (i *Issuer) Stop() {
	if i.Kind == KindAcme && i.Acme != nil {
		i.Acme.Stop()
	}
}
