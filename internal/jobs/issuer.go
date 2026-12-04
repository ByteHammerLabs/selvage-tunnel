// 证书签发 job 的调度、退避重试、CA 冷却、API 域名证书与 DNS 清理。
package jobs

import (
	"context"
)

// Issued 是一次成功签发的产物，对齐上游 `Issued { certificate, chain, expiry }`。
type Issued struct {
	Certificate string
	Chain       string
	Expiry      string
}

// Challenge 是首个挑战（签发等待 DNS 时 API 展示它），对齐上游 `Challenge { token, key }`。
type Challenge struct {
	Token string
	Key   string
}

// Stopped 表示这次尝试因停机而结束（已清理），不是失败，对齐上游 `Stopped`。
type Stopped struct{}

// Error 返回上游 `Stopped` 的 Display 文案，使其能从错误链中被识别。
func (Stopped) Error() string {
	return "certificate issuance stopped: the server is shutting down"
}

// Issuer 对齐上游 `issuer::Issuer`（`Acme` / `Local` 两种实现的共同契约）：
// 一条 job 走一次签发，挑战状态经回调上报；`Stop` 结束在跑的尝试（各自清理后退出）。
//
// 上游 `on_challenge` 是 `AsyncFnOnce(Challenge) -> Result<()>`，Go 侧同构为返回 error 的回调。
type Issuer interface {
	Issue(
		ctx context.Context,
		identifiers []string,
		csr string,
		onChallenge func(Challenge) error,
	) (*Issued, error)
	Stop()
}

// 编译期断言：Stopped 必须可作 error 使用。
var _ error = Stopped{}
