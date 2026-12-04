// 只为 API 域名终止 TLS，租户 TLS 永不在此终止。
//
// ServerCertificate 持有当前证书，续期时原地替换；Acceptor 产出只服务 API 域名的
// *crypto/tls.Config；Replay 回填 SNI 嗅探阶段已读的 ClientHello 字节。
// 上游 tls.rs 无内联测试，本包行为测试见 tls_test.go（非上游 oracle）。
package tls

import (
	cryptotls "crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
)

// String 对齐上游 `impl Debug for ServerCertificate`：固定名称，不泄露证书内容。
func (certificate *ServerCertificate) String() string {
	return "ServerCertificate"
}

// ServerCertificate 对齐上游 ServerCertificate：当前证书，续期时原地替换。
// 零值即可用（对应上游 `#[derive(Default)]`）。
type ServerCertificate struct {
	current atomic.Pointer[cryptotls.Certificate]
}

// Install 对齐上游 install：PEM 链解析 → 非空校验 → 私钥解析 → 原子替换（D71 / D73）。
func (certificate *ServerCertificate) Install(chainPEM, keyPEM string) error {
	chain, err := certificateChain(chainPEM)
	if err != nil {
		return fmt.Errorf("invalid certificate chain: %w", err)
	}
	if len(chain) == 0 {
		return errors.New("certificate chain is empty")
	}
	pair, err := cryptotls.X509KeyPair([]byte(chainPEM), []byte(keyPEM))
	if err != nil {
		return fmt.Errorf("invalid private key: %w", err)
	}
	certificate.current.Store(&pair)
	return nil
}

// IsInstalled 对齐上游 is_installed：是否已装载证书。
func (certificate *ServerCertificate) IsInstalled() bool {
	return certificate.current.Load() != nil
}

// GetCertificate 对齐上游 `ResolvesServerCert::resolve`：恒返回当前证书；
// 未装载返回 `(nil, nil)`（对应上游 `None`，D74）。
func (certificate *ServerCertificate) GetCertificate(*cryptotls.ClientHelloInfo) (*cryptotls.Certificate, error) {
	return certificate.current.Load(), nil
}

// Acceptor 对齐上游 acceptor：只服务 API 域名。
//   - 协议版本：TLS 1.2 / 1.3（对应 `with_safe_default_protocol_versions`）；
//   - ALPN 固定 `h2` / `http/1.1`；
//   - 套件顺序由标准库决定（Go 忽略显式顺序，D73）；
//   - 会话票据由标准库默认开启并自动轮换（D72）；
//   - 不做客户端认证（对应 `with_no_client_auth`）。
func Acceptor(certificate *ServerCertificate) *cryptotls.Config {
	return &cryptotls.Config{
		MinVersion:     cryptotls.VersionTLS12,
		GetCertificate: certificate.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
	}
}

// certificateChain 对齐上游 `CertificateDer::pem_slice_iter`：逐块解析 PEM，
// 只接受 `CERTIFICATE` 块；尾随非空白数据视为链解析失败（D71）。
func certificateChain(chainPEM string) ([][]byte, error) {
	var chain [][]byte
	rest := []byte(chainPEM)
	for {
		block, remainder := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remainder
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
		}
		chain = append(chain, block.Bytes)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("trailing data after the certificate chain")
	}
	return chain, nil
}
