// 机器之间互认身份而不发送共享密钥——所有证明都是以上游 INTERNAL_TOKEN 为密钥的
// HMAC-SHA256，覆盖「角色标签 + 双方机器 ID + 新鲜随机数」；被转发的访客与控制请求
// 另外绑定时间戳与一次性 nonce（MaxSkewMS 窗口内只收一次）。
//
// 边界：只做纯函数与一个有界内存表，不做 I/O、不读时钟（时间参数全部由调用方传入），
package peer_auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"sync"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
)

// MaxSkewMS 是签名时间戳与本机时钟允许的最大偏差（毫秒），对齐上游 MAX_SKEW_MS。
const MaxSkewMS uint64 = 30_000

// maxNonces 是已用 nonce 表的上限，超过后先丢过期的、再丢最旧的一半，对齐上游 MAX_NONCES。
const maxNonces = 100_000

// proofHexLimit 是 proof 解码前的字符数上限，对齐上游 decode_hex 的 128。
const proofHexLimit = 128

// Secret 是共享密钥的 HMAC-SHA256 句柄，对齐上游 Secret。
type Secret struct {
	key []byte
}

// NewSecret 用共享 token 建出 Secret，对齐上游 Secret::new。
func NewSecret(token string) *Secret {
	if len(token) == 0 {
		panic("peer_auth: 共享密钥为空")
	}
	return &Secret{key: []byte(token)}
}

// Nonce 返回 32 字符的小写 hex 随机数，对齐上游 nonce。
func Nonce() string {
	return crypto.Hex(crypto.RandomBytes(16))
}

// message 把每段前置 4 字节大端长度后串起来，对齐上游 message：
// 任何两串不同的分段列表都不会签出同样的字节。
func message(parts []string) []byte {
	size := 0
	for _, part := range parts {
		size += len(part) + 4
	}
	message := make([]byte, 0, size)
	for _, part := range parts {
		message = binary.BigEndian.AppendUint32(message, uint32(len(part)))
		message = append(message, part...)
	}
	return message
}

// Sign 返回 parts 的 proof（首段是命名用途与角色的标签），小写 hex，对齐上游 Secret::sign。
func (s *Secret) Sign(parts ...string) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write(message(parts))
	return crypto.Hex(mac.Sum(nil))
}

// Verify 以常量时间比较 proof 与 parts 的签名，对齐上游 Secret::verify。
func (s *Secret) Verify(parts []string, proof string) bool {
	tag, ok := decodeHex(proof)
	if !ok {
		return false
	}
	mac := hmac.New(sha256.New, s.key)
	mac.Write(message(parts))
	return hmac.Equal(mac.Sum(nil), tag)
}

// decodeHex 按上游 decode_hex 的接受域解码：长度须为偶数且不超过 128 字符。
func decodeHex(value string) ([]byte, bool) {
	if len(value)%2 != 0 || len(value) > proofHexLimit {
		return nil, false
	}
	tag := make([]byte, 0, len(value)/2)
	for index := 0; index < len(value); index += 2 {
		digit, ok := parseHexPair(value[index : index+2])
		if !ok {
			return nil, false
		}
		tag = append(tag, digit)
	}
	return tag, true
}

// parseHexPair 复刻 Rust 的 u8::from_str_radix(pair, 16)：允许一个前导 '+'，
func parseHexPair(pair string) (byte, bool) {
	if pair[0] == '+' {
		return hexDigit(pair[1])
	}
	high, ok := hexDigit(pair[0])
	if !ok {
		return 0, false
	}
	low, ok := hexDigit(pair[1])
	if !ok {
		return 0, false
	}
	return high<<4 | low, true
}

// hexDigit 把单个 hex 字符转成数值。
func hexDigit(character byte) (byte, bool) {
	switch {
	case character >= '0' && character <= '9':
		return character - '0', true
	case character >= 'a' && character <= 'f':
		return character - 'a' + 10, true
	case character >= 'A' && character <= 'F':
		return character - 'A' + 10, true
	}
	return 0, false
}

// Fresh 报告签名时间戳与 now 的偏差是否在 MaxSkewMS 内，对齐上游 fresh。
func Fresh(timestamp, now uint64) bool {
	return absDiff(timestamp, now) <= MaxSkewMS
}

// absDiff 返回两数之差的绝对值，对齐上游 u64::abs_diff。
func absDiff(left, right uint64) uint64 {
	if left > right {
		return left - right
	}
	return right - left
}

// Nonces 记住已接受的签名请求的 nonce，使被截获的请求在新鲜期内无法重放，对齐上游 Nonces。
type Nonces struct {
	mu   sync.Mutex
	seen map[string]uint64
}

// FirstUse 记录 nonce（签于 timestamp），若此前已见过则返回 false，对齐上游 Nonces::first_use。
func (n *Nonces) FirstUse(nonce string, timestamp, now uint64) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.seen == nil {
		n.seen = map[string]uint64{}
	}
	if len(n.seen) >= maxNonces {
		cutoff := saturatingSub(now, MaxSkewMS)
		for key, at := range n.seen {
			if at < cutoff {
				delete(n.seen, key)
			}
		}
		if len(n.seen) >= maxNonces {
			timestamps := make([]uint64, 0, len(n.seen))
			for _, at := range n.seen {
				timestamps = append(timestamps, at)
			}
			sort.Slice(timestamps, func(left, right int) bool {
				return timestamps[left] < timestamps[right]
			})
			median := timestamps[len(timestamps)/2]
			for key, at := range n.seen {
				if at <= median {
					delete(n.seen, key)
				}
			}
		}
	}
	if _, ok := n.seen[nonce]; ok {
		return false
	}
	n.seen[nonce] = timestamp
	return true
}

// saturatingSub 返回 left - right 的饱和减法，对齐上游 u64::saturating_sub。
func saturatingSub(left, right uint64) uint64 {
	if left < right {
		return 0
	}
	return left - right
}
