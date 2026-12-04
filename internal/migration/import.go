package migration

import (
	"context"
	"errors"
	"fmt"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/clock"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/csr"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/logging"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/record"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/rustdebug"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/store"
)

// ImportSummary 对齐上游 `ImportSummary`：只序列化（不反序列化）。
// 上游 `#[derive(Serialize)]` 不带 rename，键名是 serde 的字段原名，即 `kept_local`。
type ImportSummary struct {
	Inserted  int      `json:"inserted"`
	Updated   int      `json:"updated"`
	Unchanged int      `json:"unchanged"`
	KeptLocal int      `json:"kept_local"`
	Skipped   int      `json:"skipped"`
	Rejected  []string `json:"rejected"`
	IDs       []string `json:"ids"`
}

// Import 对齐上游 `import`：先校验版本，再逐条 `Check` 后写入；被拒收的记录进 `rejected`
// 并打 warn，缺 `record` 的条目计入 `skipped`（不计入 `rejected`）。
func Import(ctx context.Context, st Store, clk clock.Clock, domain string, file ExportFile, force bool) (ImportSummary, error) {
	if file.Version != 1 {
		return ImportSummary{}, fmt.Errorf("unsupported export version %d", file.Version)
	}
	summary := ImportSummary{Rejected: make([]string, 0), IDs: make([]string, 0)}
	for _, entry := range file.Records {
		if entry.Record == nil {
			summary.Skipped++
			continue
		}
		tunnel := entry.Record
		if err := Check(tunnel, domain); err != nil {
			logging.Log("warn", "refused an imported record", map[string]any{
				"tunnel": tunnel.ID,
				"reason": err.Error(),
			})
			summary.Rejected = append(summary.Rejected, tunnel.ID+": "+err.Error())
			continue
		}
		alarm := alarmMillis(entry.Alarm)
		outcome, err := st.ImportTunnel(ctx, *tunnel, alarm, force, clk.NowMS())
		if err != nil {
			return ImportSummary{}, err
		}
		switch outcome {
		case store.ImportUpdated:
			summary.Updated++
		case store.ImportUnchanged:
			summary.Unchanged++
		case store.ImportKeptLocal:
			summary.KeptLocal++
		default:
			summary.Inserted++
		}
		summary.IDs = append(summary.IDs, tunnel.ID)
	}
	return summary, nil
}

// Check 对齐上游 `check`：导入前的安全闸，顺序是契约。
// 否则一条导入记录可以让服务器为 zone 内任意名字下单证书。
func Check(tunnel *record.StoredTunnel, domain string) error {
	if !csr.ValidTunnelID(tunnel.ID) {
		return fmt.Errorf("%s is not a tunnel ID", rustdebug.Quote(tunnel.ID))
	}
	hostname := tunnel.ID + "." + domain
	if tunnel.Hostname != hostname {
		return fmt.Errorf("hostname %s is not %s", rustdebug.Quote(tunnel.Hostname), hostname)
	}
	if !isTokenHash(tunnel.TokenHash) {
		return errors.New("the token hash is not SHA-256 hex")
	}
	if tunnel.CertificateCSR != nil {
		return csr.CheckTunnelRequest(tunnel.ID, domain, tunnel.Identifiers(), *tunnel.CertificateCSR)
	}
	if tunnel.CertificateIdentifiers != nil {
		return csr.CheckTunnelNames(tunnel.ID, domain, tunnel.Identifiers())
	}
	return nil
}

// alarmMillis 对齐上游 `alarm.filter(|a| *a > 0.0).map(|a| a as u64)`：非正值视为没有 alarm。
func alarmMillis(alarm *float64) *uint64 {
	if alarm == nil || *alarm <= 0 {
		return nil
	}
	value := uint64(*alarm)
	return &value
}

// isTokenHash 对齐上游「64 位且逐字节 `is_ascii_hexdigit`」。
func isTokenHash(value string) bool {
	if len(value) != 64 {
		return false
	}
	for index := 0; index < len(value); index++ {
		byteValue := value[index]
		digit := byteValue >= '0' && byteValue <= '9'
		upper := byteValue >= 'a' && byteValue <= 'f'
		upperHex := byteValue >= 'A' && byteValue <= 'F'
		if !digit && !upper && !upperHex {
			return false
		}
	}
	return true
}
