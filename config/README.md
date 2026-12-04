# config/

`brand.json` 是 Go 与 TypeScript 共用的**运行时品牌配置**，也是产品可见名称、
User-Agent、指标前缀、默认 API/domain/email、错误文案与 wire token 的唯一真源。
Go 代码不得再写死这些值。

## 结构

```json
{
  "default_profile": "selvage-tunnel",
  "protocol": {
    "bridge_subprotocol": "opentunnel",
    "p2p_subprotocol": "selvage-tunnel.p2p.v1"
  },
  "profiles": {
    "selvage-tunnel": {
      "name": "selvage-tunnel",
      "display_name": "Selvage Tunnel",
      "user_agent": "selvage-tunnel/{version}",
      "server_user_agent": "selvage-tunnel-server/{version}",
      "sdk_user_agent": "selvage-tunnel-sdk/0.1.0",
      "env_prefix": "SELVAGE",
      "storage_dir": "selvage-tunnel",
      "default_api": "",
      "no_api_error": "no API endpoint configured; set {env_prefix}_API or --api"
    }
  }
}
```

- `protocol` 是跨实现共享的 wire 名（v1 bridge、P2P、mesh、forward、control）。
  **修改它属于协议变更**，必须同步 `spec/` 与所有客户端，不能当作普通改名。
- `profiles` 里每个 profile 的 `env_prefix` 决定该 profile 读取哪套环境变量
  （默认 `SELVAGE_*`，上游兼容 profile 为 `OPENTUNNEL_*`）。
- `default_api`、`domain`、`acme_email`、`cloudflare_zone_id` 默认 profile 留空，
  由部署环境显式配置；`opentunnel` profile 保留上游值。
- 模板占位符：`{version}`、`{name}`、`{display_name}`、`{env_prefix}`。

## 选择与覆盖

```bash
# 默认 profile（selvage-tunnel）
selvage-tunnel-server

# 上游兼容 profile：品牌、默认 API、旧指标名、OPENTUNNEL_* 环境变量
BRAND_PROFILE=opentunnel selvage-tunnel-server

# 二进制构建后替换整份配置（Go 与 TS 都支持）
BRAND_FILE=/etc/selvage-tunnel/brand.json selvage-tunnel-server
```

`BRAND_FILE` 必须是完整、结构相同且通过校验的 JSON；profile 缺字段会启动失败，
不会静默回退到内置值。Go 侧由根 `config` 包 `//go:embed brand.json` 嵌入，
`pkg/protocol.LoadBrand` 解析；TS 侧 `clients/ts/src/brand.ts` 读取同一文件，
构建时复制到 `clients/ts/dist/brand.json`。

## 相关文件

- `pkg/protocol/brand.go` — Go 解析、校验与模板渲染。
- `clients/ts/src/brand.ts` — TS 解析（snake_case 配置映射为 camelCase API）。
- `internal/testconfig/upstream.json` — **测试 oracle**，不是产品配置；见
  `internal/testconfig/README.md`。
