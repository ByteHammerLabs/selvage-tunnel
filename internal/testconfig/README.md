# internal/testconfig/

`upstream.json` 是**测试用上游兼容 oracle**，不是产品配置，也不参与运行时。

它固定上游 Rust CLI/server、上游 TS SDK 与 worker contract 的行为值，供：

- Go 测试（`testconfig.Get()`）断言 compatibility profile、契约域名/UA、MySQL
  账号与上游 CLI 存储目录；
- TS 测试（`clients/ts/test/*.test.ts`）读取 `protocol.bridge_subprotocol` 与
  `brand.upstream.*`，避免在测试代码里重复 `opentunnel` 字面量。

## 规则

- **只放测试期望值**。产品默认值在 `config/brand.json`；这里出现
  `opentunnel` 是互操作事实，不是品牌默认。
- 改这里等于改测试基准；必须能指向上游 pin 源码或 `tests/fixtures/worker-contract.json`。
- 字段用 snake_case，与 `config/brand.json` 保持一致，方便两套实现读取。
- Go 通过 `//go:embed upstream.json` 读取；TS 测试用相对路径
  `../../../internal/testconfig/upstream.json` 读取同一文件。
