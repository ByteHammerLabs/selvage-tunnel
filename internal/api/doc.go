// Package api 是 HTTP API 层，对齐上游 server http.rs 的单机部分：
// 路径分段、响应构造、状态码与响应体逐字节一致，契约回放见 contract_test.go
// （G1-03，上游 tests/fixtures/worker-contract.json + tests/contract.rs::matches_the_worker）。
package api
