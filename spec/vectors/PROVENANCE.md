# spec/vectors 测试向量来源说明（PROVENANCE）

本目录是上游 `spec/vectors/` 协议测试向量的**只读镜像**，用于保证 Rust / TypeScript / Go 三份协议实现共享同一组向量、不发生漂移。目录内所有 `.json` 文件必须与上游 pin 逐字节一致，禁止任何手工改动。

## 来源信息

| 项目 | 值 |
| --- | --- |
| 来源仓库 URL | `https://github.com/anomalyco/opentunnel.git` |
| 来源分支 | `dev`（克隆时的默认分支） |
| 上游 pin commit | `b1a27e3df30a25ae1caa0d3a30b2d7ff9585b033` |
| 上游 pin 日期 | 2026-11-18 |
| 本仓库镜像同步日期 | 2026-11-22 |
| 文件数量 | 7 个 `.json`，合计 207 行 |

上游克隆的 `HEAD` 已核对，与上述 pin commit 完全一致。

## 同步命令

克隆上游（需经代理，并强制 HTTP/1.1）：

```bash
env https_proxy=http://127.0.0.1:7890 http_proxy=http://127.0.0.1:7890 git -c http.version=HTTP/1.1 clone --depth 1 https://github.com/anomalyco/opentunnel.git /tmp/opentunnel-upstream
```

逐字节复制向量（不重新格式化、不改写内容）：

```bash
cp /tmp/opentunnel-upstream/spec/vectors/*.json spec/vectors/
```

复制完成后逐个比对 sha256，确认与上游一致（见下表）。

## 逐文件清单

| 文件名 | 行数 | sha256 |
| --- | ---: | --- |
| `api-retry.json` | 46 | `8859b1078f0f8552ad7ade51bd04d3e6d11bfdfb1de0940ed78faecdcf222571` |
| `control.json` | 29 | `b56995932cd39421ab09e41c22f614be33d04b1e40fb606fcdd5cc5a65e0d177` |
| `frames.json` | 6 | `8407bd5ad39704d9796bf534f2e14509ae90733be3b30385b748d1f5ffeff870` |
| `names.json` | 34 | `dd2b83c15a474ae3971229e4dca7fd346d58a9c374910b05c31efeef6eefa32d` |
| `proxy-protocol.json` | 37 | `a65eed97af8f991cc4cce36d715b8c19568940533ccc419ffbfa9cb2c0f4ca6a` |
| `route-options.json` | 45 | `d4f4e0a5a00374f25c3f574f25f580863ae69df3756f7d5ff45ab3ba41cc286d` |
| `routes.json` | 10 | `17126cc3482f39f6d4d182f8dac441846f224fd4ccdc873726c0e93d4fb8ec3e` |
| **合计** | **207** | 7 个文件 |

## 硬规则

1. `upstreamprotocol.md` 是 wire protocol 的**唯一真源**。
2. 变更顺序**必须**为「改 spec → 改 `spec/vectors` → 同步所有客户端 → 最后改实现」；**禁止反向**（不得先改实现，再回头补向量或改 spec）。
3. **禁止手工编辑** `spec/vectors/` 内任何 `.json` 内容：不得增删 key、不得重新格式化、不得改动任何字节；变更只能通过从上游 pin 重新同步完成。
4. `spec/vectors/` 中的向量**必须能被 Go 侧向量测试直接消费**：文件路径与 JSON 结构保持稳定，测试可不经转换直接读取解析。

## 相关约定

- **pin 变更规则**（如何、何时升级上游 pin）指向 `upstreamBASELINE.md`。
- **协议不变量**指向 `upstream` §2。
