# opencode-pair.ts — OpenCode `pair --remote` 风格示例

这是一个 TypeScript 客户端示例，用本仓库的 `@selvage-tunnel/client` 模拟
OpenCode **`opencode pair --remote`** 的整体流程：

```text
本地 host 页面 ─┐
                 ├─ SSE 消息 + 文件上传/下载
远程 paired 页面 ┘
        │
        └─ 全部经过 OpenTunnel / selvage-tunnel relay
```

它不是 P2P，也不是 OpenCode 本体。它演示的是 relay 模式下“本地服务 + 远程
paired 客户端”的行为。

---

## 1. 它到底是什么

启动后，示例会：

1. 在本机启动一个 HTTP 服务；
2. 用 TS client 创建/复用一个 tunnel；
3. 把随机 route 绑定到本地服务；
4. 打印：
   - 本地 host 页面；
   - 公网 URL；
   - 一次性 pairing link；
5. 两端打开页面后共享：
   - 文本消息（SSE 广播）；
   - 文件上传/下载。

和 OpenCode 的对应关系：

| OpenCode | 本示例 |
| --- | --- |
| 本地 OpenCode server | `localHandler` 本地 HTTP 服务 |
| `@opentunnel/client` 接 tunnel | `@selvage-tunnel/client` |
| `opencode pair` 的一次性链接 | `/auth/connect/<code>` |
| 远程 App 上传附件 | `POST /api/files` 流式写到本地临时目录 |
| App 读取文件/媒体 | `GET /api/files/<id>` 流式下载 |

**不是** `pkg/client/peer` 的 host/join P2P 模式。

---

## 2. 快速开始

### 2.1 环境

- Node.js >= 22（本仓库实测 `v22.22.0`）
- 一个可用的 selvage-tunnel 或 upstream OpenTunnel API
- 本地 CA 测试时需要 CA PEM 文件

```bash
cd clients/ts
npm ci
```

### 2.2 连接 selvage-tunnel

```bash
cd clients/ts
export PATH="$HOME/.nvm/versions/node/v22.22.0/bin:$PATH"

npm run example:opencode-pair -- \
  --api https://your-selvage-tunnel-api.example.com \
  --profile opencode
```

本地 CA + 非 443 端口测试：

```bash
npm run example:opencode-pair -- \
  --api https://localhost:9443 \
  --ca-cert /tmp/selvage-tunnel-ca.pem \
  --public-port 9443 \
  --storage /tmp/opencode-pair-strand \
  --profile opencode \
  --route pair-demo
```

### 2.3 连接 upstream OpenTunnel

```bash
npm run example:opencode-pair -- \
  --api https://localhost:9444 \
  --ca-cert /tmp/upstream-ca.pem \
  --public-port 9444 \
  --storage /tmp/opencode-pair-upstream \
  --profile opencode \
  --route pair-demo
```

切换 server 时使用不同的 `--storage`，避免复用另一套 server 的 tunnel identity。

---

## 3. 启动后怎么操作

启动成功会看到类似输出：

```text
local service: http://127.0.0.1:51090
host page:     http://127.0.0.1:51090/?host=<host-token>
public URL:    https://pair-demo.<id>.<hostname>:9443
pairing link:  https://pair-demo.<id>.<hostname>:9443/auth/connect/<code>
Links work once and expire in 5 minutes.
```

### 聊天

1. 本机浏览器打开 `host page`；
2. 另一个浏览器 profile / 设备打开 `pairing link`；
3. 两端都会显示 `connected as host` / `connected as remote`；
4. 任意一端发送消息，另一端立即收到。

### 文件

1. 在任意一端的 `Files` 区域选择文件并上传；
2. 另一端会收到文件事件，显示文件名、大小、SHA-256 前 12 位；
3. 点击下载链接，从本地 server 下载文件；
4. 两端文件 SHA-256 应一致。

> `pairing link` 只能使用一次，5 分钟过期；`host page` 的 token 是本地 secret，不要分享。

---

## 4. 文件传输怎么实现的

文件不是 OpenTunnel 的功能，而是这个示例的本地 HTTP 服务实现的。

### 上传

```text
远程浏览器
  │ POST /api/files?name=payload.bin
  │ body = 文件流
  ▼
OpenTunnel/selvage-tunnel relay
  ▼
本机 tunnel client
  ▼
本地示例 server
  ▼
临时文件 + SHA-256
  │
  └── 返回 {id, name, size, sha256}
```

- 流式写入，不把整个文件放内存；
- 默认上限 **256 MiB**；
- 文件保存在 `mkdtemp` 创建的本地临时目录；
- 示例退出时删除临时目录。

### 下载

```text
远程浏览器 / host 页面
  │ GET /api/files/<id>
  ▼
relay（远程时）
  ▼
本地示例 server 读取临时文件
  ▼
流式返回；支持 Range
```

### 用 curl 验证

先完成 pairing，并准备变量：

```bash
link='粘贴 pairing link'
host=$(python3 -c 'import urllib.parse,sys; print(urllib.parse.urlparse(sys.argv[1]).hostname)' "$link")
port=$(python3 -c 'import urllib.parse,sys; print(urllib.parse.urlparse(sys.argv[1]).port or 443)' "$link")
ca=/tmp/selvage-tunnel-ca.pem
```

配对并保存 cookie：

```bash
curl -sS -L -c /tmp/pair.cookies \
  --cacert "$ca" \
  --connect-to "$host:$port:127.0.0.1:$port" \
  "$link" -o /dev/null
```

上传 1 MiB：

```bash
head -c 1048576 /dev/urandom > /tmp/payload.bin

curl -sS -b /tmp/pair.cookies \
  --cacert "$ca" \
  --connect-to "$host:$port:127.0.0.1:$port" \
  -H 'Content-Type: application/octet-stream' \
  --data-binary @/tmp/payload.bin \
  "https://$host:$port/api/files?name=payload.bin" \
  -o /tmp/upload.json

cat /tmp/upload.json
id=$(python3 -c 'import json; print(json.load(open("/tmp/upload.json"))["id"])')
```

下载并校验：

```bash
curl -sS -b /tmp/pair.cookies \
  --cacert "$ca" \
  --connect-to "$host:$port:127.0.0.1:$port" \
  "https://$host:$port/api/files/$id" \
  -o /tmp/downloaded.bin

shasum -a 256 /tmp/payload.bin /tmp/downloaded.bin
```

两个 SHA-256 必须一致。

Range 测试：

```bash
curl -sS -D /tmp/range.headers \
  -b /tmp/pair.cookies \
  --cacert "$ca" \
  --connect-to "$host:$port:127.0.0.1:$port" \
  -r 0-99 \
  "https://$host:$port/api/files/$id" \
  -o /tmp/part.bin

head -1 /tmp/range.headers   # HTTP/1.1 206 Partial Content
wc -c < /tmp/part.bin        # 100
```

---

## 5. 端点

| 端点 | 说明 |
| --- | --- |
| `/` | 聊天/文件页面；需要 host 或 paired cookie |
| `/health` | 公开健康检查 |
| `/api/events` | SSE：`ready`、`message`、`file`、`file-removed` |
| `POST /api/message` | `{"text":"..."}`，广播给所有客户端 |
| `GET /api/files` | 文件元数据列表 |
| `POST /api/files?name=<name>` | 流式上传，最大 256 MiB，返回 SHA-256 |
| `GET /api/files/<id>` | 流式下载，支持 `Range` |
| `DELETE /api/files/<id>` | 删除文件 |
| `/api/session` | 当前连接角色/状态 |
| `/api/echo` | 字节级回显，用于 1 MiB 传输检查 |
| `/auth/connect/<code>` | 一次性远程 pairing link |

---

## 6. 参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--api` | `<ENV_PREFIX>_API` 或品牌默认值 | selvage-tunnel / OpenTunnel API |
| `--profile` | `opencode` | identity 的 profile 名 |
| `--route` | 随机 16 位 hex label | 公开 route：`@` 或单个 DNS label |
| `--listen` | `127.0.0.1:0` | 本地 HTTP 监听地址 |
| `--ca-cert` | 品牌 CA 环境变量 | 额外 CA PEM |
| `--public-port` | 无 | 给打印的 public/pairing URL 加端口，仅本地测试用 |
| `--storage` | 品牌 XDG 数据目录 | identity 存储目录 |

---

## 7. 实测结果

同一份 TS 客户端分别对以下两套 relay 跑过：

- selvage-tunnel Go server（PostgreSQL + 本地 CA）
- upstream OpenTunnel Rust server（pin `f2508a4d...`，MySQL + 本地 CA）

结果：

| 检查 | selvage-tunnel | upstream |
| --- | --- | --- |
| host/remote SSE 连接 | PASS | PASS |
| host 消息广播到 remote | PASS | PASS |
| remote 消息广播到 host | PASS | PASS |
| 1 MiB 上传/下载 | SHA-256 一致 | SHA-256 一致 |
| 100 MiB 上传/下载 | SHA-256 一致 | SHA-256 一致 |
| Range `bytes=0-99` | 206 / 100 bytes | 206 / 100 bytes |
| DELETE | 204 | 204 |
| pairing link 重用 | 401 | 401 |

100 MiB 实测耗时（本机经 SSH 隧道，仅作 sanity）：

- selvage-tunnel：上传约 10 s，下载约 10 s
- upstream OpenTunnel：上传约 9 s，下载约 9 s

---

## 8. 排障

### 页面 401

- host 页面必须用带 `?host=<token>` 的链接打开；
- pairing link 只能使用一次，5 分钟过期；
- 重新启动示例会生成新的 host token 和 pairing link。

### 浏览器证书错误

本地 CA 只用于测试。可以用 `curl --cacert`，或把 CA 导入系统/浏览器信任库。
正式部署应使用真实证书。

### 看不到服务端数据日志

server 是 blind relay，默认不记录 payload。selvage-tunnel server 可开：

```bash
LOG_LEVEL=debug
```

然后看：

```text
tunnel connection opened ... conn=1 sni=...
tunnel connection closed ... bytes_in=... bytes_out=...
```

upstream Rust server 使用 `RUST_LOG`（上游自己的日志变量），Go server 使用
`LOG_LEVEL`。

### Node 版本

需要 Node >= 22。检查：

```bash
node -v
```

---

## 9. 和 OpenTunnel / OpenCode 的边界

- **OpenTunnel 没有文件 API**。它只提供 blind TLS relay。
- 文件能力是应用层：本示例模拟 OpenCode 的 `experimental.file.write` /
  `file.read` / 文件流。
- 文件先到本地 server，再由另一端下载；不是客户端 A → B 的 P2P 直传。
- 真正 P2P 文件传输需要 `pkg/client/peer` 的 ICE/QUIC 模式，并保留 relay 回落。
