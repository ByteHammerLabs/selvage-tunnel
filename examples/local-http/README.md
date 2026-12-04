# local-http：类似 `opencode pair --remote` 的示例

这个示例演示 OpenCode **`pair --remote`** 的 relay 模式，用本仓库的 Go client
（`pkg/client`）实现：

- 本机启动一个 HTTP 服务，只监听 loopback；
- 通过 OpenTunnel 把它暴露成 `https://<random-route>.<tunnel-hostname>`；
- 启动后打印一个**一次性 pairing link**：`https://.../auth/connect/<code>`；
- 链接 5 分钟内有效、只能使用一次；打开后设置 session cookie 并跳转到 `/`；
- `/` 与 `/api/session` 需要已配对 cookie，`/health` 保持公开。

这**不是** `pkg/client/peer` 的 P2P host/join：OpenCode 的 `pair --remote` 是
relay（本地 server → OpenTunnel 公网 URL → 浏览器/App 通过一次性链接连接），
本示例对应这个模式。

## 运行

先准备一个 selvage-tunnel API，然后：

```bash
go run ./examples/local-http \
  -api https://your-api.example.com \
  -profile opencode
```

`-route` 默认为空，示例会生成一个随机子域，例如 `pair-1a2b3c4d`。成功后输出：

```text
local service: http://127.0.0.1:53421
public URL:    https://pair-1a2b3c4d.<id>.<domain>
pairing link:  https://pair-1a2b3c4d.<id>.<domain>/auth/connect/<code>
Links work once and expire in 5 minutes.
```

在浏览器打开 `pairing link`。第一次打开会成功配对并跳转到 `/`；再次打开同一
链接会返回 401。配对后可以访问：

```bash
curl -b /tmp/pair.cookies https://pair-1a2b3c4d.<id>.<domain>/api/session
```

如果需要先保存 cookie，可以：

```bash
curl -c /tmp/pair.cookies -L "https://pair-1a2b3c4d.<id>.<domain>/auth/connect/<code>"
```

## 参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-api` | `<ENV_PREFIX>_API` 或品牌 `default_api` | selvage-tunnel API 基地址 |
| `-profile` | `opencode` | 本地 identity 的 profile 名 |
| `-listen` | `127.0.0.1:0` | 本地服务监听地址；默认随机端口 |
| `-route` | 空（随机 `pair-xxxx`） | 公开路由：`@` 是 tunnel 主域名，或单个 DNS label |

`-api` 也可以用品牌环境变量提供，例如：

```bash
SELVAGE_API=https://your-api.example.com \
go run ./examples/local-http -profile opencode
```

使用上游兼容 profile：

```bash
BRAND_PROFILE=opentunnel \
go run ./examples/local-http -api https://your-api.example.com -profile opencode
```

## OpenCode 实际配对流程对照

OpenCode 源码里 `opencode pair --remote` 的流程是：

1. 启动/确保本地 OpenCode server；
2. 用 `@opentunnel/client` 把本地 server 作为某个 route 的目标接入 tunnel；
3. 等待 `https://<route>.<tunnel-hostname>` 出现在 server URLs；
4. 调用本地 server 的 `pair()` 拿到一次性 code 和过期时间；
5. 打印 `<url>/auth/connect/<code>`，链接只能使用一次。

本示例用 `pkg/client` 复刻了同一形状：

| OpenCode | 本示例 |
| --- | --- |
| 本地 OpenCode server | `localHandler` 本地 HTTP 服务 |
| `RemoteTunnel.run` + `@opentunnel/client` | `client.Connect` + `@`/随机 route |
| `client.server.pair()` 生成 code | `pairingState.issue` 生成 code |
| `/auth/connect/<code>` 一次性链接 | 同样的路径与一次性语义 |
| server password/session | `pair_session` cookie |

## 接入自己的应用

把 `localHandler()` 换成你的 `http.Handler`，保留 `/auth/connect/` 或换成你自己的
认证入口。多个路由可以这样绑定：

```go
tunnel, err := c.Connect(profile, client.Routes{
    "app": protocol.NewRoute("127.0.0.1:3000"),
    "api": protocol.NewRoute("127.0.0.1:3001"),
})
```

公开地址为 `https://app.<id>.<domain>` 与 `https://api.<id>.<domain>`。

## 安全边界

- 租户 TLS 只在客户端终止；server 不持有租户私钥，也看不到明文 HTTP。
- 随机 route 让公开地址不容易被猜到；pairing code 只打印一次并带过期时间。
- 本地 target 看到的连接来自本机 client（loopback），不是公网访客地址。
- identity、私钥和证书按品牌 XDG 目录保存；私钥文件权限为 `0600`。
- 示例的 pairing code 在本地进程内生成；生产环境应使用你应用自己的认证/会话实现。
