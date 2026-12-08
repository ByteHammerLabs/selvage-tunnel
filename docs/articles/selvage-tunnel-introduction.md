# Selvage Tunnel：把本地服务安全地放到公网，而不把私钥交给服务器

很多开发者都遇到过这些需求：

- 把 `localhost:3000` 的页面发给客户看；
- 让 Stripe、GitHub 的 webhook 打到本地开发机；
- 在外网访问家里的 NAS、路由器管理页或内网服务；
- 给内部工具一个稳定的 HTTPS 域名，但不想把服务直接暴露在公网。

传统做法是端口映射、公网 IP、反向代理，或者用 ngrok / Cloudflare Tunnel 这类托管隧道。它们很方便，但流量通常要经过第三方，证书和私钥的信任边界也未必符合自托管要求。

**Selvage Tunnel** 是一个自托管的 **blind TLS tunnel**：它把本地或内网服务通过自有域名暴露到公网，同时让租户 TLS 和私钥始终留在客户端。对租户隧道，server 只读 TLS ClientHello 和 SNI，转发加密字节，不解密租户流量；只有 API 域名由 server 自己终止 TLS。

项目是独立实现，与 OpenTunnel v1 tunnel/bridge wire protocol 兼容。

---

## 一、完整架构

先看整体架构：

```mermaid
flowchart LR
    subgraph Visitor["访客侧"]
        V["Browser / curl / webhook"]
    end

    subgraph Server["Selvage Tunnel server"]
        TLS["443 TLS entry<br/>PROXY + ClientHello / SNI"]
        API["API TLS<br/>HTTP API + WSS bridge + 静态站"]
        RELAY["SNI relay<br/>bridge sessions"]
        SVC["service<br/>tunnel / route state"]
        STORE["store<br/>tunnel / jobs / certs / limits"]
        JOBS["jobs / issuer<br/>ACME DNS-01 或本地 CA"]
        PEER["peer room<br/>P2P signaling + relay"]
        MESH["cluster / mesh<br/>多机位置表 + 转发"]
    end

    subgraph Clients["客户端侧"]
        GC["Go client / CLI"]
        TS["TypeScript SDK"]
        PH["Peer host（可选）"]
        PJ["Peer join（可选）"]
        TARGET["Local target<br/>127.0.0.1 / 内网服务"]
    end

    subgraph External["外部依赖"]
        PG[("PostgreSQL")]
        CA["ACME CA / DNS provider"]
    end

    V -->|"TLS ClientHello"| TLS
    TLS -->|"API 域名"| API
    TLS -->|"隧道 SNI"| RELAY

    API <-->|"HTTPS / WSS"| GC
    API <-->|"HTTPS / WSS"| TS

    RELAY <-->|"bridge frames"| GC
    RELAY <-->|"bridge frames"| TS

    GC --> TARGET
    TS --> TARGET

    RELAY --> SVC
    SVC <--> STORE
    STORE <--> PG
    SVC --> JOBS
    JOBS --> CA

    API --> PEER
    PH <-->|"signaling / relay"| PEER
    PJ <-->|"signaling / relay"| PEER
    PH <-->|"ICE / QUIC 直连"| PJ

    RELAY <--> MESH
```

如果渲染器不支持 Mermaid，可以看这个等价简图：

```text
访客 Browser / curl / webhook
        │
        │ TLS ClientHello
        ▼
┌────────────────────────────── Selvage Tunnel server ──────────────────────────────┐
│                                                                                  │
│  :443 TLS entry                                                                  │
│    ├── API 域名 ──────────────▶ API TLS（HTTP API / WSS bridge / 静态站）          │
│    └── 隧道 SNI ──────────────▶ SNI relay ──WSS bridge──▶ Go client / TS SDK        │
│                                      │                         │                 │
│                                      ▼                         ▼                 │
│                                  service / route         本地 TLS 终止            │
│                                      │                         │                 │
│                                      ▼                         ▼                 │
│                              PostgreSQL / jobs           localhost / 内网 target   │
│                                                                                  │
│  peer room（可选）◀── signaling / relay ──▶ Peer host / Peer join                  │
│        ▲                                      │                                  │
│        └──────────── ICE / QUIC 直连 ─────────┘                                  │
│                                                                                  │
│  cluster / mesh：多台 server 之间的位置表与跨机转发                                │
└──────────────────────────────────────────────────────────────────────────────────┘
```

### 核心设计只有一句话

> **server 只做 SNI 路由和加密字节转发；租户 TLS 在客户端本地终止，私钥永不上传。**

### 组件职责

| 模块 | 作用 |
| --- | --- |
| Go server | 443 SNI relay、HTTP API、WSS bridge、隧道/路由状态、证书任务、可选多机集群 |
| Go client / CLI | 主动连 server、本地 TLS 终止、密钥/CSR、证书续期、路由管理 |
| TypeScript SDK | Node 侧客户端，和 Go 共用同一套 v1 wire protocol |
| PostgreSQL | tunnel、jobs、server certificate、rate limit、schema migration |
| ACME / 本地 CA | DNS-01 签发、续期；私钥只在客户端 |
| P2P transport | 可选 peer mode，ICE/QUIC 直连，失败自动回落 relay |
| cluster / mesh | 多机位置表、跨机转发、可选高可用部署 |

---

## 二、一条请求是怎么走的

以 `https://demo.example.com` 为例：

```text
1. 访客浏览器连接 demo.example.com:443
2. 对租户隧道，server 只读 TLS ClientHello，从 SNI 得到 demo.example.com
3. server 查 route，把这条 TCP 连接转给持有该 tunnel 的客户端
4. 双方通过 WSS bridge 传二进制帧
5. 客户端用本地证书和私钥完成 TLS 握手
6. 客户端把解密后的 HTTP 请求转发给 127.0.0.1:3000
7. 响应沿原路返回
```

对访客来说，这就是一个正常的 HTTPS 网站。

对 server 来说：

- 它看到 ClientHello、SNI、源 IP、时序、流量和帧大小；
- 它**不**看到租户 HTTP 明文；
- 它**不**持有租户私钥；
- 它只保存 CSR，用于证书续期。

这就是 “blind TLS” 的含义：**不是 server 看不到任何东西，而是 server 看不到租户内容。**

---

## 三、它能做什么：几个具体例子

### 例 1：把本地 Web 应用临时放到公网

假设你本机有一个服务：

```text
http://127.0.0.1:3000
```

你希望客户通过：

```text
https://demo.example.com
```

访问它，但不想开公网 IP、不想在路由器做端口映射，也不想把 TLS 私钥交给一台公网服务器。

使用 Selvage Tunnel 后：

- 客户端主动向 server 建立 WSS bridge；
- server 按 SNI 把 `demo.example.com` 的 TLS 连接转发给客户端；
- 客户端用本地证书和私钥完成 TLS 握手；
- 再把明文请求转发给 `127.0.0.1:3000`。

> 注意：route target 需要能接受**明文 HTTP**。如果 target 只提供 HTTPS，要先在客户端侧加一层本地反向代理，或在 target 前放一个 HTTP 入口。

仓库里有一个可运行的 Go 示例：

```bash
go run ./examples/local-http \
  -api https://your-api.example.com \
  -profile remote
```

这个示例会启动一个 loopback HTTP 服务，通过 relay 发布，并打印一次性的配对链接。

---

### 例 2：本地调试 webhook

Stripe、GitHub、支付回调、CI 回调都需要一个公网 URL。

你可以把：

```text
https://hooks.example.com  →  127.0.0.1:8080
```

配置成一个 route。外部服务把 webhook POST 到 `hooks.example.com`，server 只按 SNI 转发 TLS，客户端在本地终止 TLS，再把 HTTP 请求交给 `127.0.0.1:8080`。

好处是：

- 不需要每次重启 ngrok 换域名；
- 域名和证书由你自己控制；
- 请求内容不会在 server 上被解密；
- 本地调试代码可以继续用 `localhost` 的调试工具。

---

### 例 3：外网访问家里的 NAS / 管理页

假设家里 NAS 上有一个 HTTP 管理页（或者用本地反向代理把 HTTPS 管理页转成 HTTP）：

```text
http://192.168.1.10:5000
```

你可以在内网机器上运行客户端，把：

```text
https://nas.example.com  →  192.168.1.10:5000
```

映射出去。客户端主动向外建立连接，所以不需要公网 IP，也不需要在路由器上开放入站端口。

注意：route target 需要能接受明文 HTTP。如果 NAS 只提供 HTTPS，不要直接把 target 指向 HTTPS 端口；先在客户端侧用本地反向代理把 HTTPS 转成 HTTP。NAS 自己的证书和私钥仍由 NAS/客户端侧管理；Selvage Tunnel 不替它终止租户 TLS。

---

### 例 4：一个 tunnel，多个路由

一个 tunnel 可以声明多个 route。例如：

| 公网域名 | 本地 target |
| --- | --- |
| `demo.example.com`（`@`） | `127.0.0.1:3000` |
| `api.demo.example.com` | `127.0.0.1:8080` |
| `admin.demo.example.com` | `127.0.0.1:9090` |

这样一套客户端进程可以同时服务前端、API 和后台。

route 名支持 `@` 或单个 DNS label，更深层的名字不会匹配。

---

### 例 5：用 TypeScript SDK 做远程协作工具

除了暴露 HTTP 服务，项目还提供了 TypeScript SDK。仓库里有一个 `remote-pair` 示例：

```bash
cd clients/ts
npm ci
npm run example:remote-pair -- \
  --api https://your-api.example.com \
  --profile remote
```

host 和 remote 两个角色可以通过 relay 共享聊天和文件传输。

这个例子展示的是 relay 模式；P2P peer mode 是另一条可选路径。

---

### 例 6：两台都运行客户端时，可选 P2P 直连

如果两端都运行 Selvage Tunnel 客户端，可以使用可选的 peer mode：

```text
Peer host  ── ICE/QUIC 直连 ──  Peer join
     │                              │
     └──────── relay fallback ──────┘
```

适合：

- 两台机器之间传大文件；
- 内网设备互连；
- 希望内容不经过 relay 的 peer 场景。

设计上坚持 **relay-first**：

- 直连失败、超时或路径失效时，自动回落到 relay；
- relay 仍然只转发加密字节；
- 匿名访客仍然走 relay，P2P 不取代 relay；
- `--relay-only` 可以完全跳过 ICE/STUN/QUIC；
- `--private-mode` 会把 relay frame 密封成固定 32 KiB 的 AEAD cell，隐藏帧大小和 cover 标记，但不隐藏总量/时序/源 IP；
- 支持 `--sas`、`--expect-identity`、`--code-file` 等带外确认/身份固定手段。

再次强调：这**不是匿名网络**，也不承诺抵抗全局流量分析。

---

### 例 7：自托管证书和集群

证书链路是：

```text
client 本地生成私钥 + CSR
        │
        ▼
server / ACME DNS-01 或本地 CA 签发
        │
        ▼
证书回给 client；私钥从未离开 client
```

支持 ACME DNS-01、本地测试 CA、Cloudflare/Exec 等 DNS provider 抽象；证书到期前自动续期。

多机部署时，server 之间通过 mesh 维护 tunnel/route 位置表，visitor 命中任意一台机器后，可以转发到持有 bridge 的机器。对于需要多区域入口或高可用的自托管部署，这是可选的扩展。

---

## 四、它不是什么

这一点很重要：

- 它不是 VPN，不是匿名网络，也不是 Tor/mixnet；
- server 仍然能看到连接元数据：源 IP、时序、总流量、未加密时的帧大小；
- `private mode` 只隐藏 relay 的记录级帧大小、cover 标记和 TLS record 长度，**不隐藏总流量、时序、源 IP**；
- P2P 是可选 transport，匿名访客仍然走 relay；
- 短码 PAKE 尚未实现，当前 v3 使用一次性 nameplate + 128-bit secret + Ed25519/TOFU/SAS；不宣称 “短码配对已完成”。

---

## 五、为什么这个实现值得一看

除了 “能用”，这个项目在工程上做了两件比较硬的事：

1. **协议兼容不是靠口头保证**  
   开发过程中维护上游 inventory、测试向量、193 个上游测试和 818 个符号的逐项对比，作为 parity 门禁；Go server、Go client、TypeScript SDK 共用同一套 v1 wire protocol。

2. **安全边界写进了实现和文档**  
   租户 TLS 不在 server 终止；私钥只在客户端；visitor 身份只信 bridge `open.peer` 或可信 PROXY header；P2P 的 non-claims 明确写在文档里，不把 “看不到内容” 扩大成 “匿名”。

---

## 六、适合谁

- 需要 **类似 ngrok / Cloudflare Tunnel 使用场景的自托管入口方案** 的开发者和小团队；
- 对租户私钥、TLS 终止位置有合规或安全要求的企业；
- 用 Go 做服务端、用 TypeScript 写工具链的团队；
- 想在家里/实验室把内网服务安全暴露到公网，但不想开入站端口的人；
- 想研究 SNI relay、WSS bridge、ACME、cluster/mesh、P2P fallback 的工程师。

---

## 七、项目地址

公开仓库：

```text
https://github.com/ByteHammerLabs/selvage-tunnel
```

MIT License。独立实现，与 OpenTunnel v1 wire protocol 兼容；P2P 是可选扩展，匿名访客始终使用 relay。

如果你只想记住一句话：

> **Selvage Tunnel 让本地服务通过自有域名被公网访问，但把 TLS 和私钥留在自己手里。**
