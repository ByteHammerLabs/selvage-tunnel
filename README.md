# Selvage Tunnel

Selvage Tunnel is a self-hosted **blind TLS tunnel**. The public server reads
only the TLS ClientHello and SNI, then relays the encrypted bytes to a client
that terminates tenant TLS locally. Tenant private keys never leave the client;
only the API domain is terminated on the server.

This is an independent implementation, wire-compatible with the v1
tunnel/bridge API.

> **Status:** public source with Go and TypeScript tests. CI runs `go`,
> `typescript`, and `container`. The Go server/client/CLI and TypeScript SDK are
> implemented; P2P is optional and relay-first, and T-208 short-code PAKE is
> not implemented.

## Why

- **Blind by design:** the relay does not parse or re-encrypt tenant HTTP.
- **Self-hosted:** bring your own PostgreSQL, ACME CA, and DNS provider.
- **Relay-first:** the relay is always available; P2P is an optional transport
  for clients running on both ends and automatically falls back to the relay.
- **Shared protocol:** the Go server, Go client, and TypeScript SDK speak the
  same v1 wire protocol and are checked against the same test vectors.

## How it works

```text
visitor ──TLS ClientHello──▶ :443 ──▶ SNI relay ──WSS bridge──▶ client
                                                              │
                                                              └─▶ local TLS
                                                                  termination
                                                                  └─▶ target
```

1. The server accepts a TLS connection and reads the ClientHello without
   terminating tenant TLS.
2. Connections for the API domain go to the HTTP API, WebSocket bridge, and
   static site.
3. Connections for a tunnel hostname are matched to a route and bridged to the
   client that claimed that route.
4. The client terminates TLS with its locally stored certificate and key, then
   forwards plaintext to the configured target.

## Architecture

```mermaid
flowchart LR
    subgraph Clients["Clients"]
        V["Visitor / browser"]
        GC["Go client / CLI"]
        TS["TypeScript SDK"]
        PH["Peer host"]
        PJ["Peer join"]
        TARGET["Local target"]
    end

    subgraph Server["Selvage Tunnel server"]
        TLS["TLS entry<br/>PROXY + ClientHello / SNI"]
        API["API TLS<br/>HTTP + WebSocket"]
        RELAY["SNI relay<br/>bridge sessions"]
        SVC["service<br/>tunnel state"]
        STORE["store<br/>PostgreSQL"]
        JOBS["jobs / issuer<br/>ACME or local CA"]
        PEER["peer room<br/>signaling + relay"]
        MESH["cluster / mesh<br/>multi-machine"]
    end

    subgraph External["External"]
        PG[("PostgreSQL")]
        CA["ACME CA / DNS"]
    end

    V -->|"TLS ClientHello"| TLS
    TLS -->|"API domain"| API
    TLS -->|"tunnel SNI"| RELAY
    API <-->|"HTTP API / WSS"| GC
    API <-->|"HTTP API / WSS"| TS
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
    PH <-->|"ICE / QUIC"| PJ

    RELAY <--> MESH
```

## Components

| Component | Responsibility |
| --- | --- |
| Server | 443 SNI relay, HTTP API, bridge sessions, certificate jobs, optional cluster mesh |
| Go client | Tunnel lifecycle, local key/CSR, certificate renewal, local TLS termination |
| CLI | Profile/storage management, tunnel and route commands, optional service mode |
| TypeScript SDK | Node client/protocol implementation sharing the same wire contracts |
| P2P transport | Optional peer mode using ICE/QUIC, with mandatory relay fallback |
| PostgreSQL | Tunnels, jobs, server certificates, rate limits, schema migrations |

## Examples

Two runnable examples are included:

- [`examples/local-http`](examples/local-http/README.md) - a Go client example
  that starts a loopback HTTP service, publishes it through the relay, and
  prints a one-time pairing link.
- [`clients/ts/examples`](clients/ts/examples/README.md) - a TypeScript
  `remote-pair` example with host and remote roles sharing chat and file
  transfer through the relay.

Run the Go example:

```bash
go run ./examples/local-http \
  -api https://your-api.example.com \
  -profile remote
```

Run the TypeScript example:

```bash
cd clients/ts
npm ci
npm run example:remote-pair -- \
  --api https://your-api.example.com \
  --profile remote
```

Both examples are relay-mode demos. P2P peer mode is separate and optional.

## Build and test

```bash
make gate
```

`make gate` runs `gofmt`, `go vet`, `go build`, `go test -race`, and the
TypeScript typecheck/tests. PostgreSQL-backed tests use `TEST_DATABASE_URL`;
without it they skip explicitly.

## Security boundary

- Tenant TLS is never terminated on the server.
- Tenant private keys are generated and stored only by the client.
- The server stores CSRs for renewal, not tenant private keys.
- Visitor identity comes from the bridge `open.peer` message or a trusted PROXY
  header; HTTP forwarding headers are not trusted.
- P2P v3 (the default) uses one-time `nameplate-secret` codes: the server sees
  only the 13-character nameplate, never the secret, and a closed nameplate cannot
  be reused. P2P v2 is a 26-character transition mode (`--v2-pairing`); P2P v1 is
  removed.
- P2P v3/v2 encrypt offer/answer metadata with a code-derived AEAD and bind the
  pairing HMAC to the TLS exporter. `--relay-only` skips ICE/STUN/QUIC entirely
  and never discloses local candidates; combine it with TURN or a proxy for IP
  privacy. `--private-mode` also forces the relay, seals every relay frame as
  a fixed 32 KiB AEAD cell (v2), and adds idle cover traffic; both peers must
  opt in and negotiate `private_version=2`. It hides cell lengths, cover
  markers, and TLS record sizes from the relay, but not total volume, timing,
  or source IPs.
  Without private mode the server still sees connection source IPs, timing, and
  frame sizes. `--relay-url` (repeatable; `SELVAGE_P2P_RELAY_URLS`) adds an
  ordered pool of relay base URLs; the server-provided relay is tried first and
  a failed candidate falls back to the next. Plaintext `ws://` pool entries are
  accepted only for loopback.
  P2P room logs do not contain nameplates, tokens, source IPs, or ICE metadata.
  `--sas <6 digits>` can require an out-of-band SAS comparison;
  `--expect-identity <fingerprint>` can require a pinned Ed25519 identity;
  `--code-file <path>` keeps the room code out of argv/stderr.
- Blind Peer P0 is complete, and P1 now includes optional private mode and a
  relay endpoint pool: v3 one-time pairing, Ed25519 identity/TOFU/QR/SAS,
  metadata log redaction, relay-only privacy, fixed-cell private relay,
  connection-time relay fallback, P2P v1 removal, direct QUIC
  identity/ALPN regression coverage, and `--code-file` are implemented. Direct
  QUIC also locks Go 1.26's hybrid post-quantum key exchange
  (`X25519MLKEM768`/`SecP256r1MLKEM768`; key exchange only). Use
  `peer identity`, `peer trust`, `peer verify`, `--expect-identity`, and
  `--code-file` to inspect/pin a peer or keep the room code out of argv.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and deployment notes.

## Compatibility

- v1 bridge subprotocol: `opentunnel`.
- The default product profile is `selvage-tunnel`; an `opentunnel` compatibility
  profile preserves the v1 wire names where interoperability requires them.
- P2P peer mode is additive and optional; v3 is the default, v2 is a transition
  mode, and P2P v1 is removed. Anonymous visitors always use the relay.

## License

MIT. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for upstream protocol and
test-vector attribution.
