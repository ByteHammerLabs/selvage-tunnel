# @selvage-tunnel/client (TypeScript)

Phase 2 TS client. Plain TypeScript, Node 22 LTS, no Bun, no Effect.

## Local toolchain (nvm)

This machine uses `nvm`; the pinned version is in `.nvmrc`:

```bash
source ~/.nvm/nvm.sh
nvm install          # reads .nvmrc (22.22.0)
nvm use
node --version       # v22.22.0
npm ci
```

`node` is not on the default non-login PATH; always `source ~/.nvm/nvm.sh` first.
Do not use `bun` for this package.

## Commands

```bash
npm test             # vitest
npm run typecheck    # tsc --noEmit
npm run build        # tsc -> dist
```

The package is wire-compatible with the upstream v1 protocol; it does not copy
or depend on `effect`, `@opentunnel/client` or `@opentunnel/protocol`.

## API surface

`Client` is promise-first. `create` provisions a key/CSR, binds it and waits for the
certificate; `ensure` reconciles the saved identity with the API; `connect` ensures the
identity and starts the bridge:

```ts
import { Client, Storage } from "@selvage-tunnel/client";

const client = new Client({
  api: new URL(process.env.OPENTUNNEL_API ?? "https://opentunnel.xyz"),
  storage: Storage.default(),
});

const identity = await client.create("default");
const tunnel = await client.connect("default", {
  api: { target: "127.0.0.1:8080", proxyProtocol: "v1" },
  "@": "127.0.0.1:8080",
});

tunnel.on("event", (event) => console.log(event));
console.log(tunnel.status(), tunnel.urls);
await tunnel.setRoutes({ web: "127.0.0.1:3000" });
await tunnel.close();
```

`Client.list` / `profiles` / `pending` / `resume` / `remove` / `dispose` cover the stored
identities. `connect` accepts an `AbortSignal`, `onEvent`, `onRouteConflict`, and
`onProgress`. `Tunnel` exposes `status()`, `urls`, `events` (async iterable), `closed`,
`setRoutes`, and `close`.

## Transport

The API and the bridge use `node:http(s)`/`ws` directly. An explicit `proxy` option or
`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` (with `NO_PROXY`) selects an HTTP CONNECT
tunnel; unsupported schemes fail with a clear error that does not include credentials.
`OPENTUNNEL_CA_CERT` or the `caCert` option supplies a development CA.

## Verification

`npm test` covers protocol vectors, API retries, storage permissions, CSR verification,
bridge forwarding, PROXY v1/v2, route conflicts, certificate renewal, proxies, and
AbortSignal handling. From the repository root, run `make gate-ts`; the real Go server
interop is `make gate-g2-ts-client` (needs `TEST_DATABASE_URL`).
