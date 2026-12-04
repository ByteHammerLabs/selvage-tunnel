# @selvage-tunnel/client (TypeScript)

TypeScript client for the v1 tunnel/bridge protocol. Node 22 LTS, plain
TypeScript, no runtime framework.

## Install and test

```bash
npm ci
npm test             # vitest
npm run typecheck    # tsc --noEmit
npm run build        # tsc -> dist
```

## API surface

`Client` is promise-first. `create` provisions a key/CSR, binds it, and waits
for the certificate; `ensure` reconciles the saved identity with the API;
`connect` ensures the identity and starts the bridge:

```ts
import { Client, Storage } from "@selvage-tunnel/client";

const client = new Client({
  api: new URL(process.env.SELVAGE_API ?? "https://your-api.example.com"),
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

`Client.list` / `profiles` / `pending` / `resume` / `remove` / `dispose` cover
stored identities. `connect` accepts an `AbortSignal`, `onEvent`,
`onRouteConflict`, and `onProgress`. `Tunnel` exposes `status()`, `urls`,
`events` (async iterable), `closed`, `setRoutes`, and `close`.

## Transport

The API and bridge use `node:http(s)` and `ws` directly. An explicit `proxy`
option or `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` (with `NO_PROXY`) selects
an HTTP CONNECT tunnel; unsupported schemes fail with an error that does not
include credentials. `SELVAGE_CA_CERT` or the `caCert` option supplies a
development CA.

## Verification

`npm test` covers protocol vectors, API retries, storage permissions, CSR
verification, bridge forwarding, PROXY v1/v2, route conflicts, certificate
renewal, proxies, and AbortSignal handling. From the repository root, run
`make gate`.
