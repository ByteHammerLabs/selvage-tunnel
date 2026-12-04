# TypeScript remote-pair example

`remote-pair.ts` is a two-client chat and file-sharing demo. One process starts
a loopback-only HTTP service, publishes it through the relay, and prints a
one-time pairing link. A second device opens that link and joins the same
session.

The example uses only Node's built-in `http` module. There is no Express, no
database, and no persistence: pairing state, chat history, and file metadata
live in memory; uploaded files live in a temporary directory.

## Two roles, one example

`remote-pair.ts` is one program with two client roles. Both roles share the
same `DemoSession`, chat history, file list, and `/api/*` endpoints. The
difference is how the browser authenticates and which path it takes.

### Role 1: host (local)

```text
┌──────────────┐   http://127.0.0.1:<port>/?host=<token>   ┌──────────────────────┐
│ host browser │ ────────────────────────────────────────▶ │ remote-pair.ts       │
└──────────────┘                                           │ DemoSession          │
                                                           │ host_session cookie  │
                                                           └──────────────────────┘
```

The host link is printed at startup and is only reachable on the local machine.

### Role 2: remote (through the relay)

```text
┌────────────────┐   https://<route>.<host>/auth/connect/<code>   ┌──────────────┐
│ remote browser │ ─────────────────────────────────────────────▶ │ relay        │
└────────────────┘                                                └──────┬───────┘
                                                                         │ WSS bridge
                                                                  ┌──────▼───────┐
                                                                  │ TS client    │
                                                                  └──────┬───────┘
                                                                         │ local TCP
                                                                  ┌──────▼───────┐
                                                                  │ DemoSession  │
                                                                  │ pair_session │
                                                                  └──────────────┘
```

The pairing link is the public URL. It can be opened once from another device
and expires after five minutes.

### Combined view

```text
host browser  ── local HTTP ──┐
                              ├──▶ DemoSession (shared chat + files)
remote browser ── relay ──────┘
```

The public request path for the remote role is:

```text
remote browser
  → relay (public HTTPS)
  → WSS bridge
  → TS client
  → local HTTP target (DemoSession)
```

The host browser connects directly to the loopback HTTP target. Tenant TLS
terminates in the client process; the relay only forwards encrypted bytes.

## Components

| Component | Responsibility |
| --- | --- |
| `DemoSession` | Pairing state, sessions, SSE fan-out, chat history, file metadata |
| `node:http` server | Local/public HTTP endpoints and static chat page |
| `Client` / `Tunnel` | Identity, certificate, route, and WSS bridge lifecycle |
| Temporary directory | Uploaded files, mode `0600`, removed on exit |

## Startup flow

1. Start the local HTTP server on `127.0.0.1:0` (random port).
2. Call `client.connect(profile, { [route]: target })`.
3. The client ensures the local identity, obtains or renews the certificate,
   and opens the WSS bridge.
4. Print the local service URL, host page, public URL, and pairing link.
5. Issue the pairing code only after the tunnel is ready, so certificate
   issuance cannot consume the pairing window.

## Pairing flow

1. Open the host link locally:

   ```text
   http://127.0.0.1:<port>/?host=<host-token>
   ```

   The server validates the token, sets an `HttpOnly` `host_session` cookie,
   and redirects to `/`.

2. Open the pairing link on the remote device:

   ```text
   https://<route>.<tunnel-hostname>/auth/connect/<code>
   ```

3. The server checks the code against the in-memory pairing state, consumes it
   once, sets an `HttpOnly; Secure` `pair_session` cookie, and redirects to `/`.

4. Both browsers open `/` and subscribe to `GET /api/events`.

5. Any later request without a valid host or pair cookie receives `401`.

Pairing codes expire after five minutes and cannot be reused. The host token,
pair code, and session cookies are generated in memory and are never sent to
the relay API.

## Chat flow

1. A browser posts JSON to `POST /api/message`:

   ```json
   { "text": "hello" }
   ```

2. `DemoSession` validates the sender, trims nothing, enforces the 16 KiB text
   limit, and appends the message to a bounded history (100 entries).
3. The message is broadcast as an SSE `message` event to every open stream.
4. A newly connected stream first receives `ready`, then the current history,
   then the current file list, then live events.

`GET /api/events` sends a keepalive comment every 10 seconds.

## File flow

1. Upload: `POST /api/files?name=<filename>` with the raw request body.
2. The server streams the body to a temporary file, computes SHA-256, enforces
   the 256 MiB limit, and stores metadata in memory.
3. A `file` SSE event is broadcast to all clients.
4. List: `GET /api/files`.
5. Download: `GET /api/files/<id>`, including HTTP `Range` requests.
6. Delete: `DELETE /api/files/<id>`; the file is removed and a `file-removed`
   event is broadcast.

Filenames are sanitized before storage. Files are written with mode `0600` and
the temporary directory is removed when the process exits.

## Endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/health` | no | Liveness check |
| `GET` | `/?host=<token>` | host token | Create the host session |
| `GET` | `/auth/connect/<code>` | pairing code | Consume the pairing link |
| `GET` | `/` | session | Chat page |
| `GET` | `/api/events` | session | SSE stream |
| `POST` | `/api/message` | session | Send a chat message |
| `GET` | `/api/session` | session | Current role and status |
| `GET` | `/api/files` | session | List files |
| `POST` | `/api/files?name=<name>` | session | Upload a file |
| `GET` | `/api/files/<id>` | session | Download a file |
| `DELETE` | `/api/files/<id>` | session | Delete a file |
| `GET` | `/api/echo?text=<text>` | session | Echo text |
| `POST` | `/api/echo` | session | Echo a request body up to 16 MiB |

## Run

Install dependencies from `clients/ts`:

```bash
npm ci
```

Start the example against an API:

```bash
npm run example:remote-pair -- \
  --api https://your-api.example.com \
  --profile remote
```

The default route is random. On success the process prints:

```text
local service: http://127.0.0.1:53421
host page:     http://127.0.0.1:53421/?host=...
public URL:    https://pair-1a2b3c4d.<id>.<domain>
pairing link:  https://pair-1a2b3c4d.<id>.<domain>/auth/connect/<code>
Links work once and expire in 5 minutes.
```

## Options

| Option | Default | Description |
| --- | --- | --- |
| `--api` | brand default or `<ENV_PREFIX>_API` | API base URL |
| `--profile` | `remote` | Local identity profile name |
| `--route` | random | Public route: `@`, one DNS label, or random |
| `--listen` | `127.0.0.1:0` | Local HTTP listen address |
| `--ca-cert` | none | Extra CA PEM for a local or test API |
| `--public-port` | none | Append a port to the printed public and pairing URLs |
| `--storage` | brand default | Identity storage directory |

## Limitations

- This is relay mode, not the P2P host/join mode in `pkg/client/peer`.
- Pairing state and history are in memory and disappear on exit.
- File storage is a temporary directory, not durable object storage.
- The example does not implement production authentication, authorization,
  quotas, or audit logging.
