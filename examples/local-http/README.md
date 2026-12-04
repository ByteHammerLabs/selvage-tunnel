# local-http

A small Go example that starts a loopback-only HTTP service and publishes it
through the relay with `pkg/client`.

The example demonstrates:

- a local service that listens only on loopback;
- a random public route by default;
- a one-time pairing link, valid for five minutes and usable once;
- a cookie-backed paired session after the link is opened.

This is relay mode. It is not the P2P host/join mode in `pkg/client/peer`.

## Run

Point the example at a running API:

```bash
go run ./examples/local-http \
  -api https://your-api.example.com \
  -profile remote
```

The route is random by default. On success the output looks like:

```text
local service: http://127.0.0.1:53421
public URL:    https://pair-1a2b3c4d.<id>.<domain>
pairing link:  https://pair-1a2b3c4d.<id>.<domain>/auth/connect/<code>
Links work once and expire in 5 minutes.
```

Open the pairing link in a browser. The first request consumes the code and
redirects to `/`; a second request with the same code returns 401. After
pairing, the session cookie can be used with the local API:

```bash
curl -b /tmp/pair.cookies \
  https://pair-1a2b3c4d.<id>.<domain>/api/session
```

To store the cookie while following the pairing redirect:

```bash
curl -c /tmp/pair.cookies -L \
  "https://pair-1a2b3c4d.<id>.<domain>/auth/connect/<code>"
```

## Options

| Flag | Default | Description |
| --- | --- | --- |
| `-api` | `<ENV_PREFIX>_API` or the brand default | API base URL |
| `-profile` | `remote` | Local identity profile name |
| `-listen` | `127.0.0.1:0` | Local listen address; a random port by default |
| `-route` | empty (random `pair-xxxx`) | Public route: `@` for the tunnel hostname, or one DNS label |

The API can also come from the brand environment variable:

```bash
SELVAGE_API=https://your-api.example.com \
go run ./examples/local-http -profile remote
```

## Use your own handler

Replace `localHandler()` with your own `http.Handler`, keeping
`/auth/connect/` or adding your own authentication entry point. Multiple
routes can be bound at once:

```go
tunnel, err := c.Connect(profile, client.Routes{
    "app": protocol.NewRoute("127.0.0.1:3000"),
    "api": protocol.NewRoute("127.0.0.1:3001"),
})
```

The public URLs are then `https://app.<id>.<domain>` and
`https://api.<id>.<domain>`.

## Security notes

- Tenant TLS terminates only on the client. The server does not hold tenant
  private keys and does not see plaintext HTTP.
- A random route makes the public URL harder to guess. The pairing code is
  printed once and expires.
- The local target sees connections from the local client (loopback), not the
  public visitor address.
- Identity, private keys, and certificates are stored in the brand XDG
  directory. Private key files use mode `0600`.
- The pairing code is generated inside the example process. Production
  applications should use their own authentication and session handling.
