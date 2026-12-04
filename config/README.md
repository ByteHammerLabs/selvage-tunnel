# config/

`brand.json` is the runtime brand configuration shared by Go and TypeScript, and
the single source of truth for product-visible names, User-Agent strings, metric
prefixes, default API/domain/email values, error messages, and wire tokens.
Go code must not hard-code these values.

## Structure

```json
{
  "default_profile": "selvage-tunnel",
  "protocol": {
    "bridge_subprotocol": "opentunnel",
    "p2p_subprotocol": "selvage-tunnel.p2p.v1"
  },
  "profiles": {
    "selvage-tunnel": {
      "name": "selvage-tunnel",
      "display_name": "Selvage Tunnel",
      "user_agent": "selvage-tunnel/{version}",
      "server_user_agent": "selvage-tunnel-server/{version}",
      "sdk_user_agent": "selvage-tunnel-sdk/0.1.0",
      "env_prefix": "SELVAGE",
      "storage_dir": "selvage-tunnel",
      "default_api": "",
      "no_api_error": "no API endpoint configured; set {env_prefix}_API or --api"
    }
  }
}
```

- `protocol` contains wire names shared across implementations (v1 bridge, P2P,
  mesh, forward, control). Changing them is a protocol change: update `spec/`
  and all clients together; this is not a cosmetic rename.
- Each profile's `env_prefix` determines which environment variables it reads
  (the default `SELVAGE_*`; the protocol-compatibility profile uses `OPENTUNNEL_*`).
- The default profile leaves `default_api`, `domain`, `acme_email`, and
  `cloudflare_zone_id` empty so deployments configure them explicitly; the
  `opentunnel` profile keeps the values required by that protocol-compatibility profile.
- Template placeholders: `{version}`, `{name}`, `{display_name}`, `{env_prefix}`.

## Selection and overrides

```bash
# Default profile (selvage-tunnel)
selvage-tunnel-server

# Protocol-compatibility profile: brand values retained for protocol
# compatibility, default API, legacy metric names, and OPENTUNNEL_* environment variables
BRAND_PROFILE=opentunnel selvage-tunnel-server

# Replace the entire configuration after building the binary (supported by Go and TS)
BRAND_FILE=/etc/selvage-tunnel/brand.json selvage-tunnel-server
```

`BRAND_FILE` must contain complete, structurally identical JSON that passes
validation; a profile with missing fields fails at startup instead of silently
falling back to built-in values. On the Go side, the root `config` package
embeds the file with `//go:embed brand.json` and `pkg/protocol.LoadBrand` parses
it. On the TypeScript side, `clients/ts/src/brand.ts` reads the same file, which
is copied to `clients/ts/dist/brand.json` at build time.

## Related files

- `pkg/protocol/brand.go` — Go parsing, validation, and template rendering.
- `clients/ts/src/brand.ts` — TS parsing (snake_case configuration mapped to a camelCase API).
- `internal/testconfig/` — test oracle, not product configuration; see
  `internal/testconfig/README.md`.
