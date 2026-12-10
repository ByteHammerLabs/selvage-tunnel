# Changelog

## Unreleased — 2026-12-10

### Added

- Go server / Go client / Go CLI and Node 22 TypeScript SDK + protocol,
  wire-compatible with OpenTunnel v1.
- SNI relay, WSS bridge, tunnel/route lifecycle, PostgreSQL, ACME DNS-01 or
  local CA, certificate jobs, cluster/mesh, metrics, and the static website.
- Optional P2P peer mode: ICE/QUIC with relay-first fallback, TOFU/SAS, private
  mode v2 fixed 32 KiB AEAD cells, and an ordered relay pool.

### Security

- Tenant TLS terminates on the client; tenant private keys never leave it.
- Admin export is capped at 1 GiB and returns 500 before sending a partial body.
- PostgreSQL pool connections are pinged with a 5 s bound before reuse; a stalled connection is discarded instead of holding its slot.
- P2P is optional and never replaces relay; private mode does not hide total
  volume, timing, or source IPs.

### Quality

- Upstream parity gates: 194/194 tests MAPPED, 39/39 features VERIFIED,
  820 symbols, 0 MISSING.
- Deterministic auto-review evidence and independent reviewer in the development
  repository; public CI runs Go, TypeScript, and container checks.
- External interop and fuzz results are recorded in the development repository.

### Known limitations

- T-208 short-code PAKE is not implemented; do not claim short-code pairing.
- T-210 does not migrate an already-established relay path; that needs a
  separate ADR.
- No release tag yet.
