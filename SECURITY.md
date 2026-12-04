# Security

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's
**Security → Report a vulnerability** flow for this repository.

Include the affected revision, the component (server, Go client, TypeScript
client, or protocol), reproduction steps, and the expected impact.

## Deployment boundary

- Tenant TLS is terminated by the client, never by the server. The server must
  not receive tenant private keys or plaintext tenant traffic.
- `ISSUER=local` is an insecure test CA. Do not use it in production.
- Debug logging can include SNI, peer addresses, and byte counters. It must
  never include tokens, private keys, CSR private material, or request bodies.
- The example pairing and file-transfer endpoints are demonstrations, not a
  production authentication or storage design.

## Supported versions

Security fixes are applied to the current `main` branch. Release branches will
be listed here once versioned releases exist.
