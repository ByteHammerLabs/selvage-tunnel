# internal/testconfig/

`upstream.json` is a **compatibility test oracle**, not product configuration, and is not used at runtime.

It records the contract values shared by the Go server, the CLI, the TypeScript SDK, and the worker, so that:

- Go tests (`testconfig.Get()`) can assert the compatibility profile, contract domain/user agent, database account, and CLI storage directory;
- TypeScript tests (`clients/ts/test/*.test.ts`) can read `protocol.bridge_subprotocol` and the `brand` compatibility fields instead of repeating `opentunnel` literals in test code.

## Rules

- **Only test expectations belong here.** Product defaults live in `config/brand.json`; `opentunnel` here is an interoperability fact, not a brand default.
- Changing this file changes the test baseline; updates must stay consistent with `tests/fixtures/worker-contract.json`.
- Fields use snake_case and stay consistent with `config/brand.json` so both implementations can read them.
- Go reads the file through `//go:embed upstream.json`; TypeScript tests read the same file via the relative path `../../../internal/testconfig/upstream.json`.
