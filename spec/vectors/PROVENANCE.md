# spec/vectors Test Vector Provenance

This directory is a read-only mirror of the `spec/vectors/` protocol test
vectors from the source repository. It keeps the Rust, TypeScript, and Go
protocol implementations on the same set of vectors and prevents drift. Every
`.json` file here must match the recorded source revision byte for byte; do not
edit them manually.

## Source information

| Item | Value |
| --- | --- |
| Source repository URL | `https://github.com/anomalyco/opentunnel.git` |
| Source branch | `dev` (the default branch at clone time) |
| Source revision | `b1a27e3df30a25ae1caa0d3a30b2d7ff9585b033` |
| Source revision date | 2026-11-18 |
| Mirror sync date | 2026-11-22 |
| File count | 7 `.json` files, 207 lines total |
| Source license | MIT |
| Source copyright | Copyright (c) 2026 opentunnel |

The source clone's `HEAD` was verified to match the revision above. The source
project is licensed under the MIT License, and its copyright notice applies to
the protocol documentation and test vectors derived from it.

## Sync procedure

Clone the source at the recorded revision and copy `spec/vectors/*.json` byte
for byte, without reformatting or content changes. After copying, compare each
file's sha256 against the table below.

## File list

| File | Lines | sha256 |
| --- | ---: | --- |
| `api-retry.json` | 46 | `8859b1078f0f8552ad7ade51bd04d3e6d11bfdfb1de0940ed78faecdcf222571` |
| `control.json` | 29 | `b56995932cd39421ab09e41c22f614be33d04b1e40fb606fcdd5cc5a65e0d177` |
| `frames.json` | 6 | `8407bd5ad39704d9796bf534f2e14509ae90733be3b30385b748d1f5ffeff870` |
| `names.json` | 34 | `dd2b83c15a474ae3971229e4dca7fd346d58a9c374910b05c31efeef6eefa32d` |
| `proxy-protocol.json` | 37 | `a65eed97af8f991cc4cce36d715b8c19568940533ccc419ffbfa9cb2c0f4ca6a` |
| `route-options.json` | 45 | `d4f4e0a5a00374f25c3f574f25f580863ae69df3756f7d5ff45ab3ba41cc286d` |
| `routes.json` | 10 | `17126cc3482f39f6d4d182f8dac441846f224fd4ccdc873726c0e93d4fb8ec3e` |
| **Total** | **207** | 7 files |

## Rules

1. The wire protocol specification is the single source of truth.
2. The required change order is: spec, then `spec/vectors`, then all clients,
   then the implementation. Never reverse this order.
3. Do not edit any `.json` file under `spec/vectors/` by hand: do not add or
   remove keys, reformat, or change any byte. Changes may only come from
   resynchronizing with the recorded source revision.
4. The Go vector tests must be able to consume the vectors directly: file paths
   and JSON structure stay stable, and tests can read and parse them without
   conversion.
