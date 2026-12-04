import { strict as assert } from "node:assert";
import { createServer } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { Client, Storage } from "../src/index.js";
import { testIdentity } from "./fake-relay.js";

interface FakeAPI {
  readonly url: URL;
  readonly seen: string[];
  readonly close: () => Promise<void>;
}

async function start(statuses: number[], certificate: () => string): Promise<FakeAPI> {
  const seen: string[] = [];
  const server = createServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    const status = statuses[seen.length];
    seen.push(`${request.method} ${url.pathname}`);
    if (status !== undefined) {
      response.writeHead(status, { "content-type": "text/html", "retry-after": "0" });
      response.end(`<html>error code: ${status}</html>`);
      return;
    }
    if (url.pathname === "/api/tunnel/demo/certificate") {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({
        id: "cert",
        state: {
          type: "ready",
          certificate: certificate(),
          chain: "",
          expiry: new Date(Date.now() + 86_400_000).toISOString(),
        },
      }));
      return;
    }
    response.writeHead(404, { "content-type": "application/json" });
    response.end(JSON.stringify({ _tag: "TunnelNotFoundError", message: "missing" }));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert(address !== null && typeof address === "object");
  return {
    url: new URL(`http://127.0.0.1:${address.port}`),
    seen,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

let identity: Awaited<ReturnType<typeof testIdentity>>;
let root: string;
let store: Storage;
let client: Client | undefined;
let api: FakeAPI | undefined;

beforeEach(async () => {
  identity = await testIdentity();
  root = await mkdtemp(join(tmpdir(), "selvage-tunnel-ts-api-"));
  store = Storage.at(root);
  await store.save("default", identity);
  api = undefined;
  client = undefined;
});

afterEach(async () => {
  await client?.dispose();
  await api?.close();
  await rm(root, { recursive: true, force: true });
});

async function startClient(statuses: number[], options: { expire?: boolean } = {}): Promise<{ api: FakeAPI; client: Client }> {
  if (options.expire === true) {
    await store.save("default", { ...identity, certificateExpiry: new Date(Date.now() - 1_000).toISOString() });
  }
  api = await start(statuses, () => identity.certificate);
  client = new Client({ api: api.url, storage: store, sleep: async () => {} });
  return { api, client };
}

describe("API requests", () => {
  test("are retried after transient failures", async () => {
    const { api, client } = await startClient([525, 502, 429]);
    const ensured = await client.ensure("default");
    expect(ensured.certificate).toBe(identity.certificate);
    expect(api.seen).toHaveLength(4);
  });

  test("are not retried after client errors", async () => {
    const { api, client } = await startClient([401]);
    await expect(client.ensure("default")).rejects.toThrow("Failed to read certificate");
    expect(api.seen).toHaveLength(1);
  });

  test("keep a valid saved certificate while the API keeps failing", async () => {
    const { api, client } = await startClient(Array(20).fill(525));
    const ensured = await client.ensure("default");
    expect(ensured.certificate).toBe(identity.certificate);
    expect(api.seen).toHaveLength(7);
  });

  test("fail with the HTTP status and Cloudflare's meaning of it", async () => {
    const { client } = await startClient(Array(20).fill(525), { expire: true });
    await expect(client.ensure("default")).rejects.toThrow(
      "Failed to read certificate: Cloudflare 525: the SSL handshake with the server failed (HTTP 525)",
    );
  });

  test("create a tunnel again only when the first attempt cannot have arrived", async () => {
    await store.remove("default");
    const { api, client } = await startClient([525, 520]);
    await expect(client.create("default")).rejects.toThrow(
      "Failed to create tunnel: Cloudflare 520: the server returned an unknown error (HTTP 520)",
    );
    expect(api.seen).toEqual(["POST /api/tunnel", "POST /api/tunnel"]);
  });

  test("go to SELVAGE_API when no api option is passed", async () => {
    api = await start([], () => identity.certificate);
    const previous = process.env.SELVAGE_API;
    process.env.SELVAGE_API = api.url.href;
    try {
      client = new Client({ storage: store, sleep: async () => {} });
      await client.ensure("default");
    } finally {
      if (previous === undefined) delete process.env.SELVAGE_API;
      else process.env.SELVAGE_API = previous;
    }
    expect(api.seen).toHaveLength(1);
  });
});
