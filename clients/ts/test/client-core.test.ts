import "reflect-metadata";
import { strict as assert } from "node:assert";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { mkdtemp, readFile, readdir, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Pkcs10CertificateRequest } from "@peculiar/x509";
import { afterEach, describe, expect, it } from "vitest";
import { API, Client, Storage, generateKeyAndCSR } from "../src/index.js";

interface FakeRequest {
  method: string;
  path: string;
  authorization: string | undefined;
  body: string;
}

function startFakeAPI(requests: FakeRequest[], deleteStatus = 204): Promise<{ url: URL; close: () => Promise<void> }> {
  const server = createServer((request: IncomingMessage, response: ServerResponse) => {
    let body = "";
    request.on("data", (chunk: Buffer) => { body += chunk.toString("utf8"); });
    request.on("end", () => {
      requests.push({ method: request.method ?? "", path: request.url ?? "", authorization: request.headers.authorization, body });
      const write = (status: number, value?: unknown) => {
        response.statusCode = status;
        if (value !== undefined) {
          response.setHeader("content-type", "application/json");
          response.end(JSON.stringify(value));
        } else {
          response.end();
        }
      };
      if (request.method === "POST" && request.url === "/api/tunnel") {
        write(201, { tunnel: { id: "abc", hostname: "abc.selvage-tunnel.test", state: "offline" }, token: "token" });
        return;
      }
      if (request.method === "GET" && request.url === "/api/tunnel/abc") {
        write(200, { id: "abc", hostname: "abc.selvage-tunnel.test", state: "online" });
        return;
      }
      if (request.method === "POST" && request.url === "/api/tunnel/abc/certificate") {
        write(202, { id: "cert", state: { type: "issuing" } });
        return;
      }
      if (request.method === "GET" && request.url === "/api/tunnel/abc/certificate") {
        write(200, { id: "cert", state: { type: "ready", certificate: "CERT", chain: "CHAIN", expiry: "2099-01-01T00:00:00.000Z" } });
        return;
      }
      if (request.method === "DELETE" && request.url === "/api/tunnel/abc") {
        if (deleteStatus === 204) {
          response.statusCode = 204;
          response.end();
        } else {
          write(deleteStatus, { _tag: "TunnelNotFoundError", message: "missing" });
        }
        return;
      }
      write(404, { _tag: "TunnelNotFoundError", message: "missing" });
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      assert(address !== null && typeof address === "object");
      resolve({
        url: new URL(`http://127.0.0.1:${address.port}`),
        close: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()?.();
});

describe("API", () => {
  it("calls the five endpoints with bearer auth and JSON bodies", async () => {
    const requests: FakeRequest[] = [];
    const fake = await startFakeAPI(requests);
    cleanups.push(fake.close);
    const api = new API(fake.url, { sleep: async () => {} });
    const created = await api.create();
    expect(created.token).toBe("token");
    expect((await api.get("token", "abc")).state).toBe("online");
    expect((await api.bindCertificate("token", "abc", "CSR")).state.type).toBe("issuing");
    expect((await api.certificate("token", "abc")).state.type).toBe("ready");
    await api.remove("token", "abc");
    expect(requests.map((entry) => `${entry.method} ${entry.path}`)).toEqual([
      "POST /api/tunnel",
      "GET /api/tunnel/abc",
      "POST /api/tunnel/abc/certificate",
      "GET /api/tunnel/abc/certificate",
      "DELETE /api/tunnel/abc",
    ]);
    expect(requests[0]?.body).toBe("{}");
    expect(requests[1]?.authorization).toBe("Bearer token");
    expect(JSON.parse(requests[2]?.body ?? "{}")).toEqual({ csr: "CSR" });
    expect(api.connectUrl("abc").toString()).toBe("ws://127.0.0.1:" + fake.url.port + "/api/tunnel/abc/connect");
  });
});

describe("storage", () => {
  it("round-trips pending/identity and tightens permissions", async () => {
    const root = await mkdtemp(join(tmpdir(), "selvage-tunnel-ts-"));
    cleanups.push(async () => { const { rm } = await import("node:fs/promises"); await rm(root, { recursive: true, force: true }); });
    const storage = Storage.at(root);
    await storage.savePending("default", {
      id: "abc", hostname: "abc.selvage-tunnel.test", token: "token",
      privateKey: "KEY", csr: "CSR",
    });
    expect(await storage.loadPending("default")).toMatchObject({ id: "abc", csr: "CSR" });
    expect((await stat(join(root, "default"))).mode & 0o777).toBe(0o700);
    expect((await stat(join(root, "default", "pending-token"))).mode & 0o777).toBe(0o600);
    await storage.save("default", {
      id: "abc", hostname: "abc.selvage-tunnel.test", token: "token",
      privateKey: "KEY", certificate: "CERT", chain: "CHAIN",
      certificateExpiry: "2099-01-01T00:00:00.000Z",
    });
    expect(await storage.loadPending("default")).toBeNull();
    expect(await storage.load("default")).toMatchObject({ certificate: "CERT" });
    expect(await storage.profiles()).toEqual(["default"]);
    expect(await readFile(join(root, "default", "token"), "utf8")).toBe("token\n");
    await storage.remove("default");
    expect(await storage.load("default")).toBeNull();
  });

  it("keeps pending credentials separate from the active identity", async () => {
    const root = await mkdtemp(join(tmpdir(), "selvage-tunnel-ts-pending-"));
    cleanups.push(async () => { const { rm } = await import("node:fs/promises"); await rm(root, { recursive: true, force: true }); });
    const storage = Storage.at(root);
    await storage.save("default", {
      id: "abc", hostname: "abc.selvage-tunnel.test", token: "old-token",
      privateKey: "OLD-KEY", certificate: "OLD-CERT", chain: "OLD-CHAIN",
      certificateExpiry: "2099-01-01T00:00:00.000Z",
    });
    await storage.savePending("default", {
      id: "abc", hostname: "abc.selvage-tunnel.test", token: "new-token",
      privateKey: "NEW-KEY", csr: "NEW-CSR",
    });
    expect(await storage.load("default")).toMatchObject({
      token: "old-token", privateKey: "OLD-KEY", certificate: "OLD-CERT",
    });
    expect(await storage.loadPending("default")).toMatchObject({
      token: "new-token", privateKey: "NEW-KEY", csr: "NEW-CSR",
    });
    const names = await readdir(join(root, "default"));
    expect(names.some((name) => name.endsWith(".tmp"))).toBe(false);
    expect(names).toContain("pending-private-key.pem");
  });
});

describe("CSR", () => {
  it("creates a verifiable P-256 CSR with the tunnel SANs", async () => {
    const generated = await generateKeyAndCSR("abc.selvage-tunnel.test");
    expect(generated.privateKey).toContain("BEGIN PRIVATE KEY");
    const csr = new Pkcs10CertificateRequest(generated.csr);
    expect(await csr.verify(crypto)).toBe(true);
    expect(csr.subject).toContain("CN=abc.selvage-tunnel.test");
    const san = csr.extensions.find((extension) => extension.type === "2.5.29.17");
    expect(san?.toString("text")).toContain("abc.selvage-tunnel.test");
    expect(san?.toString("text")).toContain("*.abc.selvage-tunnel.test");
  });
});

describe("Client", () => {
  it("removes the local identity when the server already returned 404", async () => {
    const fake = await startFakeAPI([], 404);
    cleanups.push(fake.close);
    const root = await mkdtemp(join(tmpdir(), "selvage-tunnel-ts-remove-"));
    cleanups.push(async () => { const { rm } = await import("node:fs/promises"); await rm(root, { recursive: true, force: true }); });
    const storage = Storage.at(root);
    await storage.save("default", {
      id: "abc", hostname: "abc.selvage-tunnel.test", token: "token",
      privateKey: "KEY", certificate: "CERT", chain: "CHAIN",
      certificateExpiry: "2099-01-01T00:00:00.000Z",
    });
    const client = new Client({ api: fake.url, storage });
    await client.remove("default");
    expect(await storage.load("default")).toBeNull();
  });

  it("creates, provisions and persists an identity", async () => {
    const requests: FakeRequest[] = [];
    const fake = await startFakeAPI(requests);
    cleanups.push(fake.close);
    const root = await mkdtemp(join(tmpdir(), "selvage-tunnel-ts-client-"));
    cleanups.push(async () => { const { rm } = await import("node:fs/promises"); await rm(root, { recursive: true, force: true }); });
    const client = new Client({ api: fake.url, storage: Storage.at(root), pollIntervalMs: 1, certificateTimeoutMs: 5_000 });
    const identity = await client.create("default");
    expect(identity).toMatchObject({ id: "abc", token: "token", certificate: "CERT" });
    expect(await client.get("default")).toMatchObject({ chain: "CHAIN" });
    expect(await client.pending("default")).toBeNull();
    expect(requests.some((entry) => entry.path === "/api/tunnel/abc/certificate" && entry.method === "POST")).toBe(true);
  });
});
